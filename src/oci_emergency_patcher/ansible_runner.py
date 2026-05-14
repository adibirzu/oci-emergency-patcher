from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path
from typing import Any

from .config import AppConfig
from .utils import ensure_local_dir


PLAYBOOK = """---
- name: Apply emergency OS updates for Linux hosts
  hosts: linux_targets
  gather_facts: true
  become: true
  ignore_unreachable: true
  serial: "{{ mass_update_serial | default(5) }}"
  tasks:
    - name: Apply package updates and always emit host report
      block:
        - name: Capture running kernel before update
          ansible.builtin.command: uname -r
          changed_when: false
          register: kernel_before

        - name: Update Red Hat family systems
          when: ansible_facts.os_family | default("") == "RedHat"
          ansible.builtin.command: >-
            {{ "dnf -y --refresh update" if ansible_facts.pkg_mgr == "dnf" else "yum -y update" }}
          async: 3600
          poll: 20
          register: redhat_update
          changed_when:
            - redhat_update.rc == 0
            - "'Nothing to do' not in (redhat_update.stdout | default(''))"
            - "'No packages marked for update' not in (redhat_update.stdout | default(''))"

        - name: Update Debian family systems
          when: ansible_facts.os_family | default("") == "Debian"
          block:
            - name: Repair interrupted Debian package configuration
              ansible.builtin.command: dpkg --configure -a
              environment:
                DEBIAN_FRONTEND: noninteractive
              changed_when: false

            - name: Repair broken Debian dependencies
              ansible.builtin.command: apt-get -y -f install
              environment:
                DEBIAN_FRONTEND: noninteractive
              changed_when: false

            - name: Run Debian package dist-upgrade
              ansible.builtin.apt:
                update_cache: true
                upgrade: dist
                autoremove: true
                autoclean: true
                dpkg_options: force-confold,force-confdef
              register: debian_update

        - name: Check reboot hint
          ansible.builtin.stat:
            path: /var/run/reboot-required
          register: reboot_hint

        - name: Record update and reboot decision
          ansible.builtin.set_fact:
            emergency_update_changed: >-
              {{
                (redhat_update is defined and (redhat_update.changed | default(false))) or
                (debian_update is defined and (debian_update.changed | default(false)))
              }}
            emergency_reboot_required: "{{ reboot_hint.stat.exists | default(false) }}"
            emergency_reboot_attempted: >-
              {{
                emergency_reboot | bool and (
                  (redhat_update is defined and (redhat_update.changed | default(false))) or
                  (debian_update is defined and (debian_update.changed | default(false))) or
                  (reboot_hint.stat.exists | default(false))
                )
              }}

        - name: Reboot when requested after package update
          ansible.builtin.reboot:
            reboot_timeout: 1200
            connect_timeout: 20
            post_reboot_delay: 20
            test_command: uname -r
          when: emergency_reboot_attempted | bool

      rescue:
        - name: Record patch failure
          ansible.builtin.set_fact:
            emergency_patch_failed: true
            emergency_patch_error: >-
              {{
                ansible_failed_result.msg |
                default(ansible_failed_result.stderr |
                default(ansible_failed_task.name | default('unknown failure')))
              }}

      always:
        - name: Capture running kernel after update or failure
          ansible.builtin.command: uname -r
          changed_when: false
          failed_when: false
          register: kernel_after

        - name: Report update status
          ansible.builtin.debug:
            msg:
              display_name: "{{ oci_display_name | default(inventory_hostname) }}"
              cve: "{{ emergency_cve | default('') }}"
              status: >-
                {{
                  'failed' if (emergency_patch_failed | default(false) | bool)
                  else ('patched' if (emergency_update_changed | default(false) | bool) else 'already_current')
                }}
              kernel_before: "{{ kernel_before.stdout if kernel_before is defined else '' }}"
              kernel_after: "{{ kernel_after.stdout | default('') }}"

        - name: Write structured emergency update report on controller
          delegate_to: localhost
          become: false
          ansible.builtin.copy:
            dest: "{{ emergency_report_dir }}/{{ inventory_hostname }}.json"
            mode: "0600"
            content: |
              {{
                {
                  "inventory_hostname": inventory_hostname,
                  "display_name": oci_display_name | default(inventory_hostname),
                  "instance_id_masked": oci_instance_id_masked | default(""),
                  "cve": emergency_cve | default(""),
                  "region": oci_region | default(""),
                  "state": oci_state | default(""),
                  "os": oci_os | default(""),
                  "access_method": oci_access_method | default(""),
                  "action": oci_action | default(""),
                  "reachable": true,
                  "status": (
                    "failed" if (emergency_patch_failed | default(false) | bool)
                    else ("patched" if (emergency_update_changed | default(false) | bool) else "already_current")
                  ),
                  "vulnerability_status": (
                    "update_failed" if (emergency_patch_failed | default(false) | bool)
                    else ("os_updated_pending_vss_rescan" if (emergency_update_changed | default(false) | bool) else "no_package_updates_pending_vss_rescan")
                  ),
                  "distribution": ansible_facts.distribution | default(""),
                  "distribution_version": ansible_facts.distribution_version | default(""),
                  "os_family": ansible_facts.os_family | default(""),
                  "package_manager": ansible_facts.pkg_mgr | default(""),
                  "kernel_before": kernel_before.stdout if kernel_before is defined else "",
                  "kernel_after": kernel_after.stdout | default(""),
                  "updates_changed": emergency_update_changed | default(false) | bool,
                  "reboot_enabled": emergency_reboot | default(false) | bool,
                  "reboot_required": emergency_reboot_required | default(false) | bool,
                  "reboot_attempted": emergency_reboot_attempted | default(false) | bool,
                  "error": emergency_patch_error | default("")
                } | to_nice_json
              }}
"""


def prepare_ansible_artifacts(config: AppConfig, plan: list[dict[str, Any]]) -> dict[str, Any]:
    output_dir = ensure_local_dir(config.output.directory)
    inventory_path = output_dir / "remediation.inventory.json"
    playbook_path = output_dir / "emergency_os_update.yml"
    host_report_dir = ensure_local_dir(output_dir / "remediation.host_reports")

    hosts: dict[str, dict[str, Any]] = {}
    targets: list[dict[str, Any]] = []
    skipped: list[dict[str, Any]] = []
    for item in plan:
        access = item.get("access") if isinstance(item.get("access"), dict) else {}
        method = access.get("method")
        action = str(item.get("action") or "")
        if "patch_with_ssh" not in action or method not in {"direct_ssh", "jump_host_ssh"}:
            skipped.append(_skipped_metadata(item, action or method, method))
            continue
        key_path = config.remediation.ssh.private_key_path
        if not key_path:
            skipped.append(_skipped_metadata(item, "missing ssh private key", method))
            continue
        name = _unique_host_name(_safe_name(str(item.get("display_name") or item.get("instance_id_masked") or "host")), hosts)
        target = _target_metadata(name, item, method)
        host_vars = {
            "ansible_host": access.get("host"),
            "ansible_user": _ssh_user(str(item.get("os") or ""), config.remediation.ssh.users),
            "ansible_ssh_private_key_file": key_path,
            "ansible_ssh_common_args": _ssh_args(config, access),
            "oci_display_name": item.get("display_name"),
            "oci_instance_id_masked": item.get("instance_id_masked"),
            "oci_region": item.get("region"),
            "oci_state": item.get("state"),
            "oci_os": item.get("os"),
            "oci_access_method": method,
            "oci_action": action,
            "emergency_cve": item.get("cve"),
            "emergency_reboot": config.remediation.reboot,
        }
        hosts[name] = host_vars
        targets.append(target)

    inventory = {
        "all": {
            "children": {
                "linux_targets": {
                    "hosts": hosts,
                    "vars": {
                        "emergency_report_dir": str(host_report_dir),
                    },
                }
            }
        }
    }
    inventory_path.write_text(json.dumps(inventory, indent=2) + "\n", encoding="utf-8")
    playbook_path.write_text(PLAYBOOK, encoding="utf-8")
    return {
        "inventory": str(inventory_path),
        "playbook": str(playbook_path),
        "host_report_dir": str(host_report_dir),
        "runnable_hosts": len(hosts),
        "targets": targets,
        "skipped": skipped,
    }


def run_ansible(config: AppConfig, artifacts: dict[str, Any]) -> dict[str, Any]:
    output_dir = ensure_local_dir(config.output.directory)
    log_path = output_dir / "remediation.ansible.log"
    ansible = shutil.which("ansible-playbook")
    if not ansible:
        host_reports = collect_ansible_host_reports(artifacts)
        return {
            "status": "blocked",
            "reason": "ansible-playbook not found on PATH",
            "log": str(log_path),
            "summary": summarize_ansible_reports(host_reports),
            "host_reports": host_reports,
        }
    if int(artifacts.get("runnable_hosts") or 0) == 0:
        host_reports = collect_ansible_host_reports(artifacts)
        return {
            "status": "blocked",
            "reason": "no hosts with SSH access path",
            "log": str(log_path),
            "summary": summarize_ansible_reports(host_reports),
            "host_reports": host_reports,
        }

    command = [ansible, "-i", str(artifacts["inventory"]), str(artifacts["playbook"])]
    with log_path.open("w", encoding="utf-8") as log:
        result = subprocess.run(command, stdout=log, stderr=subprocess.STDOUT, text=True, check=False)
    host_reports = collect_ansible_host_reports(artifacts)
    summary = summarize_ansible_reports(host_reports)
    failed = bool(result.returncode) or bool(summary["failed"]) or bool(summary["missing_results"])
    return {
        "status": "failed" if failed else "success",
        "returncode": result.returncode,
        "log": str(log_path),
        "summary": summary,
        "host_reports": host_reports,
    }


def collect_ansible_host_reports(artifacts: dict[str, Any]) -> list[dict[str, Any]]:
    written = _read_written_host_reports(Path(str(artifacts.get("host_report_dir") or "")))
    target_reports = [
        _merge_target_with_written_report(target, written.get(str(target.get("host_name") or "")))
        for target in artifacts.get("targets", [])
        if isinstance(target, dict)
    ]
    skipped_reports = [_skipped_report(item) for item in artifacts.get("skipped", []) if isinstance(item, dict)]
    return target_reports + skipped_reports


def summarize_ansible_reports(host_reports: list[dict[str, Any]]) -> dict[str, int]:
    return {
        "hosts_total": len(host_reports),
        "attempted": sum(1 for report in host_reports if report.get("status") != "skipped"),
        "patched": sum(1 for report in host_reports if report.get("status") == "patched"),
        "already_current": sum(1 for report in host_reports if report.get("status") == "already_current"),
        "failed": sum(1 for report in host_reports if report.get("status") == "failed"),
        "missing_results": sum(1 for report in host_reports if report.get("status") == "missing_ansible_result"),
        "skipped": sum(1 for report in host_reports if report.get("status") == "skipped"),
        "updates_changed": sum(1 for report in host_reports if bool(report.get("updates_changed"))),
        "reboot_required": sum(1 for report in host_reports if bool(report.get("reboot_required"))),
        "reboot_attempted": sum(1 for report in host_reports if bool(report.get("reboot_attempted"))),
    }


def _ssh_args(config: AppConfig, access: dict[str, Any]) -> str:
    base = (
        "-o StrictHostKeyChecking=no "
        "-o UserKnownHostsFile=/dev/null "
        "-o IdentitiesOnly=yes "
        f"-o ConnectTimeout={config.remediation.ssh.connect_timeout_seconds}"
    )
    if access.get("method") != "jump_host_ssh":
        return base
    key_path = config.remediation.ssh.private_key_path
    user = _ssh_user("", config.remediation.ssh.users)
    jump_ip = access.get("jump_host_public_ip")
    return f'{base} -o ProxyCommand="ssh -i {key_path} {base} -W %h:%p {user}@{jump_ip}"'


def _ssh_user(os_label: str, users: tuple[str, ...]) -> str:
    label = os_label.lower()
    if "ubuntu" in label:
        return "ubuntu"
    if "debian" in label:
        return "debian"
    if "oracle" in label or "red hat" in label:
        return "opc"
    return users[0] if users else "opc"


def _safe_name(value: str) -> str:
    cleaned = "".join(ch.lower() if ch.isalnum() else "_" for ch in value)
    return cleaned.strip("_") or "host"


def _unique_host_name(base: str, existing: dict[str, Any]) -> str:
    if base not in existing:
        return base
    suffix = 2
    while f"{base}_{suffix}" in existing:
        suffix += 1
    return f"{base}_{suffix}"


def _target_metadata(host_name: str, item: dict[str, Any], method: Any) -> dict[str, Any]:
    return {
        "host_name": host_name,
        "display_name": str(item.get("display_name") or item.get("instance_id_masked") or host_name),
        "instance_id_masked": str(item.get("instance_id_masked") or ""),
        "cve": str(item.get("cve") or ""),
        "region": str(item.get("region") or ""),
        "state": str(item.get("state") or ""),
        "os": str(item.get("os") or ""),
        "access_method": str(method or ""),
        "action": str(item.get("action") or ""),
    }


def _skipped_metadata(item: dict[str, Any], reason: Any, method: Any = "") -> dict[str, Any]:
    return {
        "instance": str(item.get("display_name") or item.get("instance_id_masked") or ""),
        "instance_id_masked": str(item.get("instance_id_masked") or ""),
        "cve": str(item.get("cve") or ""),
        "region": str(item.get("region") or ""),
        "state": str(item.get("state") or ""),
        "os": str(item.get("os") or ""),
        "access_method": str(method or ""),
        "action": str(item.get("action") or ""),
        "reason": str(reason or "skipped"),
    }


def _read_written_host_reports(host_report_dir: Path) -> dict[str, dict[str, Any]]:
    if not host_report_dir.exists() or not host_report_dir.is_dir():
        return {}
    reports: dict[str, dict[str, Any]] = {}
    for path in sorted(host_report_dir.glob("*.json")):
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            payload = {
                "inventory_hostname": path.stem,
                "status": "failed",
                "vulnerability_status": "host_report_unreadable",
                "error": f"{type(exc).__name__}: {exc}",
            }
        if isinstance(payload, dict):
            reports[str(payload.get("inventory_hostname") or path.stem)] = payload
    return reports


def _merge_target_with_written_report(target: dict[str, Any], report: dict[str, Any] | None) -> dict[str, Any]:
    base = {
        "inventory_hostname": str(target.get("host_name") or ""),
        "display_name": str(target.get("display_name") or target.get("host_name") or ""),
        "instance_id_masked": str(target.get("instance_id_masked") or ""),
        "cve": str(target.get("cve") or ""),
        "region": str(target.get("region") or ""),
        "state": str(target.get("state") or ""),
        "os": str(target.get("os") or ""),
        "access_method": str(target.get("access_method") or ""),
        "action": str(target.get("action") or ""),
    }
    if not report:
        return {
            **base,
            "reachable": False,
            "status": "missing_ansible_result",
            "vulnerability_status": "unknown_ansible_result_missing",
            "distribution": "",
            "distribution_version": "",
            "os_family": "",
            "package_manager": "",
            "kernel_before": "",
            "kernel_after": "",
            "updates_changed": False,
            "reboot_enabled": False,
            "reboot_required": False,
            "reboot_attempted": False,
            "error": "Ansible did not produce a per-host report; check SSH reachability and the Ansible log.",
        }
    return {
        **base,
        "reachable": bool(report.get("reachable", True)),
        "status": str(report.get("status") or "failed"),
        "vulnerability_status": str(report.get("vulnerability_status") or "unknown"),
        "distribution": str(report.get("distribution") or ""),
        "distribution_version": str(report.get("distribution_version") or ""),
        "os_family": str(report.get("os_family") or ""),
        "package_manager": str(report.get("package_manager") or ""),
        "kernel_before": str(report.get("kernel_before") or ""),
        "kernel_after": str(report.get("kernel_after") or ""),
        "updates_changed": bool(report.get("updates_changed")),
        "reboot_enabled": bool(report.get("reboot_enabled")),
        "reboot_required": bool(report.get("reboot_required") or report.get("reboot_hint")),
        "reboot_attempted": bool(report.get("reboot_attempted")),
        "error": str(report.get("error") or ""),
    }


def _skipped_report(item: dict[str, Any]) -> dict[str, Any]:
    return {
        "inventory_hostname": "",
        "display_name": str(item.get("instance") or ""),
        "instance_id_masked": str(item.get("instance_id_masked") or ""),
        "cve": str(item.get("cve") or ""),
        "region": str(item.get("region") or ""),
        "state": str(item.get("state") or ""),
        "os": str(item.get("os") or ""),
        "access_method": str(item.get("access_method") or ""),
        "action": str(item.get("action") or ""),
        "reachable": False,
        "status": "skipped",
        "vulnerability_status": "not_attempted_access_required",
        "distribution": "",
        "distribution_version": "",
        "os_family": "",
        "package_manager": "",
        "kernel_before": "",
        "kernel_after": "",
        "updates_changed": False,
        "reboot_enabled": False,
        "reboot_required": False,
        "reboot_attempted": False,
        "error": str(item.get("reason") or "skipped"),
    }

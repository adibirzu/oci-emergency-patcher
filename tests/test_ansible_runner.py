from __future__ import annotations

from pathlib import Path

import json

from oci_emergency_patcher.ansible_runner import (
    collect_ansible_host_reports,
    prepare_ansible_artifacts,
    summarize_ansible_reports,
)
from oci_emergency_patcher.config import app_config_from_dict


def test_prepare_ansible_artifacts_only_includes_ssh_patchable_hosts(tmp_path: Path):
    config = app_config_from_dict(
        {
            "campaign": {"cves": ["CVE-2026-31431"]},
            "output": {"directory": str(tmp_path)},
            "remediation": {"ssh": {"private_key_path": "/tmp/key"}},
        }
    )
    plan = [
        {
            "display_name": "linux1",
            "cve": "CVE-2026-31431",
            "os": "Canonical Ubuntu 22.04",
            "action": "patch_with_ssh",
            "access": {"method": "direct_ssh", "host": "10.0.0.10"},
        },
        {
            "display_name": "linux2",
            "action": "operator_action_required",
            "access": {"method": "oci_bastion_required"},
        },
    ]

    artifacts = prepare_ansible_artifacts(config, plan)

    assert artifacts["runnable_hosts"] == 1
    assert Path(artifacts["inventory"]).exists()
    assert Path(artifacts["playbook"]).exists()
    assert Path(artifacts["host_report_dir"]).exists()
    assert artifacts["targets"] == [
        {
            "host_name": "linux1",
            "display_name": "linux1",
            "instance_id_masked": "",
            "cve": "CVE-2026-31431",
            "region": "",
            "state": "",
            "os": "Canonical Ubuntu 22.04",
            "access_method": "direct_ssh",
            "action": "patch_with_ssh",
        }
    ]
    assert artifacts["skipped"] == [
        {
            "instance": "linux2",
            "instance_id_masked": "",
            "cve": "",
            "region": "",
            "state": "",
            "os": "",
            "access_method": "oci_bastion_required",
            "action": "operator_action_required",
            "reason": "operator_action_required",
        }
    ]


def test_playbook_repairs_interrupted_dpkg_state():
    from oci_emergency_patcher.ansible_runner import PLAYBOOK

    assert "dpkg --configure -a" in PLAYBOOK
    assert "apt-get -y -f install" in PLAYBOOK


def test_playbook_writes_structured_host_report_to_controller():
    from oci_emergency_patcher.ansible_runner import PLAYBOOK

    assert "emergency_report_dir" in PLAYBOOK
    assert "Write structured emergency update report on controller" in PLAYBOOK
    assert "vulnerability_status" in PLAYBOOK
    assert "to_nice_json" in PLAYBOOK
    assert "No packages marked for update" in PLAYBOOK


def test_collect_ansible_host_reports_merges_success_missing_and_skipped(tmp_path: Path):
    host_report_dir = tmp_path / "host-reports"
    host_report_dir.mkdir()
    (host_report_dir / "linux1.json").write_text(
        json.dumps(
            {
                "inventory_hostname": "linux1",
                "display_name": "linux1",
                "cve": "CVE-2026-31431",
                "status": "patched",
                "vulnerability_status": "os_updated_pending_vss_rescan",
                "updates_changed": True,
                "kernel_before": "6.8.0-1047-oracle",
                "kernel_after": "6.8.0-1050-oracle",
                "reboot_hint": True,
                "reboot_attempted": True,
            }
        ),
        encoding="utf-8",
    )
    artifacts = {
        "host_report_dir": str(host_report_dir),
        "targets": [
            {"host_name": "linux1", "display_name": "linux1", "cve": "CVE-2026-31431", "os": "Ubuntu 22.04"},
            {"host_name": "linux2", "display_name": "linux2", "cve": "CVE-2026-31431", "os": "Oracle Linux 8"},
        ],
        "skipped": [
            {
                "instance": "linux3",
                "cve": "CVE-2026-31431",
                "os": "Oracle Linux 9",
                "state": "STOPPED",
                "access_method": "oci_bastion_required",
                "reason": "operator_action_required",
            }
        ],
    }

    reports = collect_ansible_host_reports(artifacts)
    summary = summarize_ansible_reports(reports)

    assert [report["display_name"] for report in reports] == ["linux1", "linux2", "linux3"]
    assert reports[0]["status"] == "patched"
    assert reports[1]["status"] == "missing_ansible_result"
    assert reports[1]["vulnerability_status"] == "unknown_ansible_result_missing"
    assert reports[2]["status"] == "skipped"
    assert reports[2]["cve"] == "CVE-2026-31431"
    assert reports[2]["os"] == "Oracle Linux 9"
    assert reports[2]["state"] == "STOPPED"
    assert reports[2]["access_method"] == "oci_bastion_required"
    assert summary == {
        "hosts_total": 3,
        "attempted": 2,
        "patched": 1,
        "already_current": 0,
        "failed": 0,
        "missing_results": 1,
        "skipped": 1,
        "updates_changed": 1,
        "reboot_required": 1,
        "reboot_attempted": 1,
    }

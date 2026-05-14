from __future__ import annotations

import re
from dataclasses import asdict

from .config import AppConfig
from .models import FindingInfo, InstanceInfo
from .utils import mask_ocid


def build_remediation_plan(config: AppConfig, instances: list[InstanceInfo], findings: list[FindingInfo]) -> list[dict[str, object]]:
    by_id = {instance.id: instance for instance in instances}
    jump_hosts = _jump_hosts(config, instances)
    plan: list[dict[str, object]] = []

    for finding in findings:
        instance = by_id.get(finding.instance_id)
        if finding.stale:
            plan.append(
                {
                    "instance_id": finding.instance_id,
                    "instance_id_masked": mask_ocid(finding.instance_id),
                    "display_name": "",
                    "cve": finding.cve,
                    "state": "STALE_VSS",
                    "action": "wait_for_vss_refresh_or_close_stale_finding",
                    "reason": finding.stale_reason,
                }
            )
            continue
        if not instance:
            plan.append(
                {
                    "instance_id": finding.instance_id,
                    "instance_id_masked": mask_ocid(finding.instance_id),
                    "display_name": "",
                    "cve": finding.cve,
                    "state": "UNKNOWN",
                    "action": "review_permissions_or_region",
                    "reason": "instance not discoverable from configured scope",
                }
            )
            continue

        access = _access_path(config, instance, jump_hosts)
        action = "patch_with_ssh" if access["method"] in {"direct_ssh", "jump_host_ssh"} else "operator_action_required"
        if instance.lifecycle_state != "RUNNING" and config.remediation.start_stopped:
            action = f"start_then_{action}"
        elif instance.lifecycle_state != "RUNNING":
            action = "enable_start_stopped_or_patch_manually"

        plan.append(
            {
                "instance_id": instance.id,
                "instance_id_masked": mask_ocid(instance.id),
                "display_name": instance.name,
                "cve": finding.cve,
                "region": instance.region,
                "severity": finding.severity,
                "state": instance.lifecycle_state,
                "os": instance.os_label,
                "access": access,
                "action": action,
            }
        )
    return plan


def _jump_hosts(config: AppConfig, instances: list[InstanceInfo]) -> list[InstanceInfo]:
    if not config.remediation.access.auto_select_public_jump_host:
        return []
    patterns = [re.compile(pattern, re.IGNORECASE) for pattern in config.remediation.access.jump_host_name_patterns]
    return [
        instance
        for instance in instances
        if instance.lifecycle_state == "RUNNING"
        and instance.public_ip
        and any(pattern.search(instance.name) for pattern in patterns)
    ]


def _access_path(config: AppConfig, instance: InstanceInfo, jump_hosts: list[InstanceInfo]) -> dict[str, object]:
    if instance.public_ip:
        return {"method": "direct_ssh", "host": instance.public_ip, "users": list(config.remediation.ssh.users)}
    if instance.private_ip:
        for jump in jump_hosts:
            if jump.vcn_id and jump.vcn_id == instance.vcn_id:
                return {
                    "method": "jump_host_ssh",
                    "host": instance.private_ip,
                    "jump_host": jump.name,
                    "jump_host_public_ip": jump.public_ip,
                    "users": list(config.remediation.ssh.users),
                }
        if config.remediation.access.use_oci_bastion_service:
            return {
                "method": "oci_bastion_required",
                "host": instance.private_ip,
                "guidance": "Create a managed SSH session to the private IP or provide an existing jump host in the same VCN.",
            }
    if config.remediation.access.console_connection_guidance:
        return {
            "method": "console_connection_required",
            "guidance": "Use OCI serial console or VNC console to repair SSH access or patch manually.",
        }
    return {"method": "no_access_path"}

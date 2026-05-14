from __future__ import annotations

import dataclasses
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .config import AppConfig
from .models import FindingInfo, InstanceInfo
from .utils import ensure_local_dir, mask_ocid


def build_report(
    config: AppConfig,
    *,
    instances: list[InstanceInfo],
    findings: list[FindingInfo],
    plan: list[dict[str, object]],
    errors: list[dict[str, str]],
    integrations: dict[str, Any] | None = None,
) -> dict[str, Any]:
    return {
        "schema": "oci-emergency-patcher.v1",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "profile": config.scope.profile,
        "auth": config.scope.auth,
        "regions": list(config.scope.regions),
        "campaign": dataclasses.asdict(config.campaign),
        "summary": {
            "instances_seen": len(instances),
            "vss_findings": len(findings),
            "active_findings": sum(1 for finding in findings if not finding.stale),
            "stale_findings": sum(1 for finding in findings if finding.stale),
            "plan_items": len(plan),
            "errors": len(errors),
        },
        "findings": [_finding_dict(finding, config.output.mask_ocids) for finding in findings],
        "instances": [_instance_dict(instance, config.output.mask_ocids) for instance in instances],
        "plan": [_mask_mapping(item, config.output.mask_ocids) for item in plan],
        "errors": [_mask_mapping(error, config.output.mask_ocids) for error in errors],
        "integrations": _mask_mapping(integrations or {}, config.output.mask_ocids),
        "privacy": {
            "ocids_masked": config.output.mask_ocids,
            "runtime_data_local_only": True,
            "publish_guard": "scripts/publish_guard.py",
        },
    }


def write_report(config: AppConfig, report: dict[str, Any], *, prefix: str = "showoci-emergency-patch") -> dict[str, str]:
    output_dir = ensure_local_dir(config.output.directory)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    paths: dict[str, str] = {}
    if config.output.json:
        json_path = output_dir / f"{prefix}-{stamp}.json"
        json_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        paths["json"] = str(json_path)
    if config.output.showoci_markdown:
        markdown_path = output_dir / f"{prefix}-{stamp}.md"
        markdown_path.write_text(render_showoci_markdown(report), encoding="utf-8")
        paths["markdown"] = str(markdown_path)
    return paths


def render_showoci_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# OCI Emergency Patching Report",
        "",
        f"Generated UTC: `{report['generated_at_utc']}`",
        f"Profile: `{report['profile']}`",
        f"Regions: `{', '.join(report['regions'])}`",
        f"CVEs: `{', '.join(report['campaign']['cves'])}`",
        "",
        "## Summary",
        "",
        "| metric | value |",
        "|---|---:|",
    ]
    for key, value in report["summary"].items():
        lines.append(f"| {key.replace('_', ' ')} | {value} |")
    lines.extend(["", "## Findings", "", "| cve | severity | instance | stale | reason |", "|---|---|---|---:|---|"])
    for finding in report["findings"]:
        lines.append(
            f"| {finding['cve']} | {finding['severity']} | `{finding['instance_id']}` | {finding['stale']} | {finding['stale_reason']} |"
        )
    lines.extend(["", "## Remediation Plan", "", "| instance | state | os | cve | access | action |", "|---|---|---|---|---|---|"])
    for item in report["plan"]:
        access = item.get("access") or {}
        method = access.get("method", "") if isinstance(access, dict) else ""
        lines.append(
            f"| {item.get('display_name') or item.get('instance_id_masked') or item.get('instance_id')} | "
            f"{item.get('state', '')} | {item.get('os', '')} | {item.get('cve', '')} | {method} | {item.get('action', '')} |"
        )
    integrations = report.get("integrations") or {}
    if integrations:
        lines.extend(["", "## OCI Service Integrations", "", "| service | region | summary | errors |", "|---|---|---|---:|"])
        for item in integrations.get("vss", []):
            summary = item.get("summary") or {}
            lines.append(
                f"| VSS | {item.get('region', '')} | "
                f"{summary.get('host_scan_recipes', 0)} recipes, {summary.get('host_scan_targets', 0)} targets | "
                f"{len(item.get('errors') or [])} |"
            )
        for item in integrations.get("os_management_hub", []):
            summary = item.get("summary") or {}
            lines.append(
                f"| OS Management Hub | {item.get('region', '')} | "
                f"{summary.get('managed', 0)} managed, {summary.get('not_onboarded', 0)} not onboarded, "
                f"{summary.get('security_updates_available', 0)} with security updates | "
                f"{len(item.get('errors') or [])} |"
            )
    execution = (report.get("remediation_execution") or {}).get("execution") or {}
    host_reports = execution.get("host_reports") or []
    if host_reports:
        lines.extend(["", "## Ansible Remediation Results", ""])
        summary = execution.get("summary") or {}
        if summary:
            lines.extend(["| metric | value |", "|---|---:|"])
            for key, value in summary.items():
                lines.append(f"| {key.replace('_', ' ')} | {value} |")
            lines.append("")
        lines.extend(
            [
                "| instance | cve | status | vulnerability status | os | kernel before | kernel after | reboot attempted | error |",
                "|---|---|---|---|---|---|---|---:|---|",
            ]
        )
        for host in host_reports:
            lines.append(
                "| "
                + " | ".join(
                    [
                        _markdown_cell(host.get("display_name", "")),
                        _markdown_cell(host.get("cve", "")),
                        _markdown_cell(host.get("status", "")),
                        _markdown_cell(host.get("vulnerability_status", "")),
                        _markdown_cell(host.get("os", "")),
                        _markdown_cell(host.get("kernel_before", "")),
                        _markdown_cell(host.get("kernel_after", "")),
                        _markdown_cell(host.get("reboot_attempted", "")),
                        _markdown_cell(host.get("error", "")),
                    ]
                )
                + " |"
            )
    lines.extend(
        [
            "",
            "## Privacy",
            "",
            "- Runtime output is local-only.",
            "- OCIDs are masked unless explicitly disabled in config.",
            "- Run `python scripts/publish_guard.py` before publishing source.",
            "",
        ]
    )
    return "\n".join(lines)


def _finding_dict(finding: FindingInfo, mask: bool) -> dict[str, Any]:
    return {
        "cve": finding.cve,
        "severity": finding.severity,
        "finding_id": mask_ocid(finding.finding_id) if mask else finding.finding_id,
        "compartment_id": mask_ocid(finding.compartment_id) if mask else finding.compartment_id,
        "instance_id": mask_ocid(finding.instance_id) if mask else finding.instance_id,
        "stale": finding.stale,
        "stale_reason": finding.stale_reason,
    }


def _instance_dict(instance: InstanceInfo, mask: bool) -> dict[str, Any]:
    return {
        "id": mask_ocid(instance.id) if mask else instance.id,
        "name": instance.name,
        "compartment_id": mask_ocid(instance.compartment_id) if mask else instance.compartment_id,
        "region": instance.region,
        "state": instance.lifecycle_state,
        "os": instance.os_label,
        "has_public_ip": bool(instance.public_ip),
        "has_private_ip": bool(instance.private_ip),
        "vcn_id": mask_ocid(instance.vcn_id) if mask else instance.vcn_id,
    }


def _mask_mapping(value: Any, mask: bool) -> Any:
    if not mask:
        return value
    if isinstance(value, str):
        return mask_ocid(value)
    if isinstance(value, list):
        return [_mask_mapping(item, mask) for item in value]
    if isinstance(value, dict):
        return {key: _mask_mapping(item, mask) for key, item in value.items()}
    return value


def _markdown_cell(value: Any) -> str:
    return str(value).replace("|", "\\|").replace("\n", " ").strip()

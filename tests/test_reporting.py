from __future__ import annotations

from oci_emergency_patcher.config import app_config_from_dict
from oci_emergency_patcher.models import FindingInfo, InstanceInfo
from oci_emergency_patcher.planner import build_remediation_plan
from oci_emergency_patcher.reporting import build_report, render_showoci_markdown


def test_showoci_report_masks_ocids_and_lists_plan():
    config = app_config_from_dict({"campaign": {"cves": ["CVE-2026-31431"]}})
    instance_id = "ocid" + "1.instance.oc1.eu-frankfurt-1.abcdefghijklmnopqrstuvwxyz1234567890"
    compartment_id = "ocid" + "1.compartment.oc1..abcdefghijklmnopqrstuvwxyz1234567890"
    finding_id = "ocid" + "1.vsshostvulnerability.oc1..abcdefghijklmnopqrstuvwxyz1234567890"
    instance = InstanceInfo(
        id=instance_id,
        name="linux1",
        compartment_id=compartment_id,
        region="eu-frankfurt-1",
        lifecycle_state="RUNNING",
        operating_system="Oracle Linux",
        operating_system_version="8",
    )
    finding = FindingInfo(
        cve="CVE-2026-31431",
        severity="HIGH",
        finding_id=finding_id,
        compartment_id=instance.compartment_id,
        instance_id=instance.id,
    )

    plan = build_remediation_plan(config, [instance], [finding])
    report = build_report(config, instances=[instance], findings=[finding], plan=plan, errors=[])
    markdown = render_showoci_markdown(report)

    assert "OCI Emergency Patching Report" in markdown
    assert "ocid1.instance.oc1..." in markdown
    assert "abcdefghijklmnopqrstuvwxyz1234567890" not in markdown
    assert "CVE-2026-31431" in markdown


def test_showoci_report_lists_ansible_remediation_results():
    config = app_config_from_dict({"campaign": {"cves": ["CVE-2026-31431"]}})
    report = build_report(config, instances=[], findings=[], plan=[], errors=[])
    report["remediation_execution"] = {
        "execution": {
            "status": "success",
            "summary": {
                "hosts_total": 2,
                "attempted": 1,
                "patched": 1,
                "already_current": 0,
                "failed": 0,
                "missing_results": 0,
                "skipped": 1,
                "updates_changed": 1,
                "reboot_required": 1,
                "reboot_attempted": 1,
            },
            "host_reports": [
                {
                    "display_name": "linux1",
                    "cve": "CVE-2026-31431",
                    "status": "patched",
                    "vulnerability_status": "os_updated_pending_vss_rescan",
                    "os": "Ubuntu 22.04",
                    "kernel_before": "6.8.0-1047-oracle",
                    "kernel_after": "6.8.0-1050-oracle",
                    "reboot_attempted": True,
                    "error": "",
                },
                {
                    "display_name": "linux2",
                    "cve": "CVE-2026-31431",
                    "status": "skipped",
                    "vulnerability_status": "not_attempted_access_required",
                    "os": "Oracle Linux 8",
                    "kernel_before": "",
                    "kernel_after": "",
                    "reboot_attempted": False,
                    "error": "operator_action_required",
                },
            ],
        }
    }

    markdown = render_showoci_markdown(report)

    assert "## Ansible Remediation Results" in markdown
    assert "| linux1 | CVE-2026-31431 | patched | os_updated_pending_vss_rescan | Ubuntu 22.04 |" in markdown
    assert "| linux2 | CVE-2026-31431 | skipped | not_attempted_access_required | Oracle Linux 8 |" in markdown


def test_showoci_report_lists_oci_service_integrations():
    config = app_config_from_dict({"campaign": {"cves": ["CVE-2026-31431"]}})
    report = build_report(
        config,
        instances=[],
        findings=[],
        plan=[],
        errors=[],
        integrations={
            "vss": [
                {
                    "region": "eu-frankfurt-1",
                    "summary": {"host_scan_recipes": 1, "host_scan_targets": 2},
                    "errors": [],
                }
            ],
            "os_management_hub": [
                {
                    "region": "eu-frankfurt-1",
                    "summary": {"managed": 3, "not_onboarded": 1, "security_updates_available": 2},
                    "errors": [{"error": "sample"}],
                }
            ],
        },
    )

    markdown = render_showoci_markdown(report)

    assert "## OCI Service Integrations" in markdown
    assert "| VSS | eu-frankfurt-1 | 1 recipes, 2 targets | 0 |" in markdown
    assert "| OS Management Hub | eu-frankfurt-1 | 3 managed, 1 not onboarded, 2 with security updates | 1 |" in markdown

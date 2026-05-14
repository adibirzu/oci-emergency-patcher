from __future__ import annotations

import json
from pathlib import Path

from oci_emergency_patcher import ansible_runner, cli
from oci_emergency_patcher.models import FindingInfo, InstanceInfo, VnicInfo


def test_remediate_cli_writes_showoci_report_with_ansible_summary(
    tmp_path: Path,
    monkeypatch,
    capsys,
):
    config_path = tmp_path / "config.json"
    output_dir = tmp_path / "reports"
    config_path.write_text(
        json.dumps(
            {
                "scope": {"regions": ["eu-frankfurt-1"]},
                "campaign": {"cves": ["CVE-2026-31431"]},
                "remediation": {
                    "run_updates": True,
                    "ssh": {"private_key_path": "/tmp/demo-key"},
                },
                "output": {"directory": str(output_dir)},
            }
        ),
        encoding="utf-8",
    )
    instance = InstanceInfo(
        id="ocid" + "1.instance.oc1.eu-frankfurt-1.abcdefghijklmnopqrstuvwxyz1234567890",
        name="linux1",
        compartment_id="ocid" + "1.compartment.oc1..abcdefghijklmnopqrstuvwxyz1234567890",
        region="eu-frankfurt-1",
        lifecycle_state="RUNNING",
        operating_system="Ubuntu",
        operating_system_version="22.04",
        vnics=(VnicInfo(public_ip="203.0.113.10"),),
    )
    finding = FindingInfo(
        cve="CVE-2026-31431",
        severity="HIGH",
        finding_id="ocid" + "1.vsshostvulnerability.oc1..abcdefghijklmnopqrstuvwxyz1234567890",
        compartment_id=instance.compartment_id,
        instance_id=instance.id,
    )

    monkeypatch.setattr(cli, "discover_region", lambda config, region: ([instance], [finding], []))
    monkeypatch.setattr(
        ansible_runner,
        "run_ansible",
        lambda config, artifacts: {
            "status": "success",
            "returncode": 0,
            "log": str(output_dir / "remediation.ansible.log"),
            "summary": {
                "hosts_total": 1,
                "attempted": 1,
                "patched": 1,
                "already_current": 0,
                "failed": 0,
                "missing_results": 0,
                "skipped": 0,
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
                }
            ],
        },
    )

    exit_code = cli.main(["remediate", "--config", str(config_path), "--confirm", "--run-updates"])
    stdout = json.loads(capsys.readouterr().out)
    markdown = next(output_dir.glob("showoci-emergency-patch-*.md")).read_text(encoding="utf-8")

    assert exit_code == 0
    assert stdout["remediation_summary"]["patched"] == 1
    assert "## Ansible Remediation Results" in markdown
    assert "abcdefghijklmnopqrstuvwxyz1234567890" not in markdown

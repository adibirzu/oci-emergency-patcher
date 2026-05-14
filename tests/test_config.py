from __future__ import annotations

from argparse import Namespace
from pathlib import Path

from oci_emergency_patcher.config import apply_cli_overrides, app_config_from_dict, validate_config


def test_config_uses_variables_and_validates_missing_cves():
    config = app_config_from_dict({"scope": {"profile": "DEFAULT", "regions": ["eu-frankfurt-1"]}})

    assert config.scope.profile == "DEFAULT"
    assert validate_config(config, command="scan") == ["campaign.cves"]


def test_remediate_requires_ssh_key_when_updates_enabled():
    config = app_config_from_dict(
        {
            "campaign": {"cves": ["CVE-2026-31431"]},
            "remediation": {"run_updates": True, "ssh": {"private_key_path": ""}},
        }
    )

    assert "remediation.ssh.private_key_path" in validate_config(config, command="remediate")


def test_config_accepts_multiple_cves_and_integration_flags():
    config = app_config_from_dict(
        {
            "campaign": {"cves": ["CVE-2026-31431", "CVE-2026-43284"]},
            "integrations": {
                "vss": {"include_configuration": True},
                "os_management_hub": {
                    "enrich_scan": True,
                    "package_classification": ["SECURITY", "BUGFIX"],
                    "max_packages_per_instance": 20,
                },
            },
        }
    )

    assert validate_config(config, command="scan") == []
    assert config.integrations.vss.include_configuration is True
    assert config.integrations.os_management_hub.enrich_scan is True
    assert config.integrations.os_management_hub.package_classification == ("SECURITY", "BUGFIX")
    assert config.integrations.os_management_hub.max_packages_per_instance == 20


def test_cli_overrides_cves_from_repeated_flags_and_file(tmp_path: Path):
    cve_file = tmp_path / "cves.txt"
    cve_file.write_text("CVE-2026-43284\nCVE-2026-43500, cve-2026-43284 # duplicate\n", encoding="utf-8")
    config = app_config_from_dict({"campaign": {"cves": ["CVE-2026-31431"]}})
    args = Namespace(
        profile=None,
        auth=None,
        region=None,
        cve=["CVE-2026-99999"],
        cve_file=str(cve_file),
        output_dir=None,
        run_updates=False,
        include_osmh=True,
        include_vss_config=True,
    )

    updated = apply_cli_overrides(config, args)

    assert updated.campaign.cves == ("CVE-2026-43284", "CVE-2026-43500", "CVE-2026-99999")
    assert updated.integrations.os_management_hub.enrich_scan is True
    assert updated.integrations.vss.include_configuration is True


def test_validate_config_rejects_non_cve_ids_for_scan():
    config = app_config_from_dict({"campaign": {"cves": ["ELSA-2026-50253"]}})

    assert validate_config(config, command="scan") == ["campaign.cves invalid: ELSA-2026-50253"]

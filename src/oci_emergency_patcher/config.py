from __future__ import annotations

import argparse
import dataclasses
import json
import re
from pathlib import Path
from typing import Any

from .utils import expand_vars


@dataclasses.dataclass(frozen=True)
class ScopeConfig:
    profile: str = "DEFAULT"
    auth: str = "auto"
    config_file: str = "~/.oci/config"
    regions: tuple[str, ...] = ("eu-frankfurt-1",)
    compartment_ids: tuple[str, ...] = ()
    include_subcompartments: bool = True


@dataclasses.dataclass(frozen=True)
class CampaignConfig:
    name: str = "Emergency patching"
    cves: tuple[str, ...] = ()
    severity_filter: tuple[str, ...] = ("HIGH", "CRITICAL")


@dataclasses.dataclass(frozen=True)
class SshConfig:
    private_key_path: str = ""
    users: tuple[str, ...] = ("opc", "ubuntu", "oracle", "cloud-user")
    connect_timeout_seconds: int = 20


@dataclasses.dataclass(frozen=True)
class AccessConfig:
    auto_select_public_jump_host: bool = True
    jump_host_name_patterns: tuple[str, ...] = ("jump", "bastion")
    use_oci_bastion_service: bool = True
    console_connection_guidance: bool = True


@dataclasses.dataclass(frozen=True)
class RemediationConfig:
    environment_type: str = "demo"
    start_stopped: bool = False
    stop_started: bool = True
    run_updates: bool = False
    reboot: bool = True
    package_manager_policy: str = "full-os-update"
    ssh: SshConfig = dataclasses.field(default_factory=SshConfig)
    access: AccessConfig = dataclasses.field(default_factory=AccessConfig)


@dataclasses.dataclass(frozen=True)
class OutputConfig:
    directory: str = "var/reports"
    mask_ocids: bool = True
    showoci_markdown: bool = True
    json: bool = True


@dataclasses.dataclass(frozen=True)
class CloudAgentConfig:
    desired_plugins: tuple[str, ...] = (
        "Vulnerability Scanning",
        "OS Management Hub Agent",
        "Cloud Guard Workload Protection",
        "Compute Instance Monitoring",
        "Compute Instance Run Command",
    )


@dataclasses.dataclass(frozen=True)
class VssIntegrationConfig:
    include_configuration: bool = False


@dataclasses.dataclass(frozen=True)
class OsManagementHubConfig:
    enrich_scan: bool = False
    include_package_details: bool = True
    package_classification: tuple[str, ...] = ("SECURITY",)
    max_packages_per_instance: int = 50


@dataclasses.dataclass(frozen=True)
class IntegrationsConfig:
    vss: VssIntegrationConfig = dataclasses.field(default_factory=VssIntegrationConfig)
    os_management_hub: OsManagementHubConfig = dataclasses.field(default_factory=OsManagementHubConfig)


@dataclasses.dataclass(frozen=True)
class AppConfig:
    scope: ScopeConfig = dataclasses.field(default_factory=ScopeConfig)
    campaign: CampaignConfig = dataclasses.field(default_factory=CampaignConfig)
    remediation: RemediationConfig = dataclasses.field(default_factory=RemediationConfig)
    cloud_agent: CloudAgentConfig = dataclasses.field(default_factory=CloudAgentConfig)
    integrations: IntegrationsConfig = dataclasses.field(default_factory=IntegrationsConfig)
    output: OutputConfig = dataclasses.field(default_factory=OutputConfig)


def load_config(path: str | Path) -> AppConfig:
    config_path = Path(path).expanduser()
    raw = config_path.read_text(encoding="utf-8")
    if config_path.suffix.lower() == ".json":
        data = json.loads(raw)
    else:
        import yaml

        data = yaml.safe_load(raw) or {}
    return app_config_from_dict(expand_vars(data))


def app_config_from_dict(data: dict[str, Any]) -> AppConfig:
    scope = data.get("scope") or {}
    campaign = data.get("campaign") or {}
    remediation = data.get("remediation") or {}
    cloud_agent = data.get("cloud_agent") or {}
    integrations = data.get("integrations") or {}
    vss_integration = integrations.get("vss") or {}
    osmh_integration = integrations.get("os_management_hub") or {}
    ssh = remediation.get("ssh") or {}
    access = remediation.get("access") or {}
    output = data.get("output") or {}

    return AppConfig(
        scope=ScopeConfig(
            profile=str(scope.get("profile") or "DEFAULT"),
            auth=str(scope.get("auth") or "auto"),
            config_file=str(scope.get("config_file") or "~/.oci/config"),
            regions=tuple(_as_list(scope.get("regions") or ["eu-frankfurt-1"])),
            compartment_ids=tuple(_as_list(scope.get("compartment_ids") or [])),
            include_subcompartments=bool(scope.get("include_subcompartments", True)),
        ),
        campaign=CampaignConfig(
            name=str(campaign.get("name") or "Emergency patching"),
            cves=tuple(_as_list(campaign.get("cves") or [])),
            severity_filter=tuple(_as_list(campaign.get("severity_filter") or ["HIGH", "CRITICAL"])),
        ),
        remediation=RemediationConfig(
            environment_type=str(remediation.get("environment_type") or "demo"),
            start_stopped=bool(remediation.get("start_stopped", False)),
            stop_started=bool(remediation.get("stop_started", True)),
            run_updates=bool(remediation.get("run_updates", False)),
            reboot=bool(remediation.get("reboot", True)),
            package_manager_policy=str(remediation.get("package_manager_policy") or "full-os-update"),
            ssh=SshConfig(
                private_key_path=str(ssh.get("private_key_path") or ""),
                users=tuple(_as_list(ssh.get("users") or ["opc", "ubuntu", "oracle", "cloud-user"])),
                connect_timeout_seconds=int(ssh.get("connect_timeout_seconds") or 20),
            ),
            access=AccessConfig(
                auto_select_public_jump_host=bool(access.get("auto_select_public_jump_host", True)),
                jump_host_name_patterns=tuple(_as_list(access.get("jump_host_name_patterns") or ["jump", "bastion"])),
                use_oci_bastion_service=bool(access.get("use_oci_bastion_service", True)),
                console_connection_guidance=bool(access.get("console_connection_guidance", True)),
            ),
        ),
        cloud_agent=CloudAgentConfig(
            desired_plugins=tuple(
                _as_list(
                    cloud_agent.get("desired_plugins")
                    or [
                        "Vulnerability Scanning",
                        "OS Management Hub Agent",
                        "Cloud Guard Workload Protection",
                        "Compute Instance Monitoring",
                        "Compute Instance Run Command",
                    ]
                )
            )
        ),
        integrations=IntegrationsConfig(
            vss=VssIntegrationConfig(
                include_configuration=bool(vss_integration.get("include_configuration", False)),
            ),
            os_management_hub=OsManagementHubConfig(
                enrich_scan=bool(osmh_integration.get("enrich_scan", False)),
                include_package_details=bool(osmh_integration.get("include_package_details", True)),
                package_classification=tuple(
                    _as_list(osmh_integration.get("package_classification") or ["SECURITY"])
                ),
                max_packages_per_instance=int(osmh_integration.get("max_packages_per_instance") or 50),
            ),
        ),
        output=OutputConfig(
            directory=str(output.get("directory") or "var/reports"),
            mask_ocids=bool(output.get("mask_ocids", True)),
            showoci_markdown=bool(output.get("showoci_markdown", True)),
            json=bool(output.get("json", True)),
        ),
    )


def validate_config(config: AppConfig, *, command: str) -> list[str]:
    missing: list[str] = []
    if command in {"scan", "plan", "remediate"} and not config.campaign.cves:
        missing.append("campaign.cves")
    invalid_cves = [cve for cve in config.campaign.cves if not _is_cve(cve)]
    if command in {"scan", "plan", "remediate"} and invalid_cves:
        missing.append(f"campaign.cves invalid: {', '.join(invalid_cves)}")
    if not config.scope.regions:
        missing.append("scope.regions")
    if command in {"remediate", "patch-instance"} and config.remediation.run_updates and not config.remediation.ssh.private_key_path:
        missing.append("remediation.ssh.private_key_path")
    if command in {"remediate", "patch-instance"} and config.remediation.environment_type.lower() == "production":
        missing.append("remediation.environment_type must not be production; use OCI OS Management Hub")
    return missing


def apply_cli_overrides(config: AppConfig, args: argparse.Namespace) -> AppConfig:
    scope = config.scope
    campaign = config.campaign
    output = config.output
    remediation = config.remediation

    if getattr(args, "profile", None):
        scope = dataclasses.replace(scope, profile=args.profile)
    if getattr(args, "auth", None):
        scope = dataclasses.replace(scope, auth=args.auth)
    if getattr(args, "region", None):
        scope = dataclasses.replace(scope, regions=tuple(args.region))
    selected_cves = _selected_cves_from_cli(args)
    if selected_cves:
        campaign = dataclasses.replace(campaign, cves=tuple(selected_cves))
    if getattr(args, "output_dir", None):
        output = dataclasses.replace(output, directory=args.output_dir)
    if getattr(args, "run_updates", False):
        remediation = dataclasses.replace(remediation, run_updates=True)
    if getattr(args, "include_osmh", False):
        integrations = dataclasses.replace(
            config.integrations,
            os_management_hub=dataclasses.replace(config.integrations.os_management_hub, enrich_scan=True),
        )
        config = dataclasses.replace(config, integrations=integrations)
    if getattr(args, "include_vss_config", False):
        integrations = dataclasses.replace(
            config.integrations,
            vss=dataclasses.replace(config.integrations.vss, include_configuration=True),
        )
        config = dataclasses.replace(config, integrations=integrations)

    return dataclasses.replace(config, scope=scope, campaign=campaign, output=output, remediation=remediation)


def prompt_for_missing(config: AppConfig, missing: list[str]) -> AppConfig:
    scope = config.scope
    campaign = config.campaign
    remediation = config.remediation
    ssh = remediation.ssh

    if "campaign.cves" in missing:
        raw = input("CVEs to scan, comma separated: ").strip()
        campaign = dataclasses.replace(campaign, cves=tuple(part.strip() for part in raw.split(",") if part.strip()))
    if "scope.regions" in missing:
        raw = input("OCI regions, comma separated: ").strip()
        scope = dataclasses.replace(scope, regions=tuple(part.strip() for part in raw.split(",") if part.strip()))
    if "remediation.ssh.private_key_path" in missing:
        raw = input("SSH private key path for OS update access: ").strip()
        ssh = dataclasses.replace(ssh, private_key_path=raw)
        remediation = dataclasses.replace(remediation, ssh=ssh)

    return dataclasses.replace(config, scope=scope, campaign=campaign, remediation=remediation)


def _as_list(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value] if value else []
    return [str(item) for item in value if str(item)]


def _selected_cves_from_cli(args: argparse.Namespace) -> list[str]:
    values: list[str] = []
    if getattr(args, "cve_file", None):
        values.extend(_read_cve_file(Path(args.cve_file)))
    if getattr(args, "cve", None):
        values.extend(args.cve)
    return _normalize_cves(values)


def _read_cve_file(path: Path) -> list[str]:
    text = path.expanduser().read_text(encoding="utf-8")
    values: list[str] = []
    for line in text.splitlines():
        clean = line.split("#", 1)[0].strip()
        if clean:
            values.extend(re.split(r"[\s,]+", clean))
    return values


def _normalize_cves(values: list[str]) -> list[str]:
    seen: set[str] = set()
    normalized: list[str] = []
    for value in values:
        cve = value.strip().upper()
        if not cve or cve.startswith("#"):
            continue
        if cve not in seen:
            normalized.append(cve)
            seen.add(cve)
    return normalized


def _is_cve(value: str) -> bool:
    return bool(re.fullmatch(r"CVE-\d{4}-\d{4,}", value.strip().upper()))

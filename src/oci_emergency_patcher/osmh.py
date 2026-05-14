from __future__ import annotations

from typing import Any

from .auth import resolve_oci_auth
from .config import AppConfig
from .models import InstanceInfo
from .utils import list_call_items


def discover_osmh_region(config: AppConfig, region: str, instances: list[InstanceInfo]) -> dict[str, Any]:
    import oci

    auth = resolve_oci_auth(
        auth=config.scope.auth,
        profile=config.scope.profile,
        config_file=config.scope.config_file,
        region=region,
    )
    client_kwargs: dict[str, Any] = {"retry_strategy": oci.retry.DEFAULT_RETRY_STRATEGY}
    if auth.signer is not None:
        client_kwargs["signer"] = auth.signer
    client = oci.os_management_hub.ManagedInstanceClient(auth.config, **client_kwargs)

    return build_osmh_report(
        client,
        instances,
        selected_cves=config.campaign.cves,
        package_classification=config.integrations.os_management_hub.package_classification,
        include_package_details=config.integrations.os_management_hub.include_package_details,
        max_packages_per_instance=config.integrations.os_management_hub.max_packages_per_instance,
    )


def build_osmh_report(
    client: Any,
    instances: list[InstanceInfo],
    *,
    selected_cves: tuple[str, ...],
    package_classification: tuple[str, ...],
    include_package_details: bool,
    max_packages_per_instance: int,
) -> dict[str, Any]:
    errors: list[dict[str, str]] = []
    managed = _list_managed_instances(client, {instance.compartment_id for instance in instances}, errors)
    by_id = {str(getattr(item, "id", "") or ""): item for item in managed}
    by_name = {
        (str(getattr(item, "compartment_id", "") or ""), str(getattr(item, "display_name", "") or "")): item
        for item in managed
    }

    rows: list[dict[str, Any]] = []
    for instance in sorted(instances, key=lambda item: (item.region, item.compartment_id, item.name)):
        managed_instance = by_id.get(instance.id) or by_name.get((instance.compartment_id, instance.name))
        if managed_instance is None:
            rows.append(_not_onboarded_row(instance))
            continue
        rows.append(
            _managed_row(
                client,
                instance,
                managed_instance,
                selected_cves=selected_cves,
                package_classification=package_classification,
                include_package_details=include_package_details,
                max_packages_per_instance=max_packages_per_instance,
                errors=errors,
            )
        )

    return {
        "region": instances[0].region if instances else "",
        "summary": {
            "instances_seen": len(instances),
            "managed": sum(1 for row in rows if row["osmh_status"] != "not_onboarded"),
            "not_onboarded": sum(1 for row in rows if row["osmh_status"] == "not_onboarded"),
            "security_updates_available": sum(1 for row in rows if int(row.get("security_updates_available") or 0) > 0),
            "matching_cve_packages": sum(1 for row in rows if int(row.get("matching_cve_packages") or 0) > 0),
            "reboot_required": sum(1 for row in rows if bool(row.get("is_reboot_required"))),
        },
        "managed_instances": rows,
        "errors": errors,
    }


def _list_managed_instances(client: Any, compartment_ids: set[str], errors: list[dict[str, str]]) -> list[Any]:
    managed: list[Any] = []
    for compartment_id in sorted(compartment_ids):
        if not compartment_id:
            continue
        try:
            managed.extend(list_call_items(client.list_managed_instances, compartment_id=compartment_id, limit=1000))
        except Exception as exc:
            errors.append(
                {
                    "service": "os_management_hub",
                    "compartment_id": compartment_id,
                    "error": f"{type(exc).__name__}: {exc}",
                }
            )
    return managed


def _not_onboarded_row(instance: InstanceInfo) -> dict[str, Any]:
    return {
        "instance_id": instance.id,
        "display_name": instance.name,
        "compartment_id": instance.compartment_id,
        "region": instance.region,
        "os": instance.os_label,
        "state": instance.lifecycle_state,
        "osmh_status": "not_onboarded",
        "recommended_action": "Enable OS Management Hub Agent and register this instance before production patch jobs.",
        "managed_instance_id": "",
        "updates_available": 0,
        "security_updates_available": 0,
        "matching_cve_packages": 0,
        "is_reboot_required": False,
        "packages": [],
    }


def _managed_row(
    client: Any,
    instance: InstanceInfo,
    managed_instance: Any,
    *,
    selected_cves: tuple[str, ...],
    package_classification: tuple[str, ...],
    include_package_details: bool,
    max_packages_per_instance: int,
    errors: list[dict[str, str]],
) -> dict[str, Any]:
    managed_instance_id = str(getattr(managed_instance, "id", "") or "")
    detail = _get_managed_instance(client, managed_instance_id, errors) or managed_instance
    packages = (
        _list_matching_packages(
            client,
            managed_instance_id,
            selected_cves=selected_cves,
            package_classification=package_classification,
            max_packages_per_instance=max_packages_per_instance,
            errors=errors,
        )
        if include_package_details and managed_instance_id
        else []
    )
    security_updates = int(getattr(detail, "security_updates_available", 0) or 0)
    updates_available = int(getattr(detail, "updates_available", 0) or 0)
    return {
        "instance_id": instance.id,
        "display_name": instance.name,
        "compartment_id": instance.compartment_id,
        "region": instance.region,
        "os": instance.os_label,
        "state": instance.lifecycle_state,
        "osmh_status": _osmh_status(detail, security_updates, packages),
        "recommended_action": _recommended_action(detail, security_updates, packages),
        "managed_instance_id": managed_instance_id,
        "managed_display_name": str(getattr(detail, "display_name", "") or ""),
        "managed_status": str(getattr(detail, "status", "") or ""),
        "os_family": str(getattr(detail, "os_family", "") or ""),
        "os_name": str(getattr(detail, "os_name", "") or ""),
        "os_version": str(getattr(detail, "os_version", "") or ""),
        "os_kernel_version": str(getattr(detail, "os_kernel_version", "") or ""),
        "ksplice_effective_kernel_version": str(getattr(detail, "ksplice_effective_kernel_version", "") or ""),
        "updates_available": updates_available,
        "security_updates_available": security_updates,
        "matching_cve_packages": len(packages),
        "is_reboot_required": bool(getattr(detail, "is_reboot_required", False)),
        "managed_instance_group": _id_name(getattr(detail, "managed_instance_group", None)),
        "lifecycle_environment": _id_name(getattr(detail, "lifecycle_environment", None)),
        "lifecycle_stage": _id_name(getattr(detail, "lifecycle_stage", None)),
        "packages": packages,
    }


def _get_managed_instance(client: Any, managed_instance_id: str, errors: list[dict[str, str]]) -> Any | None:
    try:
        return client.get_managed_instance(managed_instance_id).data
    except Exception as exc:
        errors.append(
            {
                "service": "os_management_hub",
                "managed_instance_id": managed_instance_id,
                "error": f"{type(exc).__name__}: {exc}",
            }
        )
        return None


def _list_matching_packages(
    client: Any,
    managed_instance_id: str,
    *,
    selected_cves: tuple[str, ...],
    package_classification: tuple[str, ...],
    max_packages_per_instance: int,
    errors: list[dict[str, str]],
) -> list[dict[str, Any]]:
    selected = {cve.upper() for cve in selected_cves}
    try:
        packages = list_call_items(
            client.list_managed_instance_updatable_packages,
            managed_instance_id,
            classification_type=list(package_classification),
            limit=max_packages_per_instance,
        )
    except Exception as exc:
        errors.append(
            {
                "service": "os_management_hub",
                "managed_instance_id": managed_instance_id,
                "error": f"{type(exc).__name__}: {exc}",
            }
        )
        return []

    rows: list[dict[str, Any]] = []
    for package in packages:
        related_cves = [str(cve).upper() for cve in (getattr(package, "related_cves", None) or [])]
        if selected and not selected.intersection(related_cves):
            continue
        rows.append(
            {
                "name": str(getattr(package, "name", "") or getattr(package, "display_name", "") or ""),
                "version": str(getattr(package, "version", "") or ""),
                "installed_version": str(getattr(package, "installed_version", "") or ""),
                "architecture": str(getattr(package, "architecture", "") or ""),
                "package_classification": str(getattr(package, "package_classification", "") or ""),
                "update_type": str(getattr(package, "update_type", "") or ""),
                "errata": list(getattr(package, "errata", None) or []),
                "related_cves": related_cves,
            }
        )
    return rows


def _osmh_status(detail: Any, security_updates: int, packages: list[dict[str, Any]]) -> str:
    status = str(getattr(detail, "status", "") or "").upper()
    if status and status != "NORMAL":
        return f"managed_{status.lower()}"
    if packages:
        return "managed_matching_cve_updates_available"
    if security_updates > 0:
        return "managed_security_updates_available"
    return "managed_no_security_updates_reported"


def _recommended_action(detail: Any, security_updates: int, packages: list[dict[str, Any]]) -> str:
    if packages:
        return "Use OCI OS Management Hub to create an update job for the matching CVE-related packages."
    if security_updates > 0:
        return "Use OCI OS Management Hub to review and apply available security updates."
    if bool(getattr(detail, "is_reboot_required", False)):
        return "Schedule a reboot through approved operations after confirming applied updates."
    return "No OS Management Hub security updates were reported for the selected CVEs."


def _id_name(value: Any) -> dict[str, str]:
    if value is None:
        return {"id": "", "display_name": ""}
    return {
        "id": str(getattr(value, "id", "") or ""),
        "display_name": str(getattr(value, "display_name", "") or getattr(value, "name", "") or ""),
    }

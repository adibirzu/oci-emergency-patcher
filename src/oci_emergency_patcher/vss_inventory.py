from __future__ import annotations

from typing import Any

from .auth import resolve_oci_auth
from .config import AppConfig
from .utils import list_call_items


def discover_vss_configuration(config: AppConfig, region: str, compartment_ids: set[str]) -> dict[str, Any]:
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
    client = oci.vulnerability_scanning.VulnerabilityScanningClient(auth.config, **client_kwargs)

    return build_vss_configuration_report(client, region=region, compartment_ids=compartment_ids)


def build_vss_configuration_report(client: Any, *, region: str, compartment_ids: set[str]) -> dict[str, Any]:
    compartments: list[dict[str, Any]] = []
    errors: list[dict[str, str]] = []
    for compartment_id in sorted(compartment_ids):
        if not compartment_id:
            continue
        recipes = _list_vss_items(client.list_host_scan_recipes, compartment_id, "host_scan_recipes", errors)
        targets = _list_vss_items(client.list_host_scan_targets, compartment_id, "host_scan_targets", errors)
        compartments.append(
            {
                "compartment_id": compartment_id,
                "host_scan_recipes": [_scan_recipe_dict(item) for item in recipes],
                "host_scan_targets": [_scan_target_dict(item) for item in targets],
            }
        )
    return {
        "region": region,
        "summary": {
            "compartments": len(compartments),
            "host_scan_recipes": sum(len(item["host_scan_recipes"]) for item in compartments),
            "host_scan_targets": sum(len(item["host_scan_targets"]) for item in compartments),
            "active_host_scan_targets": sum(
                1
                for item in compartments
                for target in item["host_scan_targets"]
                if str(target.get("lifecycle_state") or "").upper() == "ACTIVE"
            ),
        },
        "compartments": compartments,
        "errors": errors,
    }


def _list_vss_items(call: Any, compartment_id: str, resource_name: str, errors: list[dict[str, str]]) -> list[Any]:
    try:
        return list_call_items(call, compartment_id, limit=1000)
    except Exception as exc:
        errors.append(
            {
                "service": "vulnerability_scanning",
                "resource": resource_name,
                "compartment_id": compartment_id,
                "error": f"{type(exc).__name__}: {exc}",
            }
        )
        return []


def _scan_recipe_dict(item: Any) -> dict[str, Any]:
    return {
        "id": str(getattr(item, "id", "") or ""),
        "display_name": str(getattr(item, "display_name", "") or ""),
        "lifecycle_state": str(getattr(item, "lifecycle_state", "") or ""),
        "agent_settings": _object_dict(getattr(item, "agent_settings", None)),
        "port_settings": _object_dict(getattr(item, "port_settings", None)),
        "schedule": _object_dict(getattr(item, "schedule", None)),
    }


def _scan_target_dict(item: Any) -> dict[str, Any]:
    return {
        "id": str(getattr(item, "id", "") or ""),
        "display_name": str(getattr(item, "display_name", "") or ""),
        "lifecycle_state": str(getattr(item, "lifecycle_state", "") or ""),
        "target_compartment_id": str(getattr(item, "target_compartment_id", "") or ""),
        "host_scan_recipe_id": str(getattr(item, "host_scan_recipe_id", "") or ""),
        "description": str(getattr(item, "description", "") or ""),
    }


def _object_dict(value: Any) -> dict[str, Any]:
    if value is None:
        return {}
    data: dict[str, Any] = {}
    attribute_map = getattr(value, "attribute_map", None) or {}
    for attr, wire_name in attribute_map.items():
        item = getattr(value, attr, None)
        if item not in (None, "", [], {}):
            data[str(wire_name)] = item
    return data

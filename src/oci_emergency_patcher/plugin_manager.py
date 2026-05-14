from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .auth import resolve_oci_auth
from .config import AppConfig
from .utils import list_items, mask_ocid


@dataclass(frozen=True)
class PluginUpdateResult:
    profile: str
    region: str
    instance_id: str
    display_name: str
    lifecycle_state: str
    enabled_plugins: tuple[str, ...]
    already_enabled: bool
    status: str
    error: str = ""


def enable_cloud_agent_plugins(config: AppConfig) -> list[PluginUpdateResult]:
    results: list[PluginUpdateResult] = []
    for region in config.scope.regions:
        results.extend(_enable_region(config, region))
    return results


def _enable_region(config: AppConfig, region: str) -> list[PluginUpdateResult]:
    import oci
    from oci.resource_search.models import StructuredSearchDetails

    auth = resolve_oci_auth(
        auth=config.scope.auth,
        profile=config.scope.profile,
        config_file=config.scope.config_file,
        region=region,
    )
    kwargs = {"retry_strategy": oci.retry.DEFAULT_RETRY_STRATEGY}
    if auth.signer is not None:
        kwargs["signer"] = auth.signer
    search = oci.resource_search.ResourceSearchClient(auth.config, **kwargs)
    compute = oci.core.ComputeClient(auth.config, **kwargs)

    response = search.search_resources(StructuredSearchDetails(type="Structured", query="query instance resources"), limit=1000)
    compartment_filter = set(config.scope.compartment_ids)
    results: list[PluginUpdateResult] = []
    for item in list_items(response.data):
        state = str(getattr(item, "lifecycle_state", "") or "").upper()
        if state == "TERMINATED":
            continue
        compartment_id = getattr(item, "compartment_id", "") or ""
        if compartment_filter and compartment_id not in compartment_filter:
            continue
        instance_id = getattr(item, "identifier", "") or ""
        parts = instance_id.split(".")
        item_region = parts[3] if len(parts) >= 4 and parts[3] else region
        if item_region != region:
            continue
        try:
            instance = compute.get_instance(instance_id).data
            agent_config = _build_agent_config(instance.agent_config, config.cloud_agent.desired_plugins)
            already_enabled = _has_plugins(instance.agent_config, config.cloud_agent.desired_plugins)
            if already_enabled:
                status = "already_enabled"
            else:
                compute.update_instance(
                    instance_id,
                    oci.core.models.UpdateInstanceDetails(agent_config=agent_config),
                )
                status = "updated"
            results.append(
                PluginUpdateResult(
                    profile=config.scope.profile,
                    region=region,
                    instance_id=mask_ocid(instance_id),
                    display_name=getattr(instance, "display_name", "") or getattr(item, "display_name", ""),
                    lifecycle_state=getattr(instance, "lifecycle_state", "") or state,
                    enabled_plugins=tuple(config.cloud_agent.desired_plugins),
                    already_enabled=already_enabled,
                    status=status,
                )
            )
        except Exception as exc:
            results.append(
                PluginUpdateResult(
                    profile=config.scope.profile,
                    region=region,
                    instance_id=mask_ocid(instance_id),
                    display_name=getattr(item, "display_name", "") or "",
                    lifecycle_state=state,
                    enabled_plugins=tuple(config.cloud_agent.desired_plugins),
                    already_enabled=False,
                    status="error",
                    error=f"{type(exc).__name__}: {exc}",
                )
            )
    return results


def _has_plugins(agent_config: Any, desired_plugins: tuple[str, ...]) -> bool:
    states = {
        getattr(plugin, "name", ""): getattr(plugin, "desired_state", "")
        for plugin in getattr(agent_config, "plugins_config", None) or []
    }
    return all(states.get(name) == "ENABLED" for name in desired_plugins)


def _build_agent_config(current: Any, desired_plugins: tuple[str, ...]) -> Any:
    from oci.core.models import InstanceAgentPluginConfigDetails, UpdateInstanceAgentConfigDetails

    desired = set(desired_plugins)
    next_plugins = []
    seen = set()
    for plugin in getattr(current, "plugins_config", None) or []:
        name = getattr(plugin, "name", "")
        seen.add(name)
        desired_state = "ENABLED" if name in desired else getattr(plugin, "desired_state", "")
        next_plugins.append(InstanceAgentPluginConfigDetails(name=name, desired_state=desired_state))
    for name in desired_plugins:
        if name not in seen:
            next_plugins.append(InstanceAgentPluginConfigDetails(name=name, desired_state="ENABLED"))
    return UpdateInstanceAgentConfigDetails(
        is_management_disabled=False,
        is_monitoring_disabled=False,
        are_all_plugins_disabled=False,
        plugins_config=next_plugins,
    )


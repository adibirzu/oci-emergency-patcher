from __future__ import annotations

from typing import Any

from .auth import resolve_oci_auth
from .config import AppConfig
from .utils import mask_ocid


def start_instances_for_plan(config: AppConfig, plan: list[dict[str, Any]]) -> list[dict[str, str]]:
    return _change_instances(config, plan, from_state="STOPPED", action="START", wanted_state="RUNNING")


def stop_started_instances(config: AppConfig, started: list[dict[str, str]]) -> list[dict[str, str]]:
    plan = [{"instance_id": item["instance_id"], "display_name": item.get("display_name", "")} for item in started]
    return _change_instances(config, plan, from_state="RUNNING", action="STOP", wanted_state="STOPPED")


def _change_instances(
    config: AppConfig,
    plan: list[dict[str, Any]],
    *,
    from_state: str,
    action: str,
    wanted_state: str,
) -> list[dict[str, str]]:
    import time
    import oci

    changed: list[dict[str, str]] = []
    by_region: dict[str, list[dict[str, Any]]] = {}
    for item in plan:
        instance_id = str(item.get("instance_id") or "")
        if not instance_id.startswith("ocid1.instance."):
            continue
        region = str(item.get("region") or _region_from_ocid(instance_id) or config.scope.regions[0])
        by_region.setdefault(region, []).append(item)

    for region, items in by_region.items():
        auth = resolve_oci_auth(
            auth=config.scope.auth,
            profile=config.scope.profile,
            config_file=config.scope.config_file,
            region=region,
        )
        kwargs = {"retry_strategy": oci.retry.DEFAULT_RETRY_STRATEGY}
        if auth.signer is not None:
            kwargs["signer"] = auth.signer
        compute = oci.core.ComputeClient(auth.config, **kwargs)
        pending: list[dict[str, Any]] = []
        for item in items:
            instance_id = str(item["instance_id"])
            instance = compute.get_instance(instance_id).data
            if getattr(instance, "lifecycle_state", "") != from_state:
                continue
            compute.instance_action(instance_id, action)
            row = {
                "instance_id": instance_id,
                "instance_id_masked": mask_ocid(instance_id),
                "display_name": getattr(instance, "display_name", "") or str(item.get("display_name") or ""),
                "action": action,
                "initial_state": from_state,
                "region": region,
            }
            changed.append(row)
            pending.append(row)

        deadline = time.time() + 1200
        while pending and time.time() < deadline:
            next_pending = []
            for row in pending:
                state = compute.get_instance(row["instance_id"]).data.lifecycle_state
                row["current_state"] = state
                if state != wanted_state:
                    next_pending.append(row)
            pending = next_pending
            if pending:
                time.sleep(20)
    return changed


def _region_from_ocid(instance_id: str) -> str:
    parts = instance_id.split(".")
    return parts[3] if len(parts) >= 4 else ""


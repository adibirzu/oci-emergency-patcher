from __future__ import annotations

from collections import defaultdict
from typing import Any

from .auth import resolve_oci_auth
from .config import AppConfig
from .models import FindingInfo, InstanceInfo, VnicInfo
from .utils import list_call_items


def discover_region(config: AppConfig, region: str) -> tuple[list[InstanceInfo], list[FindingInfo], list[dict[str, str]]]:
    import oci

    auth = resolve_oci_auth(
        auth=config.scope.auth,
        profile=config.scope.profile,
        config_file=config.scope.config_file,
        region=region,
    )
    retry = oci.retry.DEFAULT_RETRY_STRATEGY
    client_kwargs = {"retry_strategy": retry}
    if auth.signer is not None:
        client_kwargs["signer"] = auth.signer
    search = oci.resource_search.ResourceSearchClient(auth.config, **client_kwargs)
    compute = oci.core.ComputeClient(auth.config, **client_kwargs)
    network = oci.core.VirtualNetworkClient(auth.config, **client_kwargs)
    vss = oci.vulnerability_scanning.VulnerabilityScanningClient(auth.config, **client_kwargs)

    instances = _discover_instances(search, compute, network, region, set(config.scope.compartment_ids))
    compartments = set(config.scope.compartment_ids) or {instance.compartment_id for instance in instances}
    findings, errors = _discover_findings(vss, compute, compartments, config.campaign.cves)
    return instances, findings, errors


def _discover_instances(
    search: Any,
    compute: Any,
    network: Any,
    fallback_region: str,
    compartment_filter: set[str],
) -> list[InstanceInfo]:
    from oci.resource_search.models import StructuredSearchDetails

    details = StructuredSearchDetails(type="Structured", query="query instance resources")
    resources = list_call_items(search.search_resources, details, limit=1000)
    by_region: dict[str, list[Any]] = defaultdict(list)
    for item in resources:
        state = str(getattr(item, "lifecycle_state", "") or "").upper()
        if state == "TERMINATED":
            continue
        compartment_id = getattr(item, "compartment_id", "") or ""
        if compartment_filter and compartment_id not in compartment_filter:
            continue
        instance_id = getattr(item, "identifier", "") or ""
        parts = instance_id.split(".")
        region = parts[3] if len(parts) >= 4 and parts[3] else fallback_region
        if region == fallback_region:
            by_region[region].append(item)

    image_cache: dict[str, tuple[str, str]] = {}
    instances: list[InstanceInfo] = []
    for item in by_region.get(fallback_region, []):
        instance_id = getattr(item, "identifier", "") or ""
        try:
            instance = compute.get_instance(instance_id).data
            source_details = getattr(instance, "source_details", None)
            image_id = getattr(source_details, "image_id", "") or getattr(instance, "image_id", "") or ""
            os_name, os_version = _image_metadata(compute, image_id, image_cache)
            instances.append(
                InstanceInfo(
                    id=instance_id,
                    name=getattr(instance, "display_name", "") or getattr(item, "display_name", "") or instance_id,
                    compartment_id=getattr(instance, "compartment_id", "") or getattr(item, "compartment_id", ""),
                    region=fallback_region,
                    lifecycle_state=getattr(instance, "lifecycle_state", "") or getattr(item, "lifecycle_state", ""),
                    operating_system=os_name,
                    operating_system_version=os_version,
                    vnics=tuple(_list_vnics(compute, network, getattr(instance, "compartment_id", ""), instance_id)),
                )
            )
        except Exception:
            instances.append(
                InstanceInfo(
                    id=instance_id,
                    name=getattr(item, "display_name", "") or instance_id,
                    compartment_id=getattr(item, "compartment_id", ""),
                    region=fallback_region,
                    lifecycle_state=getattr(item, "lifecycle_state", "") or "UNKNOWN",
                )
            )
    return instances


def _image_metadata(compute: Any, image_id: str, cache: dict[str, tuple[str, str]]) -> tuple[str, str]:
    if not image_id:
        return "", ""
    if image_id not in cache:
        try:
            image = compute.get_image(image_id).data
            cache[image_id] = (
                getattr(image, "operating_system", "") or "",
                getattr(image, "operating_system_version", "") or "",
            )
        except Exception as exc:
            cache[image_id] = ("", f"image_lookup_failed:{type(exc).__name__}")
    return cache[image_id]


def _list_vnics(compute: Any, network: Any, compartment_id: str, instance_id: str) -> list[VnicInfo]:
    vnics: list[VnicInfo] = []
    try:
        attachments = compute.list_vnic_attachments(compartment_id, instance_id=instance_id, limit=1000).data or []
    except Exception:
        return vnics
    for attachment in attachments:
        try:
            vnic = network.get_vnic(attachment.vnic_id).data
            vcn_id = ""
            try:
                subnet = network.get_subnet(vnic.subnet_id).data
                vcn_id = getattr(subnet, "vcn_id", "") or ""
            except Exception:
                vcn_id = ""
            vnics.append(
                VnicInfo(
                    private_ip=getattr(vnic, "private_ip", "") or "",
                    public_ip=getattr(vnic, "public_ip", "") or "",
                    subnet_id=getattr(vnic, "subnet_id", "") or "",
                    vcn_id=vcn_id,
                )
            )
        except Exception:
            continue
    return vnics


def _discover_findings(vss: Any, compute: Any, compartments: set[str], cves: tuple[str, ...]) -> tuple[list[FindingInfo], list[dict[str, str]]]:
    findings: list[FindingInfo] = []
    errors: list[dict[str, str]] = []
    for compartment_id in sorted(compartments):
        for cve in cves:
            try:
                vulnerabilities = list_call_items(
                    vss.list_host_vulnerabilities,
                    compartment_id,
                    cve_reference=cve,
                    vulnerability_type="CVE",
                    limit=1000,
                )
                for finding in vulnerabilities:
                    impacted_hosts = list_call_items(vss.list_host_vulnerability_impacted_hosts, finding.id, limit=1000)
                    for host in impacted_hosts:
                        instance_id = getattr(host, "instance_id", "") or ""
                        stale = False
                        stale_reason = ""
                        try:
                            instance = compute.get_instance(instance_id).data
                            if getattr(instance, "lifecycle_state", "") == "TERMINATED":
                                stale = True
                                stale_reason = "compute instance is terminated"
                        except Exception as exc:
                            stale = True
                            stale_reason = f"compute lookup failed: {type(exc).__name__}"
                        findings.append(
                            FindingInfo(
                                cve=cve,
                                severity=getattr(finding, "severity", "") or "",
                                finding_id=getattr(finding, "id", "") or "",
                                compartment_id=getattr(host, "compartment_id", "") or compartment_id,
                                instance_id=instance_id,
                                stale=stale,
                                stale_reason=stale_reason,
                            )
                        )
            except Exception as exc:
                errors.append({"compartment_id": compartment_id, "cve": cve, "error": f"{type(exc).__name__}: {exc}"})
    return findings, errors

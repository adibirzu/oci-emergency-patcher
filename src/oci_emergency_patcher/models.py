from __future__ import annotations

import dataclasses


@dataclasses.dataclass(frozen=True)
class VnicInfo:
    private_ip: str = ""
    public_ip: str = ""
    subnet_id: str = ""
    vcn_id: str = ""


@dataclasses.dataclass(frozen=True)
class InstanceInfo:
    id: str
    name: str
    compartment_id: str
    region: str
    lifecycle_state: str
    operating_system: str = ""
    operating_system_version: str = ""
    vnics: tuple[VnicInfo, ...] = ()

    @property
    def os_label(self) -> str:
        return f"{self.operating_system} {self.operating_system_version}".strip() or "UNKNOWN"

    @property
    def public_ip(self) -> str:
        return next((vnic.public_ip for vnic in self.vnics if vnic.public_ip), "")

    @property
    def private_ip(self) -> str:
        return next((vnic.private_ip for vnic in self.vnics if vnic.private_ip), "")

    @property
    def vcn_id(self) -> str:
        return self.vnics[0].vcn_id if self.vnics else ""


@dataclasses.dataclass(frozen=True)
class FindingInfo:
    cve: str
    severity: str
    finding_id: str
    compartment_id: str
    instance_id: str
    stale: bool = False
    stale_reason: str = ""


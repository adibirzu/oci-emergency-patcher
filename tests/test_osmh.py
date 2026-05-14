from __future__ import annotations

from types import SimpleNamespace

from oci_emergency_patcher.models import InstanceInfo
from oci_emergency_patcher.osmh import build_osmh_report


class Response:
    def __init__(self, data):
        self.data = data


class FakeOsmhClient:
    def __init__(self):
        self.managed = [
            SimpleNamespace(
                id="managed-1",
                display_name="linux1",
                compartment_id="compartment-a",
                status="NORMAL",
            )
        ]

    def list_managed_instances(self, compartment_id, **kwargs):
        return Response(SimpleNamespace(items=[item for item in self.managed if item.compartment_id == compartment_id]))

    def get_managed_instance(self, managed_instance_id):
        return Response(
            SimpleNamespace(
                id=managed_instance_id,
                display_name="linux1",
                status="NORMAL",
                os_family="ORACLE_LINUX_8",
                os_name="Oracle Linux",
                os_version="8",
                os_kernel_version="5.15.0",
                updates_available=3,
                security_updates_available=2,
                is_reboot_required=True,
            )
        )

    def list_managed_instance_updatable_packages(self, managed_instance_id, **kwargs):
        return Response(
            SimpleNamespace(
                items=[
                    SimpleNamespace(
                        name="kernel",
                        version="5.15.1",
                        installed_version="5.15.0",
                        architecture="x86_64",
                        package_classification="SECURITY",
                        update_type="SECURITY",
                        errata=["ELSA-2026-50253"],
                        related_cves=["CVE-2026-31431"],
                    ),
                    SimpleNamespace(
                        name="bash",
                        version="5.1",
                        installed_version="5.0",
                        architecture="x86_64",
                        package_classification="SECURITY",
                        update_type="SECURITY",
                        errata=[],
                        related_cves=["CVE-2026-11111"],
                    ),
                ]
            )
        )


def test_osmh_report_matches_managed_instances_and_cve_related_packages():
    instances = [
        InstanceInfo(
            id="compute-1",
            name="linux1",
            compartment_id="compartment-a",
            region="eu-frankfurt-1",
            lifecycle_state="RUNNING",
            operating_system="Oracle Linux",
            operating_system_version="8",
        ),
        InstanceInfo(
            id="compute-2",
            name="linux2",
            compartment_id="compartment-a",
            region="eu-frankfurt-1",
            lifecycle_state="RUNNING",
            operating_system="Ubuntu",
            operating_system_version="22.04",
        ),
    ]

    report = build_osmh_report(
        FakeOsmhClient(),
        instances,
        selected_cves=("CVE-2026-31431",),
        package_classification=("SECURITY",),
        include_package_details=True,
        max_packages_per_instance=50,
    )

    assert report["summary"]["managed"] == 1
    assert report["summary"]["not_onboarded"] == 1
    assert report["summary"]["security_updates_available"] == 1
    assert report["summary"]["matching_cve_packages"] == 1
    assert report["summary"]["reboot_required"] == 1
    assert report["managed_instances"][0]["osmh_status"] == "managed_matching_cve_updates_available"
    assert report["managed_instances"][0]["packages"][0]["name"] == "kernel"
    assert report["managed_instances"][1]["osmh_status"] == "not_onboarded"

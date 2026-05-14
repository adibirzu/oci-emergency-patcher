from __future__ import annotations

from types import SimpleNamespace

from oci_emergency_patcher.vss_inventory import build_vss_configuration_report


class Response:
    def __init__(self, data):
        self.data = data


class FakeVssClient:
    def list_host_scan_recipes(self, compartment_id, **kwargs):
        return Response(
            SimpleNamespace(
                items=[
                    SimpleNamespace(
                        id="recipe-1",
                        display_name="daily-linux",
                        lifecycle_state="ACTIVE",
                        agent_settings=SimpleNamespace(
                            attribute_map={"scan_level": "scanLevel"},
                            scan_level="STANDARD",
                        ),
                        port_settings=None,
                        schedule=None,
                    )
                ]
            )
        )

    def list_host_scan_targets(self, compartment_id, **kwargs):
        return Response(
            SimpleNamespace(
                items=[
                    SimpleNamespace(
                        id="target-1",
                        display_name="linux-target",
                        lifecycle_state="ACTIVE",
                        target_compartment_id=compartment_id,
                        host_scan_recipe_id="recipe-1",
                        description="",
                    )
                ]
            )
        )


def test_vss_configuration_report_lists_scan_recipes_and_targets():
    report = build_vss_configuration_report(
        FakeVssClient(),
        region="eu-frankfurt-1",
        compartment_ids={"compartment-a"},
    )

    assert report["summary"] == {
        "compartments": 1,
        "host_scan_recipes": 1,
        "host_scan_targets": 1,
        "active_host_scan_targets": 1,
    }
    assert report["compartments"][0]["host_scan_recipes"][0]["agent_settings"] == {"scanLevel": "STANDARD"}
    assert report["compartments"][0]["host_scan_targets"][0]["host_scan_recipe_id"] == "recipe-1"

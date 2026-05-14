from __future__ import annotations

from oci_emergency_patcher.config import app_config_from_dict
from oci_emergency_patcher.plugin_manager import _build_agent_config, _has_plugins


class Plugin:
    def __init__(self, name: str, desired_state: str):
        self.name = name
        self.desired_state = desired_state


class AgentConfig:
    plugins_config = [
        Plugin("Vulnerability Scanning", "ENABLED"),
        Plugin("OS Management Hub Agent", "DISABLED"),
    ]


def test_plugin_manager_enables_osmh_and_cloud_guard_without_dropping_existing_plugins():
    config = app_config_from_dict({})
    next_config = _build_agent_config(AgentConfig(), config.cloud_agent.desired_plugins)
    states = {plugin.name: plugin.desired_state for plugin in next_config.plugins_config}

    assert states["Vulnerability Scanning"] == "ENABLED"
    assert states["OS Management Hub Agent"] == "ENABLED"
    assert states["Cloud Guard Workload Protection"] == "ENABLED"
    assert states["Compute Instance Monitoring"] == "ENABLED"
    assert not _has_plugins(AgentConfig(), config.cloud_agent.desired_plugins)

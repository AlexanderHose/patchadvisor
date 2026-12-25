"""Eval-only ADK App wrapping root_agent with EnvironmentSimulation."""

import json
from pathlib import Path
import sys

_ROOT = Path(__file__).resolve().parents[2]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

_FIXTURES_DIR = Path(__file__).resolve().parent.parent / "fixtures"

from google.adk.apps import App
from google.adk.tools.environment_simulation import EnvironmentSimulationFactory
from google.adk.tools.environment_simulation.environment_simulation_config import (
    EnvironmentSimulationConfig,
    InjectionConfig,
    ToolSimulationConfig,
)

from remediation_agent.agent import root_agent


def _load_fixture(name: str) -> dict:
    return json.loads((_FIXTURES_DIR / name).read_text())


_SIM_CONFIG = EnvironmentSimulationConfig(
    tool_simulation_configs=[
        ToolSimulationConfig(
            tool_name="get_firewall_rule",
            injection_configs=[
                InjectionConfig(
                    match_args={
                        "project_id": "demo-prod",
                        "firewall_rule_name": "allow-ssh",
                    },
                    injected_response=_load_fixture("firewall_allow_ssh.json"),
                )
            ],
        ),
        ToolSimulationConfig(
            tool_name="list_project_vms",
            injection_configs=[
                InjectionConfig(
                    match_args={"project_id": "demo-prod"},
                    injected_response=_load_fixture("project_vms_demo_prod.json"),
                )
            ],
        ),
    ]
)

app = App(
    name="sim_app",
    root_agent=root_agent,
    plugins=[EnvironmentSimulationFactory.create_plugin(_SIM_CONFIG)],
)
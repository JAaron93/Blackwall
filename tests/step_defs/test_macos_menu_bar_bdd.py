"""BDD steps for tests/features/macos_menu_bar.feature (TASK-F03)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner
from pytest_bdd import given, parsers, scenarios, then, when

from blackwall.cli import cli
from blackwall.models import ToolCallContext, Verdict, VerdictDecision
from blackwall.tray.bridge import TrayBridge
from blackwall.tray.model import ProtectionState, TraySnapshot

scenarios("../features/macos_menu_bar.feature")

REPO_ROOT = Path(__file__).resolve().parents[2]
SWIFT_SOURCE = REPO_ROOT / "macos" / "BlackwallApp" / "Sources" / "BlackwallApp.swift"
SECRET = "BW_SYNTHETIC_MOCK_SECRET_0192"


class TrayBDDState:
    def __init__(self) -> None:
        self.home: Path | None = None
        self.bridge: TrayBridge | None = None
        self.result: Any = None
        self.before: dict[str, Any] = {}


@pytest.fixture()
def state() -> TrayBDDState:
    return TrayBDDState()


@given("an isolated tray home", target_fixture="home")
def given_home(tmp_path: Path, state: TrayBDDState) -> Path:
    home = tmp_path / "home"
    home.mkdir()
    state.home = home
    state.bridge = TrayBridge(home=home)
    return home


@given("the native macOS application source")
def given_swift_source() -> None:
    assert SWIFT_SOURCE.is_file()


@when(parsers.parse('a "{decision}" verdict is published for tool "{tool}"'))
def when_verdict(decision: str, tool: str, state: TrayBDDState) -> None:
    assert state.bridge is not None
    verdict = Verdict(
        decision=VerdictDecision(decision), reasoning=SECRET, confidence_score=0.88
    )
    context = ToolCallContext(tool_name=tool, arguments={"password": SECRET})
    state.bridge.publish_verdict(verdict, context, SECRET)
    state.bridge.publish_status(
        TraySnapshot(
            state=ProtectionState.BLOCKED if decision == "BLOCK" else ProtectionState.QUARANTINE,
            service_running=True,
            signature_count=1,
            recent_incidents=(tool,),
            updated_at="2026-11-29T00:00:00+00:00",
        )
    )


@when(parsers.parse('the user registers the "{tool}" tool configuration'))
def when_register(tool: str, state: TrayBDDState, home: Path) -> None:
    config = home / ".cursor" / "mcp.json"
    config.parent.mkdir(parents=True)
    state.before = {"theme": "dark", "mcpServers": {"existing": {"url": "http://localhost:1"}}}
    config.write_text(json.dumps(state.before))
    state.result = CliRunner().invoke(
        cli, ["tray", "register", "--tool", tool], env={"HOME": str(home)}
    )


@when("the UI contract is inspected")
def when_ui_contract(state: TrayBDDState) -> None:
    state.result = SWIFT_SOURCE.read_text(encoding="utf-8")


@then(parsers.parse('the tray status is "{expected}"'))
def then_status(expected: str, state: TrayBDDState) -> None:
    assert state.bridge is not None
    data = json.loads(state.bridge.status_path.read_text())
    assert data["state"] == expected


@then("the event log contains no credential markers")
def then_no_credentials(state: TrayBDDState) -> None:
    assert state.bridge is not None
    assert SECRET not in state.bridge.events_path.read_text()


@then("the existing configuration keys are preserved")
def then_preserved(state: TrayBDDState, home: Path) -> None:
    assert state.result.exit_code == 0, state.result.output
    data = json.loads((home / ".cursor" / "mcp.json").read_text())
    assert data["theme"] == state.before["theme"]
    assert data["mcpServers"]["existing"] == state.before["mcpServers"]["existing"]


@then('the "blackwall" MCP endpoint is registered')
def then_registered(home: Path) -> None:
    data = json.loads((home / ".cursor" / "mcp.json").read_text())
    assert data["mcpServers"]["blackwall"]["url"].startswith("http://127.0.0.1:9229")


@then("it declares a menu bar extra and native notifications")
def then_ui_contract(state: TrayBDDState) -> None:
    source = str(state.result)
    assert "MenuBarExtra" in source
    assert "UNUserNotificationCenter" in source

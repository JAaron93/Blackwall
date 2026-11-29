"""Unit tests for the macOS menu-bar tray bridge (TASK-F03).

Covers state derivation, sanitized notification payloads, protected IPC files,
one-click MCP registration, and the native Swift app UI contract.
"""

from __future__ import annotations

import json
import stat
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from click.testing import CliRunner

from blackwall.cli import cli
from blackwall.gateway.server import MCPGatewayServer
from blackwall.models import ToolCallContext, Verdict, VerdictDecision
from blackwall.tray import model, notifications, registration
from blackwall.tray.bridge import TrayBridge

REPO_ROOT = Path(__file__).resolve().parents[2]
SWIFT_SOURCE = REPO_ROOT / "macos" / "BlackwallApp" / "Sources" / "BlackwallApp.swift"


def _verdict(decision: VerdictDecision, reasoning: str = "internal detail") -> Verdict:
    return Verdict(decision=decision, reasoning=reasoning, confidence_score=0.91)


class TestTrayStateModel:
    @pytest.mark.parametrize(
        ("running", "decision", "expected"),
        [
            (False, None, model.ProtectionState.OFFLINE),
            (True, None, model.ProtectionState.PROTECTED),
            (True, VerdictDecision.QUARANTINE, model.ProtectionState.QUARANTINE),
            (True, VerdictDecision.BLOCK, model.ProtectionState.BLOCKED),
        ],
    )
    def test_state_derivation(
        self,
        running: bool,
        decision: VerdictDecision | None,
        expected: model.ProtectionState,
    ) -> None:
        assert model.derive_state(running, decision) is expected

    def test_snapshot_serialization_and_menu(self) -> None:
        snapshot = model.TraySnapshot(
            state=model.ProtectionState.BLOCKED,
            service_running=True,
            signature_count=12,
            recent_incidents=("tools/call blocked",),
            updated_at="2026-11-29T00:00:00+00:00",
        )
        payload = json.loads(snapshot.to_json())
        assert payload["state"] == "blocked"
        assert payload["signature_count"] == 12
        labels = [item.label for item in model.build_menu(snapshot)]
        assert any("Running" in label for label in labels)
        assert any("12" in label for label in labels)
        assert any("Quit" in label for label in labels)
        assert any("Claude Desktop" in label for label in labels)


class TestNotificationSanitization:
    def test_block_notification_contains_allowlisted_fields_only(self) -> None:
        payload = notifications.build_notification(
            VerdictDecision.BLOCK,
            tool_name="execute_shell",
            agent_name="Copilot",
            confidence_score=0.93,
        )
        assert payload.title == "Blackwall: Threat blocked"
        assert "execute_shell" in payload.body
        assert "Copilot" in payload.body
        assert "93%" in payload.body

    def test_raw_payload_and_credentials_are_never_in_banner(self) -> None:
        secret = "BW_SYNTHETIC_MOCK_SECRET_0192"
        payload = notifications.build_notification(
            VerdictDecision.QUARANTINE,
            tool_name=f"write_file({secret})",
            agent_name=f"agent-{secret}",
            confidence_score=0.5,
        )
        rendered = f"{payload.title} {payload.body}"
        assert secret not in rendered
        assert "internal detail" not in rendered
        assert "(" not in rendered

    def test_common_credential_formats_are_redacted_from_tool_names(self) -> None:
        google_key = "AIzaSy" + "A" * 33
        github_token = "github_pat_" + "a" * 30
        slack_token = "xoxb-" + "b" * 24
        for secret in (google_key, github_token, slack_token):
            payload = notifications.build_notification(
                VerdictDecision.BLOCK,
                tool_name=f"run_{secret}",
                agent_name="Cursor",
                confidence_score=0.8,
            )
            rendered = f"{payload.title} {payload.body}"
            assert secret not in rendered

    def test_non_finite_score_is_bounded(self) -> None:
        payload = notifications.build_notification(
            VerdictDecision.BLOCK, "tool", "agent", float("nan")
        )
        assert "0%" in payload.body or "100%" in payload.body


class TestTrayBridgeIPC:
    def test_status_and_events_are_written_with_0600_permissions(
        self, tmp_path: Path
    ) -> None:
        bridge = TrayBridge(home=tmp_path)
        snapshot = model.TraySnapshot(
            state=model.ProtectionState.QUARANTINE,
            service_running=True,
            signature_count=3,
            recent_incidents=(),
            updated_at="2026-11-29T00:00:00+00:00",
        )
        status_path = bridge.publish_status(snapshot)
        assert stat.S_IMODE(status_path.stat().st_mode) == 0o600
        assert json.loads(status_path.read_text())["state"] == "quarantine"

        context = ToolCallContext(tool_name="run_command", arguments={})
        payload = bridge.publish_verdict(_verdict(VerdictDecision.BLOCK), context, "agent")
        events = bridge.events()
        assert payload.title == events[-1]["title"]
        assert stat.S_IMODE(bridge.events_path.stat().st_mode) == 0o600
        assert "internal detail" not in bridge.events_path.read_text()

    def test_events_are_bounded(self, tmp_path: Path) -> None:
        bridge = TrayBridge(home=tmp_path)
        context = ToolCallContext(tool_name="tool", arguments={})
        for _ in range(120):
            bridge.publish_verdict(_verdict(VerdictDecision.BLOCK), context)
        assert len(bridge.events()) <= 50


class TestToolRegistration:
    def test_registration_preserves_existing_config(self, tmp_path: Path) -> None:
        target = registration.ToolTarget(
            key="claude-desktop",
            label="Claude Desktop",
            config_path=tmp_path / "claude_desktop_config.json",
        )
        config = target.config_path
        config.write_text(json.dumps({"theme": "dark", "mcpServers": {"other": {"url": "x"}}}))

        result = registration.register_tool(target)
        data = json.loads(result.read_text())
        assert data["theme"] == "dark"
        assert data["mcpServers"]["other"] == {"url": "x"}
        assert data["mcpServers"]["blackwall"]["url"].startswith("http://127.0.0.1:9229")
        assert stat.S_IMODE(result.stat().st_mode) == 0o600

    def test_all_known_targets_are_registerable(self, tmp_path: Path) -> None:
        keys = {target.key for target in registration.KNOWN_TARGETS}
        assert keys == {"antigravity", "warp", "claude-desktop", "cursor"}
        for target in registration.KNOWN_TARGETS:
            custom = registration.ToolTarget(
                key=target.key, label=target.label, config_path=tmp_path / f"{target.key}.json"
            )
            assert registration.register_tool(custom).is_file()


class TestGatewayTrayIntegration:
    def test_server_publishes_block_verdict_to_tray_bridge(self) -> None:
        bridge = MagicMock()
        server = MCPGatewayServer(tray_bridge=bridge)
        server.resolver = MagicMock()
        verdict = _verdict(VerdictDecision.BLOCK)
        server.resolver.evaluate.return_value = verdict
        context = ToolCallContext(
            tool_name="execute_shell", arguments={}, metadata={"client_name": "Cursor"}
        )
        import asyncio

        asyncio.run(server._evaluate_and_execute(1, context, {}))
        bridge.publish_verdict.assert_called_once()
        assert bridge.publish_verdict.call_args.args[0] is verdict


class TestTrayCLIAndSwiftContract:
    def test_tray_status_and_register_commands(self, tmp_path: Path) -> None:
        runner = CliRunner()
        status = runner.invoke(cli, ["tray", "status"], env={"HOME": str(tmp_path)})
        assert status.exit_code == 0, status.output
        assert "protected" in status.output.lower() or "offline" in status.output.lower()

        registered = runner.invoke(
            cli,
            ["tray", "register", "--tool", "cursor"],
            env={"HOME": str(tmp_path)},
        )
        assert registered.exit_code == 0, registered.output
        assert (tmp_path / ".cursor" / "mcp.json").is_file()

    def test_swift_app_declares_native_ui_contract(self) -> None:
        source = SWIFT_SOURCE.read_text(encoding="utf-8")
        assert "MenuBarExtra" in source
        assert "UNUserNotificationCenter" in source
        assert "shield" in source
        for key in ("claude-desktop", "cursor", "warp", "antigravity"):
            assert key in source

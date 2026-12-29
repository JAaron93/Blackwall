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
        assert "redacted" in rendered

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

    def test_password_assignment_is_redacted_from_tool_name(self) -> None:
        payload = notifications.build_notification(
            VerdictDecision.BLOCK,
            tool_name="read_file password=correcthorsebattery",
            agent_name="Cursor",
            confidence_score=0.7,
        )
        assert "correcthorsebattery" not in f"{payload.title} {payload.body}"

    def test_agent_attribution_is_marked_self_reported(self) -> None:
        payload = notifications.build_notification(
            VerdictDecision.BLOCK, "tool", "Claude Desktop", 0.7
        )
        assert "self-reported" in payload.body

    def test_only_events_after_last_seen_id_are_delivered(self) -> None:
        events = [{"id": "a"}, {"id": "b"}, {"id": "c"}]
        assert notifications.select_new_events(events, "a") == [
            {"id": "b"},
            {"id": "c"},
        ]
        assert notifications.select_new_events(events, None) == []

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

    def test_events_are_bounded_and_rate_limited(self, tmp_path: Path) -> None:
        bridge = TrayBridge(home=tmp_path)
        context = ToolCallContext(tool_name="tool", arguments={})
        for index in range(120):
            bridge.publish_verdict(
                _verdict(VerdictDecision.BLOCK),
                ToolCallContext(tool_name=f"tool-{index}", arguments={}),
            )
        stored_lines = len(bridge.events_path.read_text().splitlines())
        assert stored_lines <= 50
        assert bridge.lock_path.is_file()
        assert stat.S_IMODE(bridge.lock_path.stat().st_mode) == 0o600

    def test_publish_verdict_updates_live_status(self, tmp_path: Path) -> None:
        bridge = TrayBridge(home=tmp_path)
        context = ToolCallContext(tool_name="execute_shell", arguments={})
        bridge.publish_verdict(_verdict(VerdictDecision.BLOCK), context)
        status = bridge.read_status()
        assert status is not None
        assert status.state is model.ProtectionState.BLOCKED
        assert status.service_running is True
        assert "execute_shell" in status.recent_incidents[0]

    def test_status_updates_even_when_banners_are_rate_limited(
        self, tmp_path: Path
    ) -> None:
        bridge = TrayBridge(home=tmp_path)
        for index in range(12):
            bridge.publish_verdict(
                _verdict(VerdictDecision.BLOCK),
                ToolCallContext(tool_name=f"tool-{index}", arguments={}),
            )
        status = bridge.read_status()
        assert status is not None
        assert status.state is model.ProtectionState.BLOCKED
        assert "tool-11" in status.recent_incidents[0]

    def test_concurrent_publications_keep_valid_snapshot(self, tmp_path: Path) -> None:
        from concurrent.futures import ThreadPoolExecutor

        bridge = TrayBridge(home=tmp_path)
        with ThreadPoolExecutor(max_workers=4) as pool:
            list(
                pool.map(
                    lambda index: bridge.publish_verdict(
                        _verdict(VerdictDecision.QUARANTINE),
                        ToolCallContext(tool_name=f"concurrent-{index}", arguments={}),
                    ),
                    range(8),
                )
            )
        status = bridge.read_status()
        assert status is not None
        assert status.state is model.ProtectionState.QUARANTINE
        assert len(status.recent_incidents) <= 5

    def test_cli_prefix_is_serialized_for_native_app(self) -> None:
        snapshot = model.TraySnapshot(
            state=model.ProtectionState.PROTECTED,
            service_running=True,
            signature_count=0,
            cli_prefix=("/usr/bin/python", "-m", "blackwall.cli"),
        )
        payload = json.loads(snapshot.to_json())
        assert payload["cli_prefix"] == ["/usr/bin/python", "-m", "blackwall.cli"]

    def test_client_name_is_read_from_nested_client_meta(self, tmp_path: Path) -> None:
        bridge = TrayBridge(home=tmp_path)
        context = ToolCallContext(
            tool_name="tool",
            arguments={},
            metadata={"client_meta": {"client_name": "Cursor"}},
        )
        payload = bridge.publish_verdict(_verdict(VerdictDecision.BLOCK), context)
        assert payload is not None
        assert "Cursor" in payload.body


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

        async def run() -> None:
            await server._evaluate_and_execute(1, context, {})
            if server._tray_tasks:
                await asyncio.gather(*server._tray_tasks)

        asyncio.run(run())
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
        assert "firstIndex(where:" in source  # dedupe: deliver only new events
        assert "terminationStatus" in source  # registration failures are surfaced
        assert '"-m", "blackwall.cli"' in source  # Python fallback registration prefix

    def test_swift_app_uses_menu_bar_template_icon_and_dropdown_status(self) -> None:
        source = SWIFT_SOURCE.read_text(encoding="utf-8")
        assert "MenuBarIconTemplate.png" in source
        assert "isTemplate = true" in source
        assert "statusLabel" in source
        # Live protection state belongs in MenuContent dropdown, not the menu bar label.
        label_section = source.split("label: {", maxsplit=1)[1].split(
            ".menuBarExtraStyle", maxsplit=1
        )[0]
        assert "statusLabel" not in label_section
        assert "Circle(" not in label_section
        menu_section = source.split("struct MenuContent", maxsplit=1)[1]
        assert "model.statusLabel" in menu_section
        assert "model.iconName" in menu_section

    def test_swift_app_uses_branded_window_popover_ui(self) -> None:
        source = SWIFT_SOURCE.read_text(encoding="utf-8")
        assert ".menuBarExtraStyle(.window)" in source
        assert "BLACKWALL" in source
        assert "CFBundleShortVersionString" in source
        assert "statusTint" in source
        assert "No recent incidents" in source
        assert "ultraThinMaterial" in source
        # Keep the menu bar trigger strictly icon-only (no status badge or text).
        label_section = source.split("label: {", maxsplit=1)[1].split(
            ".menuBarExtraStyle", maxsplit=1
        )[0]
        assert "statusTint" not in label_section
        assert "statusLabel" not in label_section
        assert "Circle(" not in label_section
        # Avoid macOS 14+-only APIs while Package.swift targets .macOS(.v13).
        assert "symbolEffect" not in source
        assert "ContentUnavailableView" not in source

    def test_swift_app_provides_custom_about_window(self) -> None:
        source = SWIFT_SOURCE.read_text(encoding="utf-8")
        assert "struct AboutView" in source
        assert "showAboutWindow" in source
        assert "CFBundleVersion" in source
        assert "Apache-2.0" in source
        assert "https://github.com/JAaron93/Blackwall" in source
        assert "AppIcon-1024.png" in source or "applicationIconImage" in source
        assert "NSHostingController" in source
        assert "isReleasedWhenClosed = false" in source
        assert "onShowAbout()" in source.split("private var footerRow", maxsplit=1)[1]

    def test_swift_registration_does_not_block_main_actor(self) -> None:
        source = SWIFT_SOURCE.read_text(encoding="utf-8")
        register_start = source.index("    func register(_ tool: String) {")
        boundaries = [
            source.find(marker, register_start)
            for marker in (
                "    private enum RegistrationResult",
                "    private func showError",
                "    private static func showError",
            )
        ]
        register_end = min(index for index in boundaries if index != -1)
        register_body = source[register_start:register_end]
        assert "Task.detached" in register_body, "registration must run off the MainActor"
        assert "waitUntilExit()" not in register_body, (
            "synchronous process.waitUntilExit() blocks the MainActor inside register(_:)"
        )
        assert "await MainActor.run" in register_body
        assert "TrayModel.showError(message)" in register_body
        helper_start = source.index("    private nonisolated static func runRegistration(")
        helper_end = source.index("    private static func showError(", helper_start)
        helper_body = source[helper_start:helper_end]
        assert "waitUntilExit()" in helper_body

    def test_swift_app_attaches_per_verdict_notification_badges(self) -> None:
        source = SWIFT_SOURCE.read_text(encoding="utf-8")
        assert "UNNotificationAttachment" in source
        assert "NotifyBlocked.png" in source
        assert "NotifyQuarantine.png" in source
        # Must copy out of Contents/Resources before attaching because UNNotificationAttachment
        # moves the provided file URL into the system attachment store.
        assert "temporaryDirectory" in source
        assert "copyItem(at:" in source
        assert "content.attachments" in source

    def test_swift_app_provides_first_launch_onboarding_window(self) -> None:
        source = SWIFT_SOURCE.read_text(encoding="utf-8")
        assert "struct OnboardingView" in source
        assert "showOnboardingWindow" in source
        assert "hasCompletedOnboarding" in source
        assert "UserDefaults.standard" in source
        assert "blackwall init" in source
        assert "Get Started" in source
        assert "Skip for now" in source
        # Reuses single TrayModel instance on AppDelegate to avoid duplicate timers.
        assert "appDelegate.model" in source
        assert "@StateObject private var model = TrayModel()" not in source
        assert source.count("TrayModel()") == 1
        # Auto-present gate and manual traffic-light close persistence.
        assert "if !UserDefaults.standard.bool(forKey: Self.onboardingCompletedKey)" in source
        assert "window.delegate = self" in source
        assert "func windowWillClose(" in source
        # Keep macOS 13 compatibility.
        assert "symbolEffect" not in source
        assert "ContentUnavailableView" not in source

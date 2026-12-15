"""DRY contract: security call sites delegate to centralized validators helpers.

These tests pin the helper-function consolidation so that timestamp formatting and
text normalization are not re-implemented ad hoc in the tray, CLI, and threat-intel
orchestrator call sites. Each test patches the *centralized* helper at its import
site; the patch target is absent until the call site is refactored, so the suite
fails first (TDD red) and passes only after delegation is in place.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any, ClassVar
from unittest.mock import patch

from click.testing import CliRunner

from blackwall.cli import cli
from blackwall.models import ToolCallContext, Verdict, VerdictDecision
from blackwall.threat_intel.models import ThreatIndicatorType
from blackwall.threat_intel.orchestrator import ThreatIntelOrchestrator
from blackwall.tray.bridge import TrayBridge

FIXED_TS = "2026-12-14T00:00:00+00:00"


class _Provider:
    """Minimal provider used to exercise case-insensitive provider lookup."""

    name = "otx"
    supported_indicators: ClassVar[set[ThreatIndicatorType]] = {
        ThreatIndicatorType.IPV4
    }

    async def lookup(self, *args: Any, **kwargs: Any) -> Any:
        raise AssertionError("lookup must not be called during provider discovery")

    async def is_healthy(self) -> bool:
        return True

    def get_remaining_budget(self) -> int:
        return 5000


def test_publish_verdict_delegates_timestamp_formatting(tmp_path: Path) -> None:
    """Tray status + event timestamps come from format_iso_datetime, not inline now()."""
    bridge = TrayBridge(home=tmp_path)
    context = ToolCallContext(tool_name="run_command", arguments={})
    verdict = Verdict(decision=VerdictDecision.BLOCK, reasoning="x", confidence_score=0.9)

    with patch(
        "blackwall.tray.bridge.format_iso_datetime", return_value=FIXED_TS
    ) as format_ts:
        bridge.publish_verdict(verdict, context, "Cursor")

    assert format_ts.call_count == 2
    assert all(call.args == () for call in format_ts.call_args_list)
    status = bridge.read_status()
    assert status is not None
    assert status.updated_at == FIXED_TS
    assert bridge.events()[-1]["timestamp"] == FIXED_TS


def test_tray_status_command_delegates_timestamp_formatting(tmp_path: Path) -> None:
    """CLI tray status snapshot timestamp comes from format_iso_datetime."""
    with (
        patch("blackwall.cli.format_iso_datetime", return_value=FIXED_TS) as format_ts,
        patch("blackwall.cli.TrayBridge") as bridge_cls,
        patch("blackwall.cli.Path.home", return_value=tmp_path),
        patch("blackwall.cli.read_pid_file", return_value=None),
        patch("blackwall.cli.resolve_executable", return_value=("blackwall",)),
    ):
        result = CliRunner().invoke(cli, ["tray", "status"])

    assert result.exit_code == 0, result.output
    format_ts.assert_called_once_with()
    snapshot = bridge_cls.return_value.publish_status.call_args.args[0]
    assert snapshot.updated_at == FIXED_TS


def test_get_provider_delegates_text_normalization() -> None:
    """Case-insensitive provider lookup goes through normalize_text."""
    orchestrator = ThreatIntelOrchestrator(
        primary_provider=_Provider(), secondary_providers=[], cache_enabled=False
    )

    with patch(
        "blackwall.threat_intel.orchestrator.normalize_text", return_value="otx"
    ) as normalize:
        provider = orchestrator.get_provider("  OTX  ")

    normalize.assert_called_once_with("  OTX  ")
    assert provider is not None


def test_primary_provider_env_delegates_text_normalization() -> None:
    """BW_THREAT_INTEL_PRIMARY selection goes through normalize_text."""
    with (
        patch.dict(os.environ, {"BW_THREAT_INTEL_PRIMARY": "  HARPOON  "}),
        patch(
            "blackwall.threat_intel.orchestrator.normalize_text", return_value="harpoon"
        ) as normalize,
    ):
        orchestrator = ThreatIntelOrchestrator(cache_enabled=False)

    assert "  HARPOON  " in [call.args[0] for call in normalize.call_args_list]
    assert orchestrator.primary_provider is not None

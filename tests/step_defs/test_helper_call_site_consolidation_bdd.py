"""BDD steps for tests/features/helper_call_site_consolidation.feature."""

from __future__ import annotations

from datetime import timedelta
from pathlib import Path
from typing import Any, ClassVar
from unittest.mock import patch

import pytest
from pytest_bdd import given, parsers, scenarios, then, when

from blackwall.models import ToolCallContext, Verdict, VerdictDecision
from blackwall.threat_intel.models import ThreatIndicatorType
from blackwall.threat_intel.orchestrator import ThreatIntelOrchestrator
from blackwall.tray.bridge import TrayBridge
from blackwall.validators import (
    format_iso_datetime as real_format_iso_datetime,
)
from blackwall.validators import parse_iso_datetime

scenarios("../features/helper_call_site_consolidation.feature")


class _Provider:
    """Minimal provider used by the provider-selection scenarios."""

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


class HelperDelegationState:
    def __init__(self) -> None:
        self.orchestrator: ThreatIntelOrchestrator | None = None
        self.provider: Any = None
        self.requested_name: str | None = None
        self.env_value: str | None = None
        self.primary_name: str | None = None
        self.normalized_calls: list[Any] = []
        self.bridge: TrayBridge | None = None
        self.format_call_count: int = 0


@pytest.fixture()
def state() -> HelperDelegationState:
    return HelperDelegationState()


def _strip_lower(value: Any) -> str:
    return str(value).strip().lower()


@given(parsers.parse('a threat-intel orchestrator with an "{name}" provider'))
def given_orchestrator_with_provider(name: str, state: HelperDelegationState) -> None:
    provider = _Provider()
    provider.name = name
    state.orchestrator = ThreatIntelOrchestrator(
        primary_provider=provider,
        secondary_providers=[],
        cache_enabled=False,
        wrap_circuit_breaker=False,
    )


@when(parsers.parse('the provider is looked up by name "{requested}"'))
def when_provider_lookup(requested: str, state: HelperDelegationState) -> None:
    assert state.orchestrator is not None
    state.requested_name = requested
    with patch(
        "blackwall.threat_intel.orchestrator.normalize_text", side_effect=_strip_lower
    ) as normalize:
        state.provider = state.orchestrator.get_provider(requested)
        state.normalized_calls = [call.args[0] for call in normalize.call_args_list]


@then(parsers.parse('the "{name}" provider is returned'))
def then_provider_returned(name: str, state: HelperDelegationState) -> None:
    assert state.provider is not None
    assert state.provider.name.lower() == name.lower()


@then("the lookup delegated to normalize_text")
def then_lookup_delegated(state: HelperDelegationState) -> None:
    assert state.requested_name in state.normalized_calls


@given(parsers.parse('BW_THREAT_INTEL_PRIMARY is set to "{value}"'))
def given_primary_env(value: str, state: HelperDelegationState) -> None:
    state.env_value = value


@when("a default threat-intel orchestrator is constructed")
def when_default_orchestrator(state: HelperDelegationState) -> None:
    assert state.env_value is not None
    with (
        patch.dict("os.environ", {"BW_THREAT_INTEL_PRIMARY": state.env_value}),
        patch(
            "blackwall.threat_intel.orchestrator.normalize_text",
            side_effect=_strip_lower,
        ) as normalize,
    ):
        orchestrator = ThreatIntelOrchestrator(
            cache_enabled=False, wrap_circuit_breaker=False
        )
        state.primary_name = orchestrator.primary_provider.name
        state.normalized_calls = [call.args[0] for call in normalize.call_args_list]


@then(parsers.parse('the primary provider is "{name}"'))
def then_primary_provider(name: str, state: HelperDelegationState) -> None:
    assert state.primary_name is not None
    assert state.primary_name.lower() == name.lower()


@then("primary provider selection delegated to normalize_text")
def then_primary_delegated(state: HelperDelegationState) -> None:
    assert state.env_value in state.normalized_calls


@given("an isolated tray home for helper delegation", target_fixture="tray_home")
def given_tray_home(tmp_path: Path, state: HelperDelegationState) -> Path:
    state.bridge = TrayBridge(home=tmp_path)
    return tmp_path


@when(parsers.parse('a "{decision}" verdict is published for tool "{tool}"'))
def when_publish_verdict(
    decision: str, tool: str, state: HelperDelegationState
) -> None:
    assert state.bridge is not None
    verdict = Verdict(
        decision=VerdictDecision(decision), reasoning="x", confidence_score=0.9
    )
    context = ToolCallContext(tool_name=tool, arguments={})
    with patch(
        "blackwall.tray.bridge.format_iso_datetime",
        wraps=real_format_iso_datetime,
    ) as format_ts:
        state.bridge.publish_verdict(verdict, context)
        state.format_call_count = format_ts.call_count


def _assert_utc_iso(timestamp: str) -> None:
    parsed = parse_iso_datetime(timestamp)
    assert parsed is not None
    assert parsed.tzinfo is not None
    assert parsed.utcoffset() == timedelta(0)


@then("the tray status timestamp is a UTC ISO 8601 value")
def then_status_timestamp(state: HelperDelegationState) -> None:
    assert state.bridge is not None
    status = state.bridge.read_status()
    assert status is not None
    _assert_utc_iso(status.updated_at)


@then("the event log timestamp is a UTC ISO 8601 value")
def then_event_timestamp(state: HelperDelegationState) -> None:
    assert state.bridge is not None
    _assert_utc_iso(state.bridge.events()[-1]["timestamp"])


@then("tray timestamps were produced by format_iso_datetime")
def then_tray_timestamp_delegation(state: HelperDelegationState) -> None:
    assert state.format_call_count == 2

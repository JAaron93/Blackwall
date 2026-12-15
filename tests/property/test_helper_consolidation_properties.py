"""Property invariants for the centralized helpers adopted by the DRY refactor.

Complements the unit delegation contract in
``tests/unit/test_helper_call_site_consolidation.py`` by checking that
``normalize_text`` / ``format_iso_datetime`` keep their guarantees for arbitrary
inputs, including when exercised through the refactored call sites.
"""

from __future__ import annotations

import tempfile
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, ClassVar

from hypothesis import given, settings
from hypothesis import strategies as st

from blackwall.models import ToolCallContext, Verdict, VerdictDecision
from blackwall.threat_intel.models import ThreatIndicatorType
from blackwall.threat_intel.orchestrator import ThreatIntelOrchestrator
from blackwall.tray.bridge import TrayBridge
from blackwall.validators import (
    format_iso_datetime,
    normalize_text,
    parse_iso_datetime,
)

_DT_STRATEGY = st.datetimes(
    # Naive bounds are intentional: these examples feed the naive-to-UTC promotion property.
    min_value=datetime(2000, 1, 1),  # noqa: DTZ001
    max_value=datetime(2099, 12, 31),  # noqa: DTZ001
)


class _Provider:
    """Minimal provider for case/whitespace-insensitive lookup properties."""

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


@settings(max_examples=60, deadline=None)
@given(raw=st.text(alphabet="abAB 09\t\n-_", min_size=0, max_size=80))
def test_normalize_text_matches_strip_lower_and_is_idempotent(raw: str) -> None:
    normalized = normalize_text(raw)
    assert normalized == raw.strip().lower()
    assert normalized == normalized.strip()
    assert normalize_text(normalized) == normalized


@settings(max_examples=30, deadline=None)
@given(default=st.text(alphabet="abc", min_size=0, max_size=10))
def test_normalize_text_none_returns_default(default: str) -> None:
    assert normalize_text(None, default=default) == default


@settings(max_examples=60, deadline=None)
@given(value=_DT_STRATEGY)
def test_format_iso_datetime_preserves_aware_utc_values(value: datetime) -> None:
    aware = value.replace(tzinfo=UTC)
    formatted = format_iso_datetime(aware)
    assert formatted.endswith("+00:00")
    assert parse_iso_datetime(formatted) == aware


@settings(max_examples=60, deadline=None)
@given(value=_DT_STRATEGY)
def test_format_iso_datetime_promotes_naive_values_to_utc(value: datetime) -> None:
    formatted = format_iso_datetime(value)
    assert parse_iso_datetime(formatted) == value.replace(tzinfo=UTC)


@settings(max_examples=40, deadline=None)
@given(
    requested_case=st.sampled_from(["otx", "OTX", "OtX", "oTx"]),
    padding=st.text(alphabet=" \t", min_size=0, max_size=4),
)
def test_provider_lookup_is_case_and_whitespace_invariant(
    requested_case: str, padding: str
) -> None:
    orchestrator = ThreatIntelOrchestrator(
        primary_provider=_Provider(),
        secondary_providers=[],
        cache_enabled=False,
        wrap_circuit_breaker=False,
    )
    provider = orchestrator.get_provider(f"{padding}{requested_case}{padding}")
    assert provider is not None
    assert provider.name.lower() == "otx"


@settings(max_examples=15, deadline=None)
@given(tool=st.text(alphabet="abcXYZ0123 _", min_size=1, max_size=20))
def test_published_tray_timestamps_are_utc_iso_8601(tool: str) -> None:
    with tempfile.TemporaryDirectory() as tmp:
        bridge = TrayBridge(home=Path(tmp))
        verdict = Verdict(
            decision=VerdictDecision.BLOCK, reasoning="x", confidence_score=0.9
        )
        bridge.publish_verdict(verdict, ToolCallContext(tool_name=tool, arguments={}))

        status = bridge.read_status()
        assert status is not None
        timestamps = (status.updated_at, bridge.events()[-1]["timestamp"])
        for timestamp in timestamps:
            parsed = parse_iso_datetime(timestamp)
            assert parsed is not None
            assert parsed.tzinfo is not None
            assert parsed.utcoffset() == timedelta(0)

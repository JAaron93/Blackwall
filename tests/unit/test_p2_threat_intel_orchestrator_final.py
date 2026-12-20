"""Remaining P2 branch coverage for the threat-intel orchestrator."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest

from blackwall.threat_intel.models import ThreatIndicatorType, ThreatIntelResponse
from blackwall.threat_intel.orchestrator import ThreatIntelOrchestrator, _wrap_provider


def _provider(name: str = "fake") -> Any:
    return SimpleNamespace(
        name=name,
        supported_indicators={ThreatIndicatorType.IPV4},
        lookup=AsyncMock(),
        is_healthy=AsyncMock(return_value=True),
        get_remaining_budget=lambda: 100,
        get_pulse=AsyncMock(return_value={"id": "p1"}),
    )


def _response(indicator: str = "198.51.100.7", error: str | None = None) -> ThreatIntelResponse:
    return ThreatIntelResponse(
        indicator=indicator,
        indicator_type=ThreatIndicatorType.IPV4,
        is_malicious=False,
        risk_score=0.1,
        error=error,
    )


class _FakeConnectionCM:
    def __init__(self, conn: Any) -> None:
        self.conn = conn

    async def __aenter__(self) -> Any:
        return self.conn

    async def __aexit__(self, *_args: object) -> bool:
        return False


def _orchestrator(repository: Any = None, **kwargs: Any) -> ThreatIntelOrchestrator:
    return ThreatIntelOrchestrator(
        repository=repository,
        primary_provider=_provider(),
        secondary_providers=[],
        wrap_circuit_breaker=False,
        **kwargs,
    )


def test_wrap_provider_is_idempotent() -> None:
    provider = _provider()
    wrapped = _wrap_provider(provider, 3.0)
    assert wrapped is not provider
    assert _wrap_provider(wrapped, 3.0) is wrapped


async def test_flush_metrics_without_repository_is_noop() -> None:
    orchestrator = _orchestrator()
    orchestrator._pending_hits = 2
    await orchestrator.flush_metrics()
    assert orchestrator._pending_hits == 2


async def test_flush_metrics_uses_batch_api_and_clears_pending() -> None:
    repo = SimpleNamespace(record_threat_intel_cache_metrics_batch=AsyncMock())
    orchestrator = _orchestrator(repo)
    orchestrator._pending_hits = 2
    orchestrator._pending_misses = 3
    await orchestrator.flush_metrics()
    repo.record_threat_intel_cache_metrics_batch.assert_awaited_once_with(hits=2, misses=3)
    assert orchestrator._pending_hits == 0
    assert orchestrator._pending_misses == 0


async def test_flush_metrics_empty_pending_skips_repository() -> None:
    repo = SimpleNamespace(record_threat_intel_cache_metrics_batch=AsyncMock())
    orchestrator = _orchestrator(repo)
    await orchestrator.flush_metrics()
    repo.record_threat_intel_cache_metrics_batch.assert_not_awaited()


async def test_flush_metrics_legacy_counters() -> None:
    repo = SimpleNamespace(
        record_threat_intel_cache_hit=AsyncMock(),
        record_threat_intel_cache_miss=AsyncMock(),
    )
    orchestrator = _orchestrator(repo)
    orchestrator._pending_hits = 2
    orchestrator._pending_misses = 1
    await orchestrator.flush_metrics()
    assert repo.record_threat_intel_cache_hit.await_count == 2
    assert repo.record_threat_intel_cache_miss.await_count == 1


async def test_flush_metrics_swallows_repository_errors() -> None:
    repo = SimpleNamespace(
        record_threat_intel_cache_metrics_batch=AsyncMock(
            side_effect=RuntimeError("db down")
        )
    )
    orchestrator = _orchestrator(repo)
    orchestrator._pending_hits = 1
    await orchestrator.flush_metrics()
    assert orchestrator._pending_hits == 0


async def test_is_healthy_reflects_providers() -> None:
    assert await _orchestrator().is_healthy() is True
    orchestrator = _orchestrator()
    orchestrator.primary_provider = SimpleNamespace(is_healthy=AsyncMock(return_value=False))
    assert await orchestrator.is_healthy() is False


async def test_get_cache_stats_without_repository() -> None:
    stats = await _orchestrator().get_cache_stats()
    assert stats["total_entries"] == 0
    assert stats["active_entries"] == 0
    assert stats["hits"] == 0


async def test_get_cache_stats_reads_repository_counts_and_metrics() -> None:
    repo = MagicMock()
    repo.record_threat_intel_cache_metrics_batch = AsyncMock()
    repo.initialize = AsyncMock()
    repo.get_threat_intel_cache_metrics = AsyncMock(return_value={"hits": 7, "misses": 9})
    conn = MagicMock()
    conn.execute = AsyncMock()
    conn.execute.side_effect = [
        SimpleNamespace(fetchone=AsyncMock(return_value=(10,))),
        SimpleNamespace(fetchone=AsyncMock(return_value=(2,))),
        SimpleNamespace(fetchone=AsyncMock(return_value=(3,))),
        SimpleNamespace(fetchone=AsyncMock(return_value=(100,))),
    ]
    repo.pool.connection = lambda: _FakeConnectionCM(conn)
    orchestrator = _orchestrator(repo)
    stats = await orchestrator.get_cache_stats()
    assert stats["total_entries"] == 10
    assert stats["expired_entries"] == 2
    assert stats["active_entries"] == 8
    assert stats["malicious_entries"] == 3
    assert stats["size_bytes"] == 100
    assert stats["hits"] == 7
    assert stats["misses"] == 9


async def test_get_cache_stats_falls_back_when_metrics_lookup_fails() -> None:
    repo = MagicMock()
    repo.record_threat_intel_cache_metrics_batch = AsyncMock()
    repo.initialize = AsyncMock()
    repo.get_threat_intel_cache_metrics = AsyncMock(side_effect=RuntimeError("no metrics"))
    conn = MagicMock()
    conn.execute = AsyncMock(
        side_effect=[
            SimpleNamespace(fetchone=AsyncMock(return_value=(0,))),
            SimpleNamespace(fetchone=AsyncMock(return_value=(0,))),
            SimpleNamespace(fetchone=AsyncMock(return_value=(0,))),
            SimpleNamespace(fetchone=AsyncMock(return_value=(0,))),
        ]
    )
    repo.pool.connection = lambda: _FakeConnectionCM(conn)
    orchestrator = _orchestrator(repo)
    orchestrator._cache_hits = 4
    orchestrator._cache_misses = 5
    stats = await orchestrator.get_cache_stats()
    assert stats["hits"] == 4
    assert stats["misses"] == 5


async def test_clear_cache_delegates_to_repository() -> None:
    repo = SimpleNamespace(
        record_threat_intel_cache_metrics_batch=AsyncMock(),
        prune_expired_threat_intel=AsyncMock(return_value=3),
    )
    orchestrator = _orchestrator(repo)
    assert await orchestrator.clear_cache(expired_only=True) == 3
    repo.prune_expired_threat_intel.assert_awaited_once()


async def test_get_pulse_delegates_to_primary() -> None:
    orchestrator = _orchestrator()
    assert await orchestrator.get_pulse("p1") == {"id": "p1"}
    orchestrator.primary_provider.get_pulse.assert_awaited_once_with("p1", timeout=3.0)


@pytest.mark.parametrize("indicator", ["  ", ""])
async def test_lookup_rejects_empty_indicator(indicator: str) -> None:
    with pytest.raises(ValueError, match="cannot be empty"):
        await _orchestrator().lookup(indicator, ThreatIndicatorType.IPV4)


async def test_lookup_unknown_provider_and_unsupported_type() -> None:
    orchestrator = _orchestrator()
    with pytest.raises(ValueError, match="Unknown threat intel provider"):
        await orchestrator.lookup("198.51.100.7", ThreatIndicatorType.IPV4, provider="missing")
    with pytest.raises(ValueError, match="does not support indicator type"):
        await orchestrator.lookup(
            "a" * 64, ThreatIndicatorType.FILE_HASH, provider="fake"
        )

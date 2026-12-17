"""P2 branch coverage for the retrospective causal analyzer."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest

from blackwall.enterprise.advanced_threat_detection.enums import EventSource
from blackwall.enterprise.advanced_threat_detection.models import NormalizedEvent
from blackwall.enterprise.advanced_threat_detection.retrospective import (
    RetrospectiveAnalyzer,
)
from blackwall.enterprise.advanced_threat_detection.store import AttackGraphStore

BASE = datetime(2026, 1, 1, tzinfo=UTC)
WINDOW = (BASE - timedelta(minutes=1), BASE + timedelta(days=1))


def _event(agent: str, action: str, target: str, offset: int = 0) -> NormalizedEvent:
    return NormalizedEvent(
        event_id=uuid.uuid4(),
        timestamp=BASE + timedelta(seconds=offset),
        source=EventSource.TOOL_CALL,
        agent_id=agent,
        action=action,
        target=target,
        metadata={},
        risk_score=0.6,
    )


async def _store_with(*events: NormalizedEvent) -> AttackGraphStore:
    store = AttackGraphStore(in_memory=True)
    for event in events:
        await store.insert_event(event)
    return store


@pytest.mark.parametrize(
    ("kwargs", "message"),
    [
        ({"min_path_length": 1}, "min_path_length"),
        ({"max_nodes": 0}, "max_nodes"),
        ({"max_paths": 0}, "max_paths"),
        ({"max_depth": 0}, "max_depth"),
    ],
)
async def test_analyze_historical_window_validates_arguments(
    kwargs: dict[str, Any], message: str
) -> None:
    analyzer = RetrospectiveAnalyzer()
    with pytest.raises(ValueError, match=message):
        await analyzer.analyze_historical_window("agent", WINDOW, **kwargs)


async def test_analyze_historical_window_delegates_for_single_agent() -> None:
    correlator = SimpleNamespace(correlate_attack_paths=AsyncMock(return_value=["path"]))
    analyzer = RetrospectiveAnalyzer(correlator=correlator)
    result = await analyzer.analyze_historical_window("agent", WINDOW, max_depth=4)
    assert result == ["path"]
    kwargs = correlator.correlate_attack_paths.call_args.kwargs
    assert kwargs["agent_id"] == "agent"
    assert kwargs["max_depth"] == 4
    assert kwargs["time_window"] == WINDOW


async def test_analyze_historical_window_aggregates_and_limits_all_agents() -> None:
    store = await _store_with(
        _event("a", "scan", "h1", 0), _event("b", "scan", "h2", 1)
    )
    low = SimpleNamespace(risk_score=0.1)
    high = SimpleNamespace(risk_score=0.9)
    correlator = SimpleNamespace(
        correlate_attack_paths=AsyncMock(side_effect=[[low], [high]])
    )
    analyzer = RetrospectiveAnalyzer(store=store, correlator=correlator)
    assert await analyzer.analyze_historical_window(None, WINDOW, max_paths=1) == [high]
    assert correlator.correlate_attack_paths.await_count == 2


@pytest.mark.parametrize(
    ("kwargs", "message"),
    [({"min_path_length": 1}, "min_path_length"), ({"max_time_gap_seconds": 0}, "max_time_gap")],
)
async def test_reconstruct_causal_graph_validates_arguments(
    kwargs: dict[str, Any], message: str
) -> None:
    with pytest.raises(ValueError, match=message):
        await RetrospectiveAnalyzer().reconstruct_causal_graph("agent", WINDOW, **kwargs)


async def test_reconstruct_causal_graph_empty_store_returns_no_paths() -> None:
    assert await RetrospectiveAnalyzer().reconstruct_causal_graph("agent", WINDOW) == []


async def test_reconstruct_causal_graph_builds_path_from_shared_target() -> None:
    store = await _store_with(
        _event("a", "scan", "c2.example", 0),
        _event("a", "exec", "c2.example", 1),
    )
    analyzer = RetrospectiveAnalyzer(store=store)
    paths = await analyzer.reconstruct_causal_graph("a", WINDOW)
    assert len(paths) == 1
    assert paths[0].agent_id == "a"
    assert len(paths[0].nodes) == 2


async def test_reconstruct_causal_graph_respects_min_risk_score() -> None:
    store = await _store_with(
        _event("a", "scan", "c2.example", 0),
        _event("a", "exec", "c2.example", 1),
    )
    analyzer = RetrospectiveAnalyzer(store=store)
    assert await analyzer.reconstruct_causal_graph("a", WINDOW, min_risk_score=0.99) == []


async def test_reconstruct_causal_graph_skips_agents_below_min_path_length() -> None:
    store = await _store_with(_event("a", "scan", "h1", 0))
    analyzer = RetrospectiveAnalyzer(store=store)
    assert await analyzer.reconstruct_causal_graph(None, WINDOW, min_path_length=3) == []


async def test_detect_retrospective_paths_validates_batch_size() -> None:
    with pytest.raises(ValueError, match="batch_size"):
        await RetrospectiveAnalyzer().detect_retrospective_paths(batch_size=0)


async def test_detect_retrospective_paths_delegates_with_float_gap() -> None:
    analyzer = RetrospectiveAnalyzer()
    analyzer.reconstruct_causal_graph = AsyncMock(return_value=["path"])  # type: ignore[method-assign]
    result = await analyzer.detect_retrospective_paths("a", WINDOW, max_time_gap_seconds=5)
    assert result == ["path"]
    assert analyzer.reconstruct_causal_graph.call_args.kwargs["max_time_gap_seconds"] == 5.0


def test_dfs_retrospective_enforces_depth_limit() -> None:
    """The depth stop is independently observable on an acyclic chain."""
    analyzer = RetrospectiveAnalyzer()
    a, b, c = (SimpleNamespace(node_id=uuid.uuid4()) for _ in range(3))
    adj = {a.node_id: [(b, 0.9)], b.node_id: [(c, 0.9)]}
    results: list[list[Any]] = []
    analyzer._dfs_retrospective(
        current_path=[a],
        current_node=a,
        adj=adj,
        min_path_length=2,
        visited_in_path={a.node_id},
        results=results,
        max_depth=2,
    )
    assert results == [[a, b]]


def test_dfs_retrospective_breaks_cycles_below_depth_limit() -> None:
    """The visited-set guard is independently observable on a self-loop."""
    analyzer = RetrospectiveAnalyzer()
    a = SimpleNamespace(node_id=uuid.uuid4())
    adj = {a.node_id: [(a, 0.9)]}
    results: list[list[Any]] = []
    analyzer._dfs_retrospective(
        current_path=[a],
        current_node=a,
        adj=adj,
        min_path_length=2,
        visited_in_path={a.node_id},
        results=results,
        max_depth=15,
    )
    assert results == []


@pytest.mark.parametrize(
    ("kwargs", "message"),
    [
        ({"similarity_threshold": 1.5}, "similarity_threshold"),
        ({"similarity_threshold": -0.1}, "similarity_threshold"),
        ({"min_agents": 1}, "min_agents"),
    ],
)
async def test_correlate_multi_agent_history_validates_arguments(
    kwargs: dict[str, Any], message: str
) -> None:
    with pytest.raises(ValueError, match=message):
        await RetrospectiveAnalyzer().correlate_multi_agent_history(WINDOW, **kwargs)


async def test_correlate_multi_agent_history_empty_store() -> None:
    assert await RetrospectiveAnalyzer().correlate_multi_agent_history(WINDOW) == []


async def test_correlate_multi_agent_history_finds_shared_target_swarm() -> None:
    store = await _store_with(
        _event("a", "scan", "shared.target", 0),
        _event("b", "scan", "shared.target", 10),
    )
    swarms = await RetrospectiveAnalyzer(store=store).correlate_multi_agent_history(
        WINDOW, similarity_threshold=0.5
    )
    assert len(swarms) == 1
    assert swarms[0].agent_ids == {"a", "b"}
    assert "shared.target" in swarms[0].shared_patterns
    assert "scan" in swarms[0].shared_patterns


async def test_correlate_multi_agent_history_threshold_filters_swarm() -> None:
    store = await _store_with(
        _event("a", "scan", "shared.target", 0),
        _event("b", "scan", "shared.target", 10),
    )
    assert (
        await RetrospectiveAnalyzer(store=store).correlate_multi_agent_history(
            WINDOW, similarity_threshold=0.99
        )
        == []
    )


@pytest.mark.parametrize("retention_days", [0, -1])
async def test_purge_expired_events_validates_retention(retention_days: int) -> None:
    with pytest.raises(ValueError, match="retention_days"):
        await RetrospectiveAnalyzer().purge_expired_events(retention_days)


async def test_purge_expired_events_delegates_to_store() -> None:
    store = SimpleNamespace(purge_events_before=AsyncMock(return_value=3))
    result = await RetrospectiveAnalyzer(store=store).purge_expired_events(7)
    assert result == 3
    cutoff = store.purge_events_before.call_args.args[0]
    assert cutoff.tzinfo is not None


@pytest.mark.parametrize(
    ("kwargs", "expected_format"),
    [
        ({}, "json"),
        ({"format": "graphml", "agent_id": "a"}, "graphml"),
        ({"time_window": WINDOW}, "json"),
    ],
)
async def test_export_attack_graph_delegates_to_exporter(
    kwargs: dict[str, Any], expected_format: str
) -> None:
    store = await _store_with(_event("a", "scan", "h1", 0))
    exporter = MagicMock()
    exporter.export.return_value = "serialized"
    analyzer = RetrospectiveAnalyzer(store=store, exporter=exporter)
    assert await analyzer.export_attack_graph(**kwargs) == "serialized"
    assert exporter.export.call_args.args[0] == expected_format

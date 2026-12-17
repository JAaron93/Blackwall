"""P2 branch coverage for the Advanced Threat Detection orchestrator."""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest

from blackwall.enterprise.advanced_threat_detection.config import (
    AdvancedThreatDetectionConfig,
)
from blackwall.enterprise.advanced_threat_detection.enums import (
    AlertSeverity,
    EventSource,
    InboundProtocolType,
    ReactionActionType,
)
from blackwall.enterprise.advanced_threat_detection.models import (
    AttackNode,
    InjectionSourceType,
    NormalizedEvent,
)
from blackwall.enterprise.advanced_threat_detection.orchestrator import (
    AdvancedThreatDetection,
)


def _orchestrator(**config: Any) -> AdvancedThreatDetection:
    return AdvancedThreatDetection(config=AdvancedThreatDetectionConfig(**config))


def _event(
    agent: str = "agent-1", action: str = "scan", target: str = "host"
) -> NormalizedEvent:
    return NormalizedEvent(
        event_id=uuid.uuid4(),
        timestamp=datetime.now(UTC),
        source=EventSource.TOOL_CALL,
        agent_id=agent,
        action=action,
        target=target,
        metadata={},
        risk_score=0.5,
    )


async def test_start_is_idempotent_when_running() -> None:
    orchestrator = _orchestrator()
    orchestrator._running = True
    orchestrator.store.initialize = AsyncMock()  # type: ignore[method-assign]
    await orchestrator.start()
    orchestrator.store.initialize.assert_not_awaited()


async def test_start_escalates_database_connection_failure() -> None:
    orchestrator = _orchestrator(in_memory=False, database_url="postgres://example/db")
    orchestrator.store.initialize = AsyncMock(side_effect=OSError("connect"))  # type: ignore[method-assign]
    with pytest.raises(ValueError, match="Database connection failed"):
        await orchestrator.start()


async def test_start_swallows_retention_failure() -> None:
    orchestrator = _orchestrator()
    orchestrator.store.initialize = AsyncMock()  # type: ignore[method-assign]
    orchestrator.enforce_retention = AsyncMock(side_effect=RuntimeError("purge failed"))  # type: ignore[method-assign]
    orchestrator.alert_bus.start = AsyncMock()  # type: ignore[method-assign]
    await orchestrator.start()
    assert orchestrator.is_running is True
    orchestrator.alert_bus.start.assert_awaited_once()
    orchestrator._running = False


async def test_stop_is_noop_when_not_running() -> None:
    orchestrator = _orchestrator()
    orchestrator.alert_bus.stop = AsyncMock()  # type: ignore[method-assign]
    orchestrator.store.close = AsyncMock()  # type: ignore[method-assign]
    await orchestrator.stop()
    orchestrator.alert_bus.stop.assert_not_awaited()
    orchestrator.store.close.assert_not_awaited()


async def test_stop_clears_streams_and_published_keys() -> None:
    orchestrator = _orchestrator()
    orchestrator._running = True
    orchestrator._stream_generations[EventSource.TOOL_CALL] = 1
    orchestrator._published_covert_keys["k"] = True
    orchestrator._published_covert_cycles["c"] = SimpleNamespace(completed=False)
    orchestrator.alert_bus.stop = AsyncMock()  # type: ignore[method-assign]
    orchestrator.store.close = AsyncMock()  # type: ignore[method-assign]
    await orchestrator.stop()
    assert orchestrator.is_running is False
    assert orchestrator._stream_generations == {}
    assert orchestrator._published_covert_keys == {}
    assert orchestrator._published_covert_cycles == {}
    orchestrator.alert_bus.stop.assert_awaited_once()
    orchestrator.store.close.assert_awaited_once()


@pytest.mark.asyncio
async def test_context_manager_starts_and_stops() -> None:
    orchestrator = _orchestrator()
    orchestrator.store.initialize = AsyncMock()  # type: ignore[method-assign]
    orchestrator.alert_bus.start = AsyncMock()  # type: ignore[method-assign]
    orchestrator.alert_bus.stop = AsyncMock()  # type: ignore[method-assign]
    orchestrator.store.close = AsyncMock()  # type: ignore[method-assign]
    async with orchestrator as active:
        assert active is orchestrator
        assert active.is_running is True
    assert orchestrator.is_running is False


@pytest.mark.parametrize("days", [0, -1])
async def test_enforce_retention_disabled(days: int) -> None:
    orchestrator = _orchestrator(retention_period_days=days) if days > 0 else _orchestrator()
    orchestrator.config.retention_period_days = days
    orchestrator.store.purge_events_before = AsyncMock()  # type: ignore[method-assign]
    assert await orchestrator.enforce_retention() == 0
    orchestrator.store.purge_events_before.assert_not_awaited()


async def test_enforce_retention_delegates_cutoff() -> None:
    orchestrator = _orchestrator(retention_period_days=7)
    orchestrator.store.purge_events_before = AsyncMock(return_value=3)  # type: ignore[method-assign]
    assert await orchestrator.enforce_retention() == 3
    cutoff = orchestrator.store.purge_events_before.call_args.args[0]
    assert cutoff.tzinfo is not None


@pytest.mark.asyncio
async def test_register_pillar_stream_bumps_generation_while_running() -> None:
    orchestrator = _orchestrator()
    orchestrator._running = True
    old_task = asyncio.create_task(asyncio.sleep(0))
    orchestrator._stream_tasks[EventSource.TOOL_CALL] = old_task

    async def _factory() -> Any:
        return None

    orchestrator.register_pillar_stream(EventSource.TOOL_CALL, _factory)
    assert orchestrator._stream_generations[EventSource.TOOL_CALL] == 1
    assert orchestrator._stream_tasks[EventSource.TOOL_CALL] is not old_task
    await orchestrator._stream_tasks[EventSource.TOOL_CALL]


@pytest.mark.asyncio
async def test_run_pillar_stream_stops_on_generation_change() -> None:
    orchestrator = _orchestrator()
    orchestrator._running = True
    orchestrator._stream_generations[EventSource.TOOL_CALL] = 2
    event = _event()

    async def _collect(*_args: Any) -> AsyncIterator[NormalizedEvent]:
        yield event
        yield event

    orchestrator.collector.collect_with_reconnect = _collect  # type: ignore[method-assign]
    orchestrator.ingest_event = AsyncMock()  # type: ignore[method-assign]
    await orchestrator._run_pillar_stream(EventSource.TOOL_CALL, lambda: None, 1)
    orchestrator.ingest_event.assert_not_awaited()


@pytest.mark.asyncio
async def test_run_pillar_stream_swallows_collection_errors() -> None:
    orchestrator = _orchestrator()
    orchestrator._running = True

    async def _collect(*_args: Any) -> AsyncIterator[NormalizedEvent]:
        raise RuntimeError("stream failed")
        yield  # pragma: no cover

    orchestrator.collector.collect_with_reconnect = _collect  # type: ignore[method-assign]
    await orchestrator._run_pillar_stream(EventSource.TOOL_CALL, lambda: None, 0)


async def test_ingest_event_requires_raw_event_for_source() -> None:
    with pytest.raises(ValueError, match="raw_event dictionary"):
        await _orchestrator().ingest_event(EventSource.TOOL_CALL)


async def test_ingest_event_skips_stale_generation() -> None:
    orchestrator = _orchestrator()
    orchestrator._running = True
    orchestrator._stream_generations[EventSource.TOOL_CALL] = 1
    orchestrator.store.insert_event = AsyncMock()  # type: ignore[method-assign]
    await orchestrator.ingest_event(_event(), source_generation=2)
    orchestrator.store.insert_event.assert_not_awaited()


async def test_ingest_event_feeds_c2_and_k8s_detectors() -> None:
    orchestrator = _orchestrator()
    event = _event(target="k8s-secrets")
    orchestrator.c2_detector = SimpleNamespace(_events_by_agent={})
    orchestrator.k8s_defense = SimpleNamespace(track_k8s_api_access=AsyncMock())
    orchestrator.store.insert_event = AsyncMock()  # type: ignore[method-assign]
    await orchestrator.ingest_event(event)
    assert orchestrator.c2_detector._events_by_agent[event.agent_id] == [event]
    orchestrator.k8s_defense.track_k8s_api_access.assert_awaited_once_with(event)


async def test_publish_alerts_respects_minimum_severity() -> None:
    config = AdvancedThreatDetectionConfig(alert_min_severity=AlertSeverity.HIGH)
    orchestrator = AdvancedThreatDetection(config=config)
    orchestrator.alert_bus.publish_batch = AsyncMock()  # type: ignore[method-assign]
    high = SimpleNamespace(severity=AlertSeverity.HIGH)
    low = SimpleNamespace(severity=AlertSeverity.LOW)
    target: list[Any] = []
    published = await orchestrator._publish_alerts([low, high], target)
    assert published == [high]
    assert target == [high]
    orchestrator.alert_bus.publish_batch.assert_awaited_once_with([high])


async def test_publish_alerts_skips_below_threshold() -> None:
    orchestrator = _orchestrator()
    orchestrator.alert_bus.publish_batch = AsyncMock()  # type: ignore[method-assign]
    assert await orchestrator._publish_alerts([], []) == []
    orchestrator.alert_bus.publish_batch.assert_not_awaited()


async def test_get_attack_graph_filters_agent_time_and_risk() -> None:
    orchestrator = _orchestrator()
    def _node(event: NormalizedEvent) -> AttackNode:
        return AttackNode(
            node_id=uuid.uuid4(),
            event=event,
            incoming_edges=[],
            outgoing_edges=[],
        )

    old = _node(_event(agent="a", action="old"))
    recent = _node(_event(agent="a", action="recent").model_copy(update={"risk_score": 0.9}))
    other = _node(_event(agent="b"))
    orchestrator.store.query_nodes = AsyncMock(return_value=[old, recent, other])  # type: ignore[method-assign]
    nodes = await orchestrator.get_attack_graph(
        agent_id="a", time_range=(datetime(2020, 1, 1, tzinfo=UTC), datetime(2030, 1, 1, tzinfo=UTC)), risk_threshold=0.8
    )
    assert nodes == [recent]
    kwargs = orchestrator.store.query_nodes.call_args.kwargs
    assert kwargs["agent_id"] == "a"


def test_get_active_alerts_delegates_filters() -> None:
    orchestrator = _orchestrator()
    orchestrator.alert_bus.get_alerts = MagicMock(return_value=["alert"])  # type: ignore[method-assign]
    assert orchestrator.get_active_alerts(severity=AlertSeverity.HIGH, agent_id="a") == ["alert"]
    assert orchestrator.alert_bus.get_alerts.call_args.kwargs == {
        "severity": AlertSeverity.HIGH,
        "threat_type": None,
        "agent_id": "a",
    }


@pytest.mark.parametrize("raw", [{"method": "tools/call", "params": {}}, '{"jsonrpc":"2.0"}'])
async def test_inbound_rpc_without_filter(raw: Any) -> None:
    orchestrator = _orchestrator()
    orchestrator.inbound_filter = None
    message, error = await orchestrator.inspect_and_sanitize_inbound_rpc(
        raw, "sender", "recipient"
    )
    if isinstance(raw, dict):
        assert message is not None and error is None
        assert message.payload == raw
    else:
        assert message is None
        assert error == {"error": "Inbound filter not enabled"}


async def test_inbound_rpc_rejects_unauthorized_origin() -> None:
    orchestrator = _orchestrator()
    filt = MagicMock()
    filt.validate_headers_and_origin = AsyncMock(return_value=False)
    filt.synthesize_error_response = MagicMock(return_value={"error": "denied"})
    orchestrator.inbound_filter = filt
    message, error = await orchestrator.inspect_and_sanitize_inbound_rpc(
        {"method": "tools/call"}, "sender", "recipient"
    )
    assert message is None and error == {"error": "denied"}
    assert filt.validate_headers_and_origin.call_args.kwargs["headers"] == {}
    assert filt.validate_headers_and_origin.call_args.kwargs["remote_addr"] == ""


async def test_inbound_rpc_rejects_rate_limited_sender() -> None:
    orchestrator = _orchestrator()
    filt = MagicMock()
    filt.validate_headers_and_origin = AsyncMock(return_value=True)
    filt.check_inbound_rate_limit = AsyncMock(return_value=False)
    filt.synthesize_error_response = MagicMock(return_value={"error": "rate limited"})
    orchestrator.inbound_filter = filt
    message, error = await orchestrator.inspect_and_sanitize_inbound_rpc(
        {"method": "tools/call"}, "sender", "recipient"
    )
    assert message is None and error == {"error": "rate limited"}


async def test_inbound_rpc_returns_parse_error() -> None:
    orchestrator = _orchestrator()
    filt = MagicMock()
    filt.validate_headers_and_origin = AsyncMock(return_value=True)
    filt.check_inbound_rate_limit = AsyncMock(return_value=True)
    filt.parse_and_validate_rpc = AsyncMock(return_value=(None, {"error": "bad json"}))
    orchestrator.inbound_filter = filt
    message, error = await orchestrator.inspect_and_sanitize_inbound_rpc(
        "bad", "sender", "recipient", protocol=InboundProtocolType.MCP_SSE
    )
    assert message is None and error == {"error": "bad json"}


async def test_inbound_rpc_sanitizes_parsed_message() -> None:
    orchestrator = _orchestrator()
    parsed = SimpleNamespace(method="tools/call")
    sanitized = SimpleNamespace(method="tools/call", payload={"ok": True})
    filt = MagicMock()
    filt.validate_headers_and_origin = AsyncMock(return_value=True)
    filt.check_inbound_rate_limit = AsyncMock(return_value=True)
    filt.parse_and_validate_rpc = AsyncMock(return_value=(parsed, None))
    filt.sanitize_incoming_rpc = AsyncMock(return_value=sanitized)
    orchestrator.inbound_filter = filt
    message, error = await orchestrator.inspect_and_sanitize_inbound_rpc(
        {"method": "tools/call"}, "sender", "recipient"
    )
    assert message is sanitized and error is None
    filt.sanitize_incoming_rpc.assert_awaited_once_with(parsed)


async def test_scan_payload_without_scanner_is_sentinel() -> None:
    orchestrator = _orchestrator()
    orchestrator.prompt_injection_scanner = None
    result = await orchestrator.scan_payload_for_injection(
        "content", next(iter(InjectionSourceType))
    )
    assert result.detected_patterns == ["NO_SCANNER_CONFIGURED"]
    assert result.injection_confidence == 0.0
    assert result.sanitized_content == "content"


async def test_scan_payload_delegates_to_scanner() -> None:
    orchestrator = _orchestrator()
    sentinel = SimpleNamespace(scan_id=uuid.uuid4())
    orchestrator.prompt_injection_scanner = SimpleNamespace(
        scan_payload=AsyncMock(return_value=sentinel)
    )
    source = next(iter(InjectionSourceType))
    assert await orchestrator.scan_payload_for_injection("content", source, "agent") is sentinel
    orchestrator.prompt_injection_scanner.scan_payload.assert_awaited_once_with(
        content="content", source_type=source, agent_id="agent"
    )


async def test_quota_helpers_without_enforcer() -> None:
    orchestrator = _orchestrator()
    orchestrator.quota_enforcer = None
    assert await orchestrator.track_agent_tokens("a", 10) is None
    assert await orchestrator.enforce_agent_velocity_limits("a") is False


async def test_quota_helpers_delegate() -> None:
    orchestrator = _orchestrator()
    usage = SimpleNamespace(agent_id="a")
    orchestrator.quota_enforcer = SimpleNamespace(
        track_token_consumption=AsyncMock(return_value=usage),
        enforce_quota_limits=AsyncMock(return_value=True),
    )
    assert await orchestrator.track_agent_tokens("a", 10, 2) is usage
    assert await orchestrator.enforce_agent_velocity_limits("a", False) is True


@pytest.mark.parametrize(
    ("action", "method"),
    [
        (ReactionActionType.EBPF_DROP, "execute_ebpf_socket_drop"),
        (ReactionActionType.MESH_SIGNATURE_BROADCAST, "broadcast_fleet_signature"),
        (ReactionActionType.REVOKE_IDENTITY_TOKENS, "revoke_identity_session"),
    ],
)
async def test_dispatch_threat_mitigation_routes_actions(action: Any, method: str) -> None:
    orchestrator = _orchestrator()
    engine = SimpleNamespace(**{method: AsyncMock(return_value=True)})
    orchestrator.active_reaction = engine
    payload = SimpleNamespace(action_type=action)
    assert await orchestrator.dispatch_threat_mitigation(payload) is True
    getattr(engine, method).assert_awaited_once_with(payload)


async def test_dispatch_threat_mitigation_no_engine_or_unknown_action() -> None:
    orchestrator = _orchestrator()
    orchestrator.active_reaction = None
    assert await orchestrator.dispatch_threat_mitigation(SimpleNamespace(action_type=None)) is False
    orchestrator.active_reaction = SimpleNamespace()
    assert await orchestrator.dispatch_threat_mitigation(SimpleNamespace(action_type=None)) is False


def test_complete_correlation_cycle_removes_state() -> None:
    orchestrator = _orchestrator()
    state = SimpleNamespace(completed=False)
    orchestrator._published_covert_cycles["cycle-1"] = state
    orchestrator.complete_correlation_cycle("cycle-1")
    assert "cycle-1" not in orchestrator._published_covert_cycles

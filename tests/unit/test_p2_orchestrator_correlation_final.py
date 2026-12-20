"""Remaining P2 coverage for AdvancedThreatDetection correlation branches."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from blackwall.enterprise.advanced_threat_detection import orchestrator as orch_module
from blackwall.enterprise.advanced_threat_detection.config import (
    AdvancedThreatDetectionConfig,
)
from blackwall.enterprise.advanced_threat_detection.enums import AlertSeverity
from blackwall.enterprise.advanced_threat_detection.orchestrator import (
    AdvancedThreatDetection,
    CorrelationCycleState,
)

BASE = datetime(2026, 1, 1, tzinfo=UTC)
WINDOW = (BASE - timedelta(minutes=1), BASE + timedelta(minutes=10))


def _orchestrator(severity: AlertSeverity = AlertSeverity.HIGH) -> AdvancedThreatDetection:
    config = AdvancedThreatDetectionConfig(
        enable_path_correlation=False,
        enable_swarm_detection=False,
        enable_exploit_analysis=False,
        enable_ailm_tracking=False,
        enable_c2_detection=False,
        enable_k8s_defense=False,
        enable_registry_monitor=False,
        enable_active_reaction=False,
        enable_inbound_filter=False,
        enable_prompt_injection=False,
        enable_quota_enforcer=False,
    )
    orchestrator = AdvancedThreatDetection(config=config)
    bus = MagicMock()
    for method in (
        "map_attack_path_severity",
        "map_exploit_chain_severity",
        "map_ailm_severity",
        "map_c2_severity",
        "map_k8s_severity",
        "map_swarm_severity",
        "map_registry_severity",
    ):
        getattr(bus, method).return_value = severity
    bus.generate_covert_channel_alert.return_value = SimpleNamespace(
        alert_id=uuid.uuid4(),
        timestamp=BASE,
        severity=severity,
        threat_type="covert_channel",
        title="covert",
        description="covert channel",
        agent_id="agent-1",
        evidence={},
    )
    bus.publish_batch = AsyncMock()
    orchestrator.alert_bus = bus
    orchestrator.throttler.should_throttle = MagicMock(return_value=False)  # type: ignore[method-assign]
    orchestrator.throttler.get_analysis_depth = MagicMock(return_value=10)  # type: ignore[method-assign]
    return orchestrator


def _reactions() -> SimpleNamespace:
    return SimpleNamespace(
        execute_ebpf_socket_drop=AsyncMock(),
        broadcast_fleet_signature=AsyncMock(),
        revoke_identity_session=AsyncMock(),
    )


def _path(risk: float = 0.8, severity: AlertSeverity = AlertSeverity.CRITICAL) -> Any:
    return SimpleNamespace(
        path_id=uuid.uuid4(),
        risk_score=risk,
        nodes=[object(), object()],
        correlation_score=0.9,
        attack_stages=["T1059"],
        _severity=severity,
    )


async def test_correlate_rejects_empty_agent_id() -> None:
    with pytest.raises(ValueError, match="agent_id must not be empty"):
        await _orchestrator().correlate_agent_threats("   ")


async def test_throttling_degrades_default_time_window() -> None:
    orchestrator = _orchestrator()
    orchestrator.path_correlator = SimpleNamespace(
        correlate_attack_paths=AsyncMock(return_value=[])
    )
    orchestrator.throttler.should_throttle = MagicMock(return_value=True)  # type: ignore[method-assign]
    seen: dict[str, Any] = {}

    def _record(**kwargs: Any) -> Any:
        seen.update(kwargs)
        return asyncio_sleep_zero()

    orchestrator.path_correlator.correlate_attack_paths = MagicMock(side_effect=_record)
    with patch.object(orch_module, "_get_current_memory_mb", return_value=1.0):
        await orchestrator.correlate_agent_threats("agent-1")
    assert "time_window" in seen
    start, end = seen["time_window"]
    assert (end - start).total_seconds() == max(
        1.0, orchestrator.config.temporal_window_seconds * 0.5
    )


def asyncio_sleep_zero() -> Any:
    async def _noop() -> list[Any]:
        return []

    return _noop()


async def test_path_correlation_publishes_alert_and_reacts() -> None:
    orchestrator = _orchestrator(severity=AlertSeverity.CRITICAL)
    path = _path()
    orchestrator.alert_bus.map_attack_path_severity.return_value = (
        AlertSeverity.CRITICAL
    )
    orchestrator.path_correlator = SimpleNamespace(
        correlate_attack_paths=AsyncMock(return_value=[path])
    )
    orchestrator.active_reaction = _reactions()

    with patch.object(orch_module, "_get_current_memory_mb", return_value=1.0):
        alerts = await orchestrator.correlate_agent_threats("agent-1", WINDOW)

    assert len(alerts) == 1
    assert alerts[0].threat_type == "attack_path"
    orchestrator.active_reaction.execute_ebpf_socket_drop.assert_awaited_once()
    orchestrator.active_reaction.broadcast_fleet_signature.assert_awaited_once()


async def test_path_reaction_failures_are_isolated() -> None:
    orchestrator = _orchestrator(severity=AlertSeverity.CRITICAL)
    orchestrator.alert_bus.map_attack_path_severity.return_value = (
        AlertSeverity.CRITICAL
    )
    orchestrator.path_correlator = SimpleNamespace(
        correlate_attack_paths=AsyncMock(return_value=[_path()])
    )
    reactions = _reactions()
    reactions.execute_ebpf_socket_drop.side_effect = RuntimeError("ebpf failed")
    reactions.broadcast_fleet_signature.side_effect = RuntimeError("mesh failed")
    orchestrator.active_reaction = reactions

    with patch.object(orch_module, "_get_current_memory_mb", return_value=1.0):
        assert len(await orchestrator.correlate_agent_threats("agent-1", WINDOW)) == 1
    reactions.execute_ebpf_socket_drop.assert_awaited_once()
    reactions.broadcast_fleet_signature.assert_awaited_once()


@pytest.mark.parametrize(
    ("novelty", "confidence"),
    [(0.9, 0.1), (0.1, 0.8), (0.1, 0.1)],
)
async def test_exploit_chain_novelty_or_confidence_threshold(
    novelty: float, confidence: float
) -> None:
    orchestrator = _orchestrator()
    chain = SimpleNamespace(
        chain_id=uuid.uuid4(),
        novelty_score=novelty,
        chaining_confidence=confidence,
        exploits=[("step", SimpleNamespace(value="T1059"))],
    )
    orchestrator.exploit_analyzer = SimpleNamespace(
        detect_chains=AsyncMock(return_value=[chain])
    )
    with patch.object(orch_module, "_get_current_memory_mb", return_value=1.0):
        alerts = await orchestrator.correlate_agent_threats("agent-1", WINDOW)
    assert [a.threat_type for a in alerts] == (
        ["exploit_chain"] if (novelty >= 0.6 or confidence >= 0.5) else []
    )


async def test_ailm_high_risk_triggers_revocation() -> None:
    orchestrator = _orchestrator()
    orchestrator.alert_bus.map_ailm_severity.return_value = AlertSeverity.HIGH
    orchestrator.ailm_tracker = SimpleNamespace(
        detect_permission_composition=AsyncMock(
            return_value=[
                SimpleNamespace(
                    risk_level="HIGH",
                    boundary_crossings=2,
                    composed_permissions={"read", "write"},
                )
            ]
        )
    )
    orchestrator.active_reaction = _reactions()
    with patch.object(orch_module, "_get_current_memory_mb", return_value=1.0):
        alerts = await orchestrator.correlate_agent_threats("agent-1", WINDOW)
    assert [a.threat_type for a in alerts] == ["ailm"]
    orchestrator.active_reaction.revoke_identity_session.assert_awaited_once()


async def test_c2_and_k8s_evidence_publish_alerts() -> None:
    orchestrator = _orchestrator()
    orchestrator.c2_detector = SimpleNamespace(
        detect_c2_establishment=AsyncMock(
            return_value=[
                SimpleNamespace(
                    c2_endpoints=["evil.example"],
                    communication_pattern="beacon",
                    persistence_indicators=["cron"],
                )
            ]
        )
    )
    k8s = SimpleNamespace(
        threat_type="token_theft",
        pod_name="pod-1",
        namespace="default",
        evidence={"src": "test"},
    )
    orchestrator.k8s_defense = SimpleNamespace(
        detect_pod_token_theft=AsyncMock(return_value=[k8s]),
        detect_secrets_exfiltration=AsyncMock(return_value=[k8s]),
    )
    with patch.object(orch_module, "_get_current_memory_mb", return_value=1.0):
        alerts = await orchestrator.correlate_agent_threats("agent-1", WINDOW)
    assert sorted(a.threat_type for a in alerts) == ["c2_infrastructure", "k8s_threat", "k8s_threat"]


async def test_swarm_correlation_and_covert_dedup_cycle() -> None:
    orchestrator = _orchestrator(severity=AlertSeverity.CRITICAL)
    covert = SimpleNamespace(
        channel_type="DNS",
        coordinating_agents=["agent-1", "agent-2"],
        first_detected=BASE,
        last_detected=BASE + timedelta(minutes=1),
    )
    swarm = SimpleNamespace(
        swarm_id=uuid.uuid4(),
        agent_ids={"agent-1", "agent-2"},
        coordination_score=0.95,
        temporal_correlation=0.9,
        shared_patterns=["dns"],
        covert_channels=[covert],
    )
    orchestrator.swarm_detector = SimpleNamespace(
        detect_swarms=AsyncMock(return_value=[swarm])
    )
    orchestrator.active_reaction = _reactions()
    cycle = "cycle-1"
    with patch.object(orch_module, "_get_current_memory_mb", return_value=1.0):
        first = await orchestrator.correlate_agent_threats("agent-1", WINDOW, cycle_id=cycle)
        second = await orchestrator.correlate_agent_threats("agent-1", WINDOW, cycle_id=cycle)
    assert [a.threat_type for a in first] == ["agent_swarm", "covert_channel"]
    assert [a.threat_type for a in second] == ["agent_swarm"]
    assert isinstance(orchestrator._published_covert_cycles[cycle], CorrelationCycleState)


async def test_covert_dedup_set_and_tuple_cycle_states() -> None:
    orchestrator = _orchestrator()
    covert = SimpleNamespace(
        channel_type="DNS",
        coordinating_agents=["agent-1"],
        first_detected=BASE,
        last_detected=BASE + timedelta(minutes=1),
    )
    swarm = SimpleNamespace(
        swarm_id=uuid.uuid4(),
        agent_ids={"agent-1"},
        coordination_score=0.9,
        temporal_correlation=0.9,
        shared_patterns=["dns"],
        covert_channels=[covert],
    )
    orchestrator.swarm_detector = SimpleNamespace(
        detect_swarms=AsyncMock(return_value=[swarm])
    )
    key = (
        covert.channel_type,
        frozenset(covert.coordinating_agents),
        covert.first_detected,
        covert.last_detected,
    )
    orchestrator._published_covert_cycles["set-cycle"] = {key}
    orchestrator._published_covert_cycles["tuple-cycle"] = (BASE, {key})
    with patch.object(orch_module, "_get_current_memory_mb", return_value=1.0):
        set_alerts = await orchestrator.correlate_agent_threats("agent-1", WINDOW, "set-cycle")
        tuple_alerts = await orchestrator.correlate_agent_threats("agent-1", WINDOW, "tuple-cycle")
    assert "covert_channel" not in [a.threat_type for a in set_alerts]
    assert "covert_channel" not in [a.threat_type for a in tuple_alerts]


@pytest.mark.parametrize(
    ("evidence", "expected_alerts"),
    [
        (
            SimpleNamespace(
                event_ids={f"e{i}" for i in range(5)},
                cve_candidates=[],
                probing_event_count=None,
            ),
            1,
        ),
        (
            SimpleNamespace(event_ids=[], cve_candidates=["CVE-1"], probing_event_count=None),
            1,
        ),
        (
            SimpleNamespace(
                event_ids=[],
                cve_candidates=[],
                probing_event_count=6,
                exploit_indicators=[],
            ),
            1,
        ),
    ],
)
async def test_registry_probing_thresholds(evidence: Any, expected_alerts: int) -> None:
    orchestrator = _orchestrator()
    evidence.registry_type = "pypi"
    evidence.package_name = "pkg"
    evidence.exploit_indicators = getattr(evidence, "exploit_indicators", [])
    orchestrator.registry_monitor = SimpleNamespace(
        detect_exploit_probing=AsyncMock(return_value=[evidence])
    )
    with patch.object(orch_module, "_get_current_memory_mb", return_value=1.0):
        alerts = await orchestrator.correlate_agent_threats("agent-1", WINDOW)
    assert len(alerts) == expected_alerts


async def test_no_detectors_returns_no_alerts() -> None:
    orchestrator = _orchestrator()
    with patch.object(orch_module, "_get_current_memory_mb", return_value=1.0):
        assert await orchestrator.correlate_agent_threats("agent-1", WINDOW) == []

"""TDD contract for native one-pass domain extraction in swarm shared-infrastructure detection."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from unittest.mock import patch

from blackwall import _core_rs
from blackwall.enterprise.advanced_threat_detection.models import (
    EventSource,
    NormalizedEvent,
)
from blackwall.enterprise.advanced_threat_detection.swarm import AgentSwarmDetector


def _event(agent_id: str, target: str, ip: str) -> NormalizedEvent:
    return NormalizedEvent(
        event_id=str(uuid.uuid4()),
        timestamp=datetime.now(UTC),
        source=EventSource.IDENTITY_ACCESS,
        agent_id=agent_id,
        action="connect",
        target=target,
        metadata={"ip": ip},
        risk_score=0.8,
    )


def _two_agents(target: str, ip: str) -> dict[str, list[NormalizedEvent]]:
    return {
        "agent-1": [_event("agent-1", target, ip)],
        "agent-2": [_event("agent-2", target, ip)],
    }


def test_shared_infrastructure_delegates_domains_to_native_extractor() -> None:
    """Domain extraction is batched through _core_rs.extract_iocs once per agent."""
    detector = AgentSwarmDetector()
    events_by_agent = _two_agents("evil.c2.org", "192.168.1.50")
    native_extract = _core_rs.extract_iocs

    with patch.object(
        _core_rs, "extract_iocs", side_effect=lambda strings: native_extract(strings)
    ) as native:
        patterns = detector._extract_shared_infrastructure(events_by_agent)

    assert native.call_count == 2
    assert all(len(call.args[0]) >= 2 for call in native.call_args_list)
    assert "domain:evil.c2.org" in patterns
    assert "ip:192.168.1.50" in patterns


def test_shared_infrastructure_preserves_host_aware_ip_semantics() -> None:
    """A path-embedded IP must not become a shared pattern, while domains still are."""
    detector = AgentSwarmDetector()
    url = "https://artifactory.internal/api/198.51.100.5/storage"
    patterns = detector._extract_shared_infrastructure(_two_agents(url, "10.0.0.9"))

    assert "ip:198.51.100.5" not in patterns
    assert "domain:artifactory.internal" in patterns
    assert "ip:10.0.0.9" in patterns


def test_shared_infrastructure_pure_python_fallback_matches_native() -> None:
    """With no native extension, the legacy regex path produces the same patterns."""
    detector = AgentSwarmDetector()
    events_by_agent = _two_agents("evil.c2.org", "192.168.1.50")

    with patch(
        "blackwall.enterprise.advanced_threat_detection.swarm._core_rs", None
    ):
        patterns = detector._extract_shared_infrastructure(events_by_agent)

    assert "domain:evil.c2.org" in patterns
    assert "ip:192.168.1.50" in patterns


def test_shared_infrastructure_counts_resources_per_agent_not_per_event() -> None:
    """Duplicate resource strings within one agent must not be counted as shared."""
    detector = AgentSwarmDetector()
    events_by_agent = _two_agents("benign.example.org", "10.1.2.3")
    for events in events_by_agent.values():
        events.append(_event(events[0].agent_id, "benign.example.org", "10.1.2.3"))
        events[-1].metadata = {"url": "https://internal.local/api"}

    patterns = detector._extract_shared_infrastructure(events_by_agent)

    assert "resource:https://internal.local/api" in patterns
    assert patterns == sorted(set(patterns))

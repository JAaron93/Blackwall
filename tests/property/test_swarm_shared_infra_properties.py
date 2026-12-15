"""Property invariants for native-backed swarm shared-infrastructure extraction."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

from hypothesis import given, settings
from hypothesis import strategies as st

from blackwall.enterprise.advanced_threat_detection.models import (
    EventSource,
    NormalizedEvent,
)
from blackwall.enterprise.advanced_threat_detection.swarm import AgentSwarmDetector

_DOMAIN = st.from_regex(r"[a-z]{3,8}\.[a-z]{2,6}\.[a-z]{2,4}", fullmatch=True)
_LAST_OCTET = st.integers(min_value=1, max_value=254)


def _event(agent_id: str, target: str, ip: str) -> NormalizedEvent:
    return NormalizedEvent(
        event_id=str(uuid.uuid4()),
        timestamp=datetime.now(UTC),
        source=EventSource.TOOL_CALL,
        agent_id=agent_id,
        action="connect",
        target=target,
        metadata={"ip": ip},
        risk_score=0.7,
    )


@settings(max_examples=40, deadline=None)
@given(domain=_DOMAIN, last_octet=_LAST_OCTET)
def test_shared_infrastructure_patterns_are_sorted_unique_and_complete(
    domain: str, last_octet: int
) -> None:
    ip = f"192.168.1.{last_octet}"
    detector = AgentSwarmDetector()
    events_by_agent = {
        f"agent-{n}": [_event(f"agent-{n}", domain, ip)] for n in (1, 2)
    }

    patterns = detector._extract_shared_infrastructure(events_by_agent)

    assert patterns == sorted(set(patterns))
    assert f"ip:{ip}" in patterns
    assert f"domain:{domain}" in patterns
    assert all(p.startswith(("ip:", "domain:", "resource:")) for p in patterns)


@settings(max_examples=25, deadline=None)
@given(last_octet=_LAST_OCTET, path_ip=_LAST_OCTET)
def test_path_embedded_ips_never_become_shared_patterns(
    last_octet: int, path_ip: int
) -> None:
    shared_ip = f"10.0.0.{last_octet}"
    path_ip_literal = f"198.51.100.{path_ip}"
    url = f"https://artifactory.internal/api/{path_ip_literal}/storage"
    detector = AgentSwarmDetector()
    events_by_agent = {
        f"agent-{n}": [_event(f"agent-{n}", url, shared_ip)] for n in (1, 2)
    }

    patterns = detector._extract_shared_infrastructure(events_by_agent)

    assert f"ip:{path_ip_literal}" not in patterns
    assert f"ip:{shared_ip}" in patterns
    assert "domain:artifactory.internal" in patterns


@settings(max_examples=25, deadline=None)
@given(domain=_DOMAIN)
def test_one_agent_alone_never_produces_shared_patterns(domain: str) -> None:
    detector = AgentSwarmDetector()
    patterns = detector._extract_shared_infrastructure(
        {"solo": [_event("solo", domain, "192.168.1.10")]}
    )
    assert patterns == []

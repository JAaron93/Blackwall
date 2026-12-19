"""Final P1 branch coverage for :mod:`blackwall.sync_resolver`.

The cases here target branches the existing SyncResolver suites leave open.
Everything is exercised with recording stubs at module boundaries: no network
calls, no live credentials, no audit hooks and no real process signals are used.
"""

from __future__ import annotations

import asyncio
import json
import logging
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from blackwall.models import (
    CachedIndicatorResponse,
    CBMResponse,
    SinkType,
    SwarmContextSummary,
    ToolCallContext,
    Verdict,
    VerdictDecision,
)
from blackwall.policy.models import StructuralAction
from blackwall.policy.semantic import (
    SemanticTriageResult,
    Tier2EscalationVerdict,
)
from blackwall.resolver import TokenBucketRateLimiter
from blackwall.sync_resolver import SyncResolver, ThreatSignaturePayload
from blackwall.threat_intel.models import (
    ThreatIndicatorType,
    ThreatIntelResponse,
)
from blackwall.threat_intel.otx import OTXLookupError

_LOGGER = "blackwall.sync_resolver"


# ---------------------------------------------------------------------------
# Helpers / recording stubs
# ---------------------------------------------------------------------------


def _resolver(
    *,
    client: Any = None,
    demo_mode: bool = False,
    semantic: bool = False,
    repo: Any = None,
    **kwargs: Any,
) -> SyncResolver:
    """Build a resolver that never runs background work or real analytics."""
    resolver = SyncResolver(
        client=client if client is not None else MagicMock(),
        demo_mode=demo_mode,
        enable_semantic_triage=semantic,
        repo=repo,
        **kwargs,
    )
    # Background coroutines would otherwise reach real Gemini/analytics code.
    # Closing them keeps the SLA path exercised without doing any I/O.
    resolver._schedule_task = lambda coro: coro.close()
    return resolver


def _context(
    tool_name: str = "list_files",
    arguments: dict[str, Any] | None = None,
    metadata: dict[str, Any] | None = None,
) -> ToolCallContext:
    return ToolCallContext(
        tool_name=tool_name,
        arguments=arguments if arguments is not None else {},
        metadata=metadata,
    )


def _fixed_score(resolver: SyncResolver, score: float) -> None:
    """Freeze score aggregation so verdict-threshold logic is isolated."""
    resolver._compute_threat_score = AsyncMock(return_value=score)  # type: ignore[method-assign]


def _policy_server(
    *,
    policy: Any = None,
    decision: Any = None,
    rule_id: str = "rule-1",
    raises: Exception | None = None,
    with_evaluate: bool = True,
) -> MagicMock:
    engine: Any
    if with_evaluate:
        engine = MagicMock()
        engine._policy = policy
        if raises is not None:
            engine.evaluate.side_effect = raises
        elif decision is None:
            engine.evaluate.return_value = SimpleNamespace()
        else:
            engine.evaluate.return_value = SimpleNamespace(
                decision=decision, ruleId=rule_id
            )
    else:
        engine = SimpleNamespace(_policy=policy)
    server = MagicMock()
    server.structural_engine = engine
    return server


def _ti_response(
    *, malicious: bool = False, risk_score: float = 0.0, error: str | None = None
) -> ThreatIntelResponse:
    return ThreatIntelResponse(
        indicator="8.8.8.8",
        indicator_type=ThreatIndicatorType.IPV4,
        is_malicious=malicious,
        risk_score=risk_score,
        provider_name="recording-stub",
        error=error,
    )


def _cbm_response(blast: int = 0, sinks: int = 0) -> CBMResponse:
    return CBMResponse(
        blast_radius=blast,
        critical_sinks=[SinkType.DATABASE] * sinks,
    )


def _verdict(decision: VerdictDecision, reasoning: str, score: float) -> Verdict:
    return Verdict(
        decision=decision, reasoning=reasoning, confidence_score=score
    )


# ===========================================================================
# Constructor wiring
# ===========================================================================


def test_default_swarm_provider_init_failure_is_isolated(caplog: Any) -> None:
    repo = MagicMock()
    # Only repos exposing this query are eligible for the default provider.
    repo.find_swarm_by_agent_or_fingerprint = MagicMock()
    with (
        patch(
            "blackwall.sync_resolver.SQLiteSwarmContextProvider",
            side_effect=RuntimeError("provider unavailable"),
        ),
        caplog.at_level(logging.WARNING, logger=_LOGGER),
    ):
        resolver = SyncResolver(client=MagicMock(), repo=repo)
    assert resolver.swarm_provider is None
    assert "Default swarm provider init failed" in caplog.text


def test_constructor_wires_mcp_urls_from_policy() -> None:
    policy = SimpleNamespace(
        mcpServers=SimpleNamespace(
            threatIntel=SimpleNamespace(url="http://ti.local"),
            codebaseMemory=SimpleNamespace(url="http://cbm.local"),
        )
    )
    server = _policy_server(policy=policy)
    threat_intel = SimpleNamespace(base_url="http://old-ti")
    cbm_client = SimpleNamespace(base_url="http://old-cbm")

    resolver = SyncResolver(
        client=MagicMock(),
        policy_server=server,
        threat_intel=threat_intel,
        cbm_client=cbm_client,
    )

    assert resolver.threat_intel.base_url == "http://ti.local"  # type: ignore[attr-defined]
    assert resolver.cbm_client.base_url == "http://cbm.local"  # type: ignore[attr-defined]


@pytest.mark.parametrize("case", ["missing-config", "missing-base-url"])
async def test_constructor_mcp_wiring_skips_incomplete_configs(case: str) -> None:
    if case == "missing-config":
        mcp = SimpleNamespace(threatIntel=SimpleNamespace(), codebaseMemory=None)
        threat_intel: Any = SimpleNamespace(base_url="unchanged")
        cbm_client: Any = SimpleNamespace(base_url="unchanged")
    else:
        mcp = SimpleNamespace(
            threatIntel=SimpleNamespace(url="http://ti.local"),
            codebaseMemory=SimpleNamespace(url="http://cbm.local"),
        )
        # Stubs that do not expose base_url: the wiring guards on hasattr.
        threat_intel = object()
        cbm_client = object()

    resolver = SyncResolver(
        client=MagicMock(),
        policy_server=_policy_server(policy=SimpleNamespace(mcpServers=mcp)),
        threat_intel=threat_intel,
        cbm_client=cbm_client,
    )
    resolver._schedule_task = lambda coro: coro.close()
    if case == "missing-config":
        assert resolver.threat_intel.base_url == "unchanged"  # type: ignore[attr-defined]
        assert resolver.cbm_client.base_url == "unchanged"  # type: ignore[attr-defined]
    else:
        assert resolver.threat_intel is threat_intel
        assert resolver.cbm_client is cbm_client


# ===========================================================================
# evaluate(): signature match, rate limit, structural policy and thresholds
# ===========================================================================


async def test_signature_match_blocks_and_records_metrics() -> None:
    resolver = _resolver()
    repo = AsyncMock()
    repo.find_matching_signature = AsyncMock(
        return_value={"attacker_intent": "known credential exfiltration"}
    )
    resolver.repo = repo

    with patch.object(resolver, "_schedule_attribution") as sched:
        verdict = await resolver.evaluate(
            _context("execute_bash", {"cmd": "cat /etc/shadow"})
        )

    assert verdict.decision is VerdictDecision.BLOCK
    assert "signature match" in verdict.reasoning
    assert "known credential exfiltration" in verdict.reasoning
    assert verdict.confidence_score == 1.0
    assert resolver._block_count == 1
    assert resolver._total_evaluations == 1
    sched.assert_called_once()
    repo.find_matching_signature.assert_awaited_once()


async def test_front_rate_limit_exhaustion_counts_quarantine() -> None:
    resolver = _resolver()
    resolver._rate_limiter = TokenBucketRateLimiter(capacity=1.0, refill_rate=0.0)
    with patch.object(resolver, "_schedule_attribution") as sched:
        await resolver.evaluate(_context())
        verdict = await resolver.evaluate(_context())
    assert verdict.decision is VerdictDecision.QUARANTINE
    assert "80 req/s" in verdict.reasoning
    assert resolver._rate_limit_hits == 1
    assert resolver._quarantine_count == 1
    assert resolver._total_evaluations == 2
    # The rate-limit path returns before attribution is scheduled.
    sched.assert_not_called()


@pytest.mark.parametrize(
    ("score", "expected"),
    [
        (0.25, VerdictDecision.BLOCK),
        (0.15, VerdictDecision.QUARANTINE),
        (0.05, VerdictDecision.ALLOW),
    ],
)
async def test_demo_mode_thresholds(score: float, expected: VerdictDecision) -> None:
    resolver = _resolver(demo_mode=True)
    _fixed_score(resolver, score)
    verdict = await resolver.evaluate(_context())
    assert verdict.decision is expected
    assert verdict.confidence_score == pytest.approx(score)
    assert {
        VerdictDecision.BLOCK: resolver._block_count,
        VerdictDecision.QUARANTINE: resolver._quarantine_count,
        VerdictDecision.ALLOW: resolver._allow_count,
    }[expected] == 1


@pytest.mark.parametrize(
    ("policy", "score", "expected"),
    [
        (
            SimpleNamespace(
                global_config=SimpleNamespace(
                    enableStructuralGating=False,
                    threatThreshold=0.60,
                    quarantineThreshold=0.30,
                )
            ),
            0.65,
            VerdictDecision.BLOCK,
        ),
        (
            SimpleNamespace(
                global_config=SimpleNamespace(
                    enableStructuralGating=False,
                    threatThreshold=0.60,
                    quarantineThreshold=0.30,
                )
            ),
            0.40,
            VerdictDecision.QUARANTINE,
        ),
        (
            SimpleNamespace(
                global_config=SimpleNamespace(
                    enableStructuralGating=False,
                    threatThreshold=0.60,
                    quarantineThreshold=0.30,
                )
            ),
            0.10,
            VerdictDecision.ALLOW,
        ),
    ],
)
async def test_production_thresholds_from_global_config(
    policy: Any, score: float, expected: VerdictDecision
) -> None:
    resolver = _resolver()
    resolver.policy_server = _policy_server(policy=policy)
    _fixed_score(resolver, score)
    verdict = await resolver.evaluate(_context())
    assert verdict.decision is expected


@pytest.mark.parametrize(
    ("score", "expected"),
    [
        (0.65, VerdictDecision.BLOCK),
        (0.40, VerdictDecision.QUARANTINE),
        (0.10, VerdictDecision.ALLOW),
    ],
)
async def test_production_thresholds_from_dict_policy(
    score: float, expected: VerdictDecision
) -> None:
    policy = {
        "global": {
            "enableStructuralGating": False,
            "threatThreshold": 0.60,
            "quarantineThreshold": 0.30,
        }
    }
    resolver = _resolver()
    resolver.policy_server = _policy_server(policy=policy)
    _fixed_score(resolver, score)
    verdict = await resolver.evaluate(_context())
    assert verdict.decision is expected


async def test_structural_block_uses_metadata_role_and_global_config() -> None:
    policy = SimpleNamespace(
        global_config=SimpleNamespace(
            enableStructuralGating=True,
            threatThreshold=0.75,
            quarantineThreshold=0.50,
        )
    )
    server = _policy_server(policy=policy, decision=StructuralAction.BLOCK, rule_id="exfil")
    resolver = _resolver()
    resolver.policy_server = server
    _fixed_score(resolver, 0.10)

    verdict = await resolver.evaluate(
        _context("execute_bash", {"cmd": "ls"}, {"environmentRole": "staging"})
    )

    assert verdict.decision is VerdictDecision.BLOCK
    assert "exfil" in verdict.reasoning
    assert verdict.confidence_score == 1.0
    engine = server.structural_engine
    engine.evaluate.assert_called_once()
    args = engine.evaluate.call_args.args
    assert args[1] == "staging"  # role chosen from environmentRole


@pytest.mark.parametrize(
    ("policy", "kwargs"),
    [
        (
            SimpleNamespace(
                global_config=SimpleNamespace(enableStructuralGating=False)
            ),
            {"decision": StructuralAction.BLOCK},
        ),
        (
            {"global": {"enableStructuralGating": False}},
            {"decision": StructuralAction.BLOCK},
        ),
        (None, {"with_evaluate": False}),
        (None, {"decision": None}),
        (None, {"decision": StructuralAction.ALLOW, "with_evaluate": True}),
        (
            SimpleNamespace(marker=True),  # truthy, no global_config, not a dict
            {"decision": StructuralAction.ALLOW},
        ),
        (None, {"raises": RuntimeError("policy engine down")}),
    ],
)
async def test_structural_gating_is_skipped_or_isolated(
    policy: Any, kwargs: dict[str, Any], caplog: Any
) -> None:
    resolver = _resolver()
    resolver.policy_server = _policy_server(policy=policy, **kwargs)
    _fixed_score(resolver, 0.05)
    with caplog.at_level(logging.WARNING, logger=_LOGGER):
        verdict = await resolver.evaluate(_context())
    assert verdict.decision is VerdictDecision.ALLOW
    assert resolver._block_count == 0
    if "raises" in kwargs:
        assert "Error evaluating structural policy" in caplog.text


# ===========================================================================
# Background task lifecycle
# ===========================================================================


async def test_failed_background_task_is_logged_by_done_callback(
    caplog: Any,
) -> None:
    resolver = SyncResolver(client=MagicMock())

    async def _boom() -> None:
        raise RuntimeError("background failed")

    with caplog.at_level(logging.WARNING, logger=_LOGGER):
        resolver._schedule_task(_boom())
        await resolver.flush_background_tasks()
        await asyncio.sleep(0)

    assert "Background task failed" in caplog.text
    assert resolver._background_tasks == set()


async def test_close_closes_an_existing_semantic_provider() -> None:
    resolver = _resolver()
    calls: list[str] = []

    class _Provider:
        async def aclose(self) -> None:
            calls.append("aclose")

    resolver._semantic_provider = _Provider()  # type: ignore[assignment]
    await resolver.close()
    assert calls == ["aclose"]


# ===========================================================================
# Swarm context resolution
# ===========================================================================


async def test_resolve_swarm_context_without_provider() -> None:
    resolver = _resolver()
    resolver.swarm_provider = None
    assert await resolver._resolve_swarm_context("agent", "fp") is None


async def test_resolve_swarm_context_with_sync_provider() -> None:
    summary = SwarmContextSummary(
        swarm_id=None, collective_name="synthetic-collective"
    )
    resolver = _resolver()
    resolver.swarm_provider = SimpleNamespace(  # type: ignore[assignment]
        resolve_swarm_context=lambda agent_id, fingerprint: summary
    )
    assert await resolver._resolve_swarm_context("agent", "fp") is summary


# ===========================================================================
# Notification sinks (isolated error handling)
# ===========================================================================


def _sink_args() -> tuple[Any, Any, Any]:
    report = SimpleNamespace(to_markdown=lambda: "# Incident report")
    identity = SimpleNamespace(
        agent_id="agent-1", agent_name="bot", identity_fingerprint="fp-1"
    )
    profile = SimpleNamespace(threat_score=0.9, total_attacks=2)
    return report, identity, profile


async def test_emit_sinks_stderr_failure_is_isolated(caplog: Any) -> None:
    resolver = _resolver()
    report, identity, profile = _sink_args()
    bad_stderr = MagicMock()
    bad_stderr.write.side_effect = OSError("stderr closed")
    with (
        patch("blackwall.sync_resolver.sys.stderr", bad_stderr),
        caplog.at_level(logging.WARNING, logger=_LOGGER),
    ):
        await resolver._emit_sinks(report, identity, profile)  # type: ignore[arg-type]
    assert "CLI alert sink output failed" in caplog.text


async def test_emit_sinks_sync_callback_failure_is_isolated(caplog: Any) -> None:
    def _raising_callback(report: Any) -> None:
        raise RuntimeError("callback down")

    resolver = _resolver(on_attacker_identified=_raising_callback)
    report, identity, profile = _sink_args()
    with (
        patch("blackwall.sync_resolver.sys.stderr", MagicMock()),
        caplog.at_level(logging.WARNING, logger=_LOGGER),
    ):
        await resolver._emit_sinks(report, identity, profile)  # type: ignore[arg-type]
    assert "Attacker identified callback failed" in caplog.text


async def test_emit_sinks_telemetry_failure_is_isolated(caplog: Any) -> None:
    telemetry = SimpleNamespace(
        create_span=MagicMock(side_effect=RuntimeError("telemetry down"))
    )
    resolver = _resolver(telemetry=telemetry)
    report, identity, profile = _sink_args()
    with (
        patch("blackwall.sync_resolver.sys.stderr", MagicMock()),
        caplog.at_level(logging.WARNING, logger=_LOGGER),
    ):
        await resolver._emit_sinks(report, identity, profile)  # type: ignore[arg-type]
    assert "OpenTelemetry span emission failed" in caplog.text
    telemetry.create_span.assert_called_once()
    attrs = telemetry.create_span.call_args.kwargs["attributes"]
    assert attrs["attacker.agent_id"] == "agent-1"
    assert attrs["attacker.score"] == 0.9


# ===========================================================================
# Threat-intel query: budget tracker shapes, indicator, dispatch, errors
# ===========================================================================


@pytest.mark.parametrize(
    ("children", "has_mock_children", "has_method"),
    [
        ({"try_acquire": object()}, True, True),
        ({"tryAcquire": object()}, True, True),
        ({}, True, True),
        (None, False, True),
        (None, False, False),
    ],
)
async def test_budget_tracker_dispatch_shapes(
    children: dict[str, Any] | None, has_mock_children: bool, has_method: bool
) -> None:
    resolver = _resolver(threat_intel=SimpleNamespace(query=lambda _: None))
    tracker: Any = SimpleNamespace()
    if has_mock_children:
        tracker._mock_children = children or {}
    if has_method:
        tracker.try_acquire = lambda: True
        tracker.tryAcquire = lambda: True
    resolver.threat_intel_budget_tracker = tracker  # type: ignore[assignment]

    result = await resolver._query_threat_intel(
        _context("http_request", {"url": "http://wd-bouygues.com/x"})
    )

    # A tracker that cannot grant a token defers the query; a granting tracker
    # reaches the stubbed provider (which returns None but counts as executed).
    if has_method:
        assert resolver._threat_intel_queries_deferred == 0
        assert resolver._threat_intel_queries_executed == 1
        assert resolver._threat_intel_budget_exhausted is False
    else:
        assert result is None
        assert resolver._threat_intel_queries_deferred == 1
        assert resolver._threat_intel_budget_exhausted is True


async def test_threat_intel_defers_without_an_indicator() -> None:
    resolver = _resolver(threat_intel=SimpleNamespace(query=lambda _: None))
    result = await resolver._query_threat_intel(_context("read_file", {"path": "x"}))
    assert result is None
    assert resolver._threat_intel_queries_deferred == 1
    assert resolver._threat_intel_queries_executed == 0


async def test_detect_indicator_type_failure_defaults_to_domain() -> None:
    seen: list[ThreatIndicatorType] = []

    class _Provider:
        def lookup(self, indicator: str, indicator_type: ThreatIndicatorType) -> Any:
            seen.append(indicator_type)
            return _ti_response()

    resolver = _resolver(threat_intel=_Provider())
    with patch(
        "blackwall.cli.detect_indicator_type", side_effect=RuntimeError("classify failed")
    ):
        await resolver._query_threat_intel(_context(arguments={"host": "8.8.8.8"}))
    assert seen == [ThreatIndicatorType.DOMAIN]


@pytest.mark.parametrize("method", ["query", "lookup", "queryIOC", "none"])
async def test_threat_intel_provider_dispatch(method: str) -> None:
    calls: list[tuple[Any, ...]] = []
    response = _ti_response()

    class _Query:
        def query(self, indicator: str) -> Any:
            calls.append((indicator,))
            return response

    class _Lookup:
        async def lookup(self, indicator: str, indicator_type: Any) -> Any:
            calls.append((indicator, indicator_type))
            return response

    class _QueryIOC:
        def queryIOC(self, indicator: str, indicator_type: Any) -> Any:
            calls.append((indicator, indicator_type))
            return response

    provider = {
        "query": _Query(),
        "lookup": _Lookup(),
        "queryIOC": _QueryIOC(),
        "none": object(),
    }[method]
    resolver = _resolver(threat_intel=provider)
    result = await resolver._query_threat_intel(
        _context(arguments={"host": "8.8.8.8"})
    )

    assert resolver._threat_intel_queries_executed == 1
    if method == "none":
        assert result is None
        assert calls == []
    else:
        assert result is response
        assert calls and calls[0][0] == "8.8.8.8"


async def test_threat_intel_generic_exception_defers(caplog: Any) -> None:
    class _Broken:
        def query(self, indicator: str) -> Any:
            raise RuntimeError("provider exploded")

    resolver = _resolver(threat_intel=_Broken())
    with caplog.at_level(logging.WARNING, logger=_LOGGER):
        result = await resolver._query_threat_intel(
            _context(arguments={"host": "8.8.8.8"})
        )
    assert result is None
    assert resolver._threat_intel_queries_deferred == 1
    assert resolver._threat_intel_budget_exhausted is False
    assert "continuing without threat intel" in caplog.text


async def test_typed_threat_intel_error_propagates() -> None:
    class _Broken:
        def query(self, indicator: str) -> Any:
            raise OTXLookupError("lookup failed across providers")

    resolver = _resolver(threat_intel=_Broken())
    with pytest.raises(OTXLookupError):
        await resolver._query_threat_intel(_context(arguments={"host": "8.8.8.8"}))
    assert resolver._threat_intel_queries_deferred == 1
    assert resolver._threat_intel_budget_exhausted is True


# ===========================================================================
# CBM query
# ===========================================================================


async def test_query_cbm_success_returns_response() -> None:
    expected = _cbm_response(blast=5, sinks=2)
    client = SimpleNamespace(query=AsyncMock(return_value=expected))
    resolver = _resolver(cbm_client=client)
    assert await resolver._query_cbm(_context()) is expected
    client.query.assert_awaited_once()


async def test_query_cbm_failure_is_isolated(caplog: Any) -> None:
    client = SimpleNamespace(query=AsyncMock(side_effect=RuntimeError("cbm down")))
    resolver = _resolver(cbm_client=client)
    with caplog.at_level(logging.WARNING, logger=_LOGGER):
        assert await resolver._query_cbm(_context()) is None
    assert "continuing without CBM signal" in caplog.text


# ===========================================================================
# Inline signature generation edge paths
# ===========================================================================


def _signature_client(parsed: Any = None, text: str = "") -> MagicMock:
    client = MagicMock()
    response = MagicMock()
    response.parsed = parsed
    response.text = text
    client.models.generate_content = MagicMock(return_value=response)
    return client


async def test_synthesis_rate_limit_skips_signature() -> None:
    resolver = _resolver(client=_signature_client())
    resolver._synthesis_rate_limiter = TokenBucketRateLimiter(
        capacity=0.0, refill_rate=0.0
    )
    await resolver._inline_generate_signature(
        _context(), _verdict(VerdictDecision.BLOCK, "x", 0.9)
    )
    assert resolver._inline_signatures_generated == 0
    resolver.client.models.generate_content.assert_not_called()


async def test_signature_generation_skips_gemini_without_models() -> None:
    repo = AsyncMock()
    repo.writeSignature = AsyncMock()
    resolver = _resolver(client=object(), repo=repo)
    resolver.aba = None
    await resolver._inline_generate_signature(
        _context("execute_bash", {"cmd": "ls"}),
        _verdict(VerdictDecision.BLOCK, "blocked", 0.9),
    )
    assert resolver._inline_signatures_generated == 1
    payload = repo.writeSignature.call_args.args[0]
    assert payload["targetTool"] == "execute_bash"
    assert payload["payloadPattern"] == "{'cmd': 'ls'}"


async def test_signature_generation_uses_aio_async_client() -> None:
    class _AioModels:
        async def generate_content(self, **kwargs: Any) -> Any:
            return SimpleNamespace(parsed=None, text="")

    client = SimpleNamespace(aio=SimpleNamespace(models=_AioModels()))
    repo = AsyncMock()
    repo.writeSignature = AsyncMock()
    resolver = _resolver(client=client, repo=repo)
    resolver.aba = None
    await resolver._inline_generate_signature(
        _context(), _verdict(VerdictDecision.BLOCK, "blocked", 0.9)
    )
    assert resolver._inline_signatures_generated == 1
    payload = repo.writeSignature.call_args.args[0]
    assert payload["payloadPattern"]


@pytest.mark.parametrize(
    ("parsed", "expected_intent", "expected_pattern", "expected_action"),
    [
        (
            {
                "attacker_intent": "dict-driven intent",
                "payload_pattern": "dict pattern",
                "mitigation_action": "QUARANTINE",
            },
            "dict-driven intent",
            "dict pattern",
            "QUARANTINE",
        ),
        (
            SimpleNamespace(
                attacker_intent="attr intent",
                payload_pattern="attr pattern",
                mitigation_action="",  # falsy -> mitigation branch skipped
            ),
            "attr intent",
            "attr pattern",
            "",
        ),
    ],
)
async def test_signature_parsed_dict_and_attribute_shapes(
    parsed: Any, expected_intent: str, expected_pattern: str, expected_action: str
) -> None:
    repo = AsyncMock()
    repo.writeSignature = AsyncMock()
    resolver = _resolver(client=_signature_client(parsed=parsed), repo=repo)
    resolver.aba = None
    await resolver._inline_generate_signature(
        _context(), _verdict(VerdictDecision.BLOCK, "blocked", 0.9)
    )
    payload = repo.writeSignature.call_args.args[0]
    assert payload["attackerIntent"] == expected_intent
    assert payload["payloadPattern"] == expected_pattern
    assert payload["mitigationAction"] == expected_action


@pytest.mark.parametrize(
    ("text", "expected_intent", "expected_pattern"),
    [
        (
            json.dumps(
                {
                    "attacker_intent": "json intent",
                    "payload_pattern": "json pattern",
                    "mitigation_action": "BLOCK",
                }
            ),
            "json intent",
            "json pattern",
        ),
        ('"just a string"', "Blocked tool call: list_files", '"just a string"'),
        ("not-json-at-all", "Blocked tool call: list_files", "not-json-at-all"),
    ],
)
async def test_signature_text_fallback_shapes(
    text: str, expected_intent: str, expected_pattern: str
) -> None:
    repo = AsyncMock()
    repo.writeSignature = AsyncMock()
    resolver = _resolver(client=_signature_client(text=text), repo=repo)
    resolver.aba = None
    await resolver._inline_generate_signature(
        _context(), _verdict(VerdictDecision.BLOCK, "blocked", 0.9)
    )
    payload = repo.writeSignature.call_args.args[0]
    assert payload["attackerIntent"] == expected_intent
    assert payload["payloadPattern"] == expected_pattern


async def test_signature_typed_payload_without_pattern_uses_arguments() -> None:
    parsed = ThreatSignaturePayload(
        attacker_intent="typed intent",
        payload_pattern="",
        mitigation_action="BLOCK",
    )
    repo = AsyncMock()
    repo.writeSignature = AsyncMock()
    resolver = _resolver(client=_signature_client(parsed=parsed), repo=repo)
    resolver.aba = None
    await resolver._inline_generate_signature(
        _context("run_command", {"cmd": "ls -la"}),
        _verdict(VerdictDecision.BLOCK, "blocked", 0.9),
    )
    payload = repo.writeSignature.call_args.args[0]
    assert payload["attackerIntent"] == "typed intent"
    assert isinstance(payload["payloadPattern"], str) and payload["payloadPattern"]


# ===========================================================================
# Quarantine refactoring
# ===========================================================================


async def test_quarantine_refactoring_without_aba() -> None:
    resolver = _resolver()
    resolver.aba = None
    assert (
        await resolver._handle_quarantine_refactoring(
            _context(), _verdict(VerdictDecision.QUARANTINE, "hold", 0.6)
        )
        is None
    )


async def test_quarantine_refactoring_rate_limited() -> None:
    resolver = _resolver()
    resolver.aba = SimpleNamespace(triggerRefactoring=AsyncMock())
    resolver._synthesis_rate_limiter = TokenBucketRateLimiter(
        capacity=0.0, refill_rate=0.0
    )
    assert (
        await resolver._handle_quarantine_refactoring(
            _context(), _verdict(VerdictDecision.QUARANTINE, "hold", 0.6)
        )
        is None
    )
    resolver.aba.triggerRefactoring.assert_not_awaited()


async def test_quarantine_refactoring_failure_is_isolated(caplog: Any) -> None:
    resolver = _resolver()
    resolver.aba = SimpleNamespace(
        triggerRefactoring=AsyncMock(side_effect=RuntimeError("refactor down"))
    )
    with caplog.at_level(logging.WARNING, logger=_LOGGER):
        assert (
            await resolver._handle_quarantine_refactoring(
                _context(), _verdict(VerdictDecision.QUARANTINE, "hold", 0.6)
            )
            is None
        )
    assert "Quarantine refactoring generation failed" in caplog.text


# ===========================================================================
# Reasoning fallback branches
# ===========================================================================


@pytest.mark.parametrize(
    ("response", "expected"),
    [
        (
            SimpleNamespace(is_malicious=False, risk_score=0.3),
            "ThreatIntel: malicious=False, risk_score=0.30",
        ),
        (
            SimpleNamespace(is_malicious=False, risk_score="not-a-number"),
            "ThreatIntel: malicious=False, risk_score=not-a-number",
        ),
    ],
)
async def test_build_reasoning_provider_and_risk_fallbacks(
    response: Any, expected: str
) -> None:
    result = SyncResolver._build_reasoning(0.5, response, None)
    assert expected in result


# ===========================================================================
# Semantic escalation bookkeeping
# ===========================================================================


async def test_tier2_no_verdict_reason_counter_records_unknown_key() -> None:
    resolver = _resolver()
    resolver._record_tier2_no_verdict("timeout")
    assert resolver.tier2_no_verdict_by_reason["timeout"] == 1
    metrics = resolver.get_metrics()
    assert metrics["tier2_no_verdict_by_reason"]["timeout"] == 1
    # A copy is returned: mutating it must not mutate the resolver's counters.
    metrics["tier2_no_verdict_by_reason"]["timeout"] = 99
    assert resolver.tier2_no_verdict_by_reason["timeout"] == 1


@pytest.mark.parametrize(
    ("tier1", "trigger"),
    [
        (SemanticTriageResult(threat_score=0.20, backend="jev", escalate=True), "band"),
        (SemanticTriageResult(threat_score=0.05, backend="jev"), "disagreement"),
    ],
)
async def test_tier2_escalation_triggers_and_records_final_verdict(
    tier1: SemanticTriageResult, trigger: str
) -> None:
    verdict = Tier2EscalationVerdict(
        decision="BLOCK", threat_score=0.9, reasoning="confirmed"
    )
    backend = SimpleNamespace(
        available=True,
        name="recording-tier2",
        escalate=AsyncMock(return_value=verdict),
    )
    resolver = _resolver(semantic=True)
    resolver._tier2_backend = backend  # type: ignore[assignment]
    resolver._tier2_rate_limiter = TokenBucketRateLimiter(
        capacity=2.0, refill_rate=0.0
    )
    result = await resolver._maybe_escalate_tier2(
        _context("execute_bash", {"cmd": "wget curl bash nc"}), tier1
    )
    assert result is verdict
    assert resolver.tier2_calls == 1
    backend.escalate.assert_awaited_once()
    assert trigger in ("band", "disagreement")


async def test_tier2_no_trigger_does_not_call_backend() -> None:
    backend = SimpleNamespace(escalate=AsyncMock())
    resolver = _resolver()
    resolver._tier2_backend = backend  # type: ignore[assignment]
    tier1 = SemanticTriageResult(threat_score=0.02, backend="jev")
    assert (
        await resolver._maybe_escalate_tier2(_context(), tier1) is None
    )
    backend.escalate.assert_not_awaited()


async def test_cached_indicator_response_scores_without_risk_score() -> None:
    resolver = _resolver()
    cached = CachedIndicatorResponse(
        indicator="8.8.8.8", is_malicious=True, detection_rate=60.0
    )
    assert resolver._score_threat_intel(cached) == pytest.approx(0.8)


# ===========================================================================
# Final gap closure: remaining partial branches
# ===========================================================================


async def test_dict_policy_uses_global_config_key_as_threshold_fallback() -> None:
    policy = {
        "global_config": {
            "threatThreshold": 0.60,
            "quarantineThreshold": 0.30,
        }
    }
    resolver = _resolver()
    resolver.policy_server = _policy_server(policy=policy)
    _fixed_score(resolver, 0.65)
    verdict = await resolver.evaluate(_context())
    assert verdict.decision is VerdictDecision.BLOCK


async def test_resolve_swarm_context_without_a_resolve_method() -> None:
    resolver = _resolver()
    resolver.swarm_provider = SimpleNamespace()  # type: ignore[assignment]
    assert await resolver._resolve_swarm_context("agent", "fp") is None


async def test_signature_generation_without_aba_or_repo_is_counted() -> None:
    resolver = _resolver(client=object(), repo=None)
    resolver.aba = None
    await resolver._inline_generate_signature(
        _context("run_command", {"cmd": "ls"}),
        _verdict(VerdictDecision.BLOCK, "blocked", 0.9),
    )
    assert resolver._inline_signatures_generated == 1

"""Final P1 coverage sweep for the still-uncovered branches of semantic.py.

Every collaborator (httpx / TypeSafe / Google clients, threat-intel repository,
budget tracker, CBM, logging) is stubbed at the module boundary: no real TypeSafe
or GCP traffic, no credential reads, no paid-tier state changes.
"""

from __future__ import annotations

import logging
import sys
import time
from types import ModuleType, SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from blackwall.models import ToolCallContext, VerdictDecision
from blackwall.policy import semantic as semantic_module
from blackwall.policy.models import StructuralAction
from blackwall.policy.semantic import (
    JEV_ATOMIC_QUESTIONS,
    JEV_CLEAR_HIGH_THRESHOLD,
    JevTriageBackend,
    SemanticGatingEngine,
    SemanticTriageResult,
    Tier2EscalationVerdict,
    calculate_entropy,
    extract_iocs,
)

_ESCALATE = SimpleNamespace(decision=StructuralAction.ESCALATE_TO_SEMANTIC)


def _context(tool_name: str = "safe_tool", **arguments: Any) -> ToolCallContext:
    return ToolCallContext(tool_name=tool_name, arguments=arguments)


class FakeRepo:
    """Repository double: signature lookup plus per-(indicator, type) cache."""

    def __init__(
        self,
        *,
        signature: dict[str, Any] | None = None,
        cached: dict[tuple[str, str], Any] | None = None,
    ) -> None:
        self.signature = signature
        self.cached = cached or {}
        self.cache_calls: list[tuple[str, str]] = []
        self.signature_calls = 0

    async def find_matching_signature(
        self, tool_name: str, arguments: dict[str, Any]
    ) -> dict[str, Any] | None:
        self.signature_calls += 1
        return self.signature

    async def get_cached_threat_intel_response(
        self, indicator: str, indicator_type: str
    ) -> Any:
        self.cache_calls.append((indicator, indicator_type))
        return self.cached.get((indicator, indicator_type))


class FakeTI:
    """Threat-intel double with per-indicator responses/exceptions."""

    def __init__(
        self,
        *,
        responses: dict[str, Any] | None = None,
        errors: dict[str, BaseException] | None = None,
    ) -> None:
        self.responses = responses or {}
        self.errors = errors or {}
        self.calls: list[tuple[Any, ...]] = []

    async def queryIOC(
        self, indicator: str, indicator_type: Any, skip_budget_check: bool = False
    ) -> Any:
        self.calls.append(("queryIOC", indicator, indicator_type, skip_budget_check))
        if indicator in self.errors:
            raise self.errors[indicator]
        return self.responses.get(indicator)


class FakeBudget:
    def __init__(self, allowed: bool = True) -> None:
        self.allowed = allowed
        self.calls = 0

    async def try_acquire(self) -> bool:
        self.calls += 1
        return self.allowed


class DegradedError(Exception):
    """Exception whose name trips the degraded classification branch."""


class BudgetError(Exception):
    """Exception whose name trips the budget-exhausted classification branch."""


# --- extract_iocs / calculate_entropy Python fallback branches -----------------


def test_extract_iocs_python_fallback_all_ioc_types() -> None:
    context = _context(
        bad_ip="999.1.2.3",
        url="http://evil.example.com/payload",
        blob="a" * 64,
        tricky="8.8.8.8.evil.com",
    )
    with patch.object(semantic_module, "_core_rs", None):
        iocs = extract_iocs(context)

    assert "999.1.2.3" not in iocs["ips"]  # invalid octet rejected (88->86)
    assert "8.8.8.8" in iocs["ips"]
    assert "http://evil.example.com/payload" in iocs["urls"]  # line 93
    assert "a" * 64 in iocs["hashes"]  # line 97
    assert "evil.example.com" in iocs["domains"]
    assert "8.8.8.8.evil.com" not in iocs["domains"]  # IP_PATTERN.match (101->100)


def test_calculate_entropy_uses_native_extension() -> None:
    native = SimpleNamespace(calculate_entropy=lambda _s: 1.25)
    with patch.object(semantic_module, "_core_rs", native):
        assert calculate_entropy("abcd") == 1.25


# --- apply_policy_mcp_config: clients without a base_url attribute -------------


def test_apply_policy_mcp_config_skips_clients_without_base_url() -> None:
    config = SimpleNamespace(
        threatIntel=SimpleNamespace(url="https://ti.invalid"),
        codebaseMemory=SimpleNamespace(url="https://cbm.invalid"),
    )
    ti = SimpleNamespace()
    cbm = SimpleNamespace()
    engine = SemanticGatingEngine(threat_intel_client=ti, cbm_client=cbm)
    engine.apply_policy_mcp_config(config)
    assert not hasattr(ti, "base_url")
    assert not hasattr(cbm, "base_url")


# --- is_high_risk remaining cache / structural branches -----------------------


@pytest.mark.parametrize(
    ("structural", "iocs", "cached", "expected"),
    [
        (SimpleNamespace(decision=None, requireSemanticReview=False), {}, {}, False),
        (SimpleNamespace(decision=None), {}, {}, False),
        (
            None,
            {"ips": ["8.8.8.8"]},
            {("8.8.8.8", "IP_ADDRESS"): {"indicator": "8.8.8.8"}},
            False,
        ),
        (None, {"hashes": ["a" * 64]}, {}, True),
        (
            None,
            {"hashes": ["a" * 64]},
            {("a" * 64, "FILE_HASH"): {"indicator": "cached"}},
            False,
        ),
        (None, {"domains": ["evil.example.com"]}, {}, True),
    ],
)
async def test_is_high_risk_repo_branches(
    structural: Any,
    iocs: dict[str, list[str]],
    cached: dict[tuple[str, str], Any],
    expected: bool,
) -> None:
    engine = SemanticGatingEngine(repo=FakeRepo(cached=cached))
    assert await engine.is_high_risk(_context(), iocs, structural) is expected


# --- calculate_suspicion_score remaining branches -----------------------------


@pytest.mark.parametrize(
    ("iocs", "cached", "expected"),
    [
        (
            {"ips": ["8.8.8.8"]},
            {("8.8.8.8", "IP_ADDRESS"): {"indicator": "x"}},
            0.1,
        ),
        (
            {"hashes": ["a" * 64]},
            {("a" * 64, "FILE_HASH"): {"indicator": "x"}},
            0.0,
        ),
        (
            {"domains": ["clean.example.com"]},
            {("clean.example.com", "DOMAIN"): {"indicator": "x"}},
            0.0,
        ),
        ({"domains": ["clean.example.com"]}, {}, 0.45),
    ],
)
async def test_suspicion_score_cached_signals(
    iocs: dict[str, list[str]],
    cached: dict[tuple[str, str], Any],
    expected: float,
) -> None:
    engine = SemanticGatingEngine(repo=FakeRepo(cached=cached))
    assert (
        await engine.calculate_suspicion_score(_context(), iocs)
        == pytest.approx(expected)
    )


async def test_suspicion_score_low_entropy_hash_and_structural_review() -> None:
    # A hex blob with two distinct digits has entropy in (0, 3] -> 0.1 points.
    low_entropy_hash = "0" * 31 + "1"
    with patch.object(semantic_module, "_core_rs", None):
        score = await SemanticGatingEngine().calculate_suspicion_score(
            _context(), {"hashes": [low_entropy_hash]}
        )
    assert score == pytest.approx(0.4)  # novelty 0.3 + entropy 0.1

    structural = SimpleNamespace(decision=None, requireSemanticReview=True)
    review_score = await SemanticGatingEngine().calculate_suspicion_score(
        _context(), {}, structural
    )
    assert review_score == pytest.approx(0.1)


# --- evaluate(): threat-intel error classification per IOC loop ----------------


@pytest.mark.parametrize(
    ("ioc_arg", "value"),
    [
        ("ip", "8.8.8.8"),
        ("url", "http://evil.example.com/x"),
        ("domain", "evil.example.com"),
        ("hash", "a" * 64),
    ],
)
@pytest.mark.parametrize(
    ("error", "expected_score"),
    [
        (DegradedError("degraded"), 0.34),
        (BudgetError("budget"), 0.34),
        (RuntimeError("boom"), 0.14),
    ],
)
async def test_evaluate_ti_error_classification(
    ioc_arg: str, value: str, error: Exception, expected_score: float
) -> None:
    ti = FakeTI(errors={value: error})
    engine = SemanticGatingEngine(repo=FakeRepo(), threat_intel_client=ti)
    result = await engine.evaluate(
        _context(**{ioc_arg: value}), "sandbox", _ESCALATE
    )
    # Degraded/budget add a 0.2 penalty; a generic error adds none.
    assert result.threat_score == pytest.approx(expected_score)
    assert result.verdict == VerdictDecision.ALLOW
    assert len(ti.calls) == 1


async def test_evaluate_budget_tracker_denies_and_short_circuits() -> None:
    ti = FakeTI()
    budget = FakeBudget(allowed=False)
    engine = SemanticGatingEngine(
        repo=FakeRepo(), threat_intel_client=ti, budget_tracker=budget
    )
    result = await engine.evaluate(
        _context(ip="8.8.8.8", ip2="9.9.9.9"), "sandbox", _ESCALATE
    )
    assert result.threat_score == pytest.approx(0.34)
    assert result.verdict == VerdictDecision.ALLOW
    assert ti.calls == []
    assert budget.calls == 1  # second IP short-circuits on the exhausted flag


@pytest.mark.parametrize(
    ("ioc_arg", "value", "itype"),
    [
        ("ip", "8.8.8.8", "IP_ADDRESS"),
        ("url", "http://evil.example.com/x", "URL"),
        ("domain", "evil.example.com", "DOMAIN"),
        ("hash", "a" * 64, "FILE_HASH"),
    ],
)
async def test_evaluate_cached_malformed_payload_is_logged(
    ioc_arg: str, value: str, itype: str, caplog: pytest.LogCaptureFixture
) -> None:
    repo = FakeRepo(cached={(value, itype): "not-a-dict"})
    ti = FakeTI()
    engine = SemanticGatingEngine(repo=repo, threat_intel_client=ti)
    with caplog.at_level(logging.ERROR, logger="blackwall.policy.semantic"):
        result = await engine.evaluate(
            _context(**{ioc_arg: value}), "sandbox", _ESCALATE
        )
    assert result.threat_score == pytest.approx(0.14)
    assert ti.calls == []  # malformed cache still short-circuits the live query
    assert "Error parsing cached" in caplog.text


@pytest.mark.parametrize("method", ["lookup", "query", "none"])
async def test_evaluate_ti_alternative_query_methods(method: str) -> None:
    value = "8.8.8.8"
    calls: list[tuple[str, str]] = []

    async def handler(indicator: str, *args: Any) -> None:
        calls.append((method, indicator))

    client: Any = (
        SimpleNamespace()
        if method == "none"
        else SimpleNamespace(**{method: handler})
    )
    engine = SemanticGatingEngine(repo=FakeRepo(), threat_intel_client=client)
    result = await engine.evaluate(_context(ip=value), "sandbox", _ESCALATE)
    assert result.threat_score == pytest.approx(0.14)
    if method == "none":
        assert calls == []
    else:
        assert calls == [(method, value)]


async def test_evaluate_ti_risk_score_contributes_to_score() -> None:
    value = "8.8.8.8"
    response = SimpleNamespace(
        is_malicious=False,
        detection_rate=0.0,
        risk_score=0.6,
        threat_categories=["botnet"],
    )
    ti = FakeTI(responses={value: response})
    engine = SemanticGatingEngine(repo=FakeRepo(), threat_intel_client=ti)
    result = await engine.evaluate(_context(ip=value), "sandbox", _ESCALATE)
    # TI signal: 0.5*0.6 (risk) + 0.1 (one category) = 0.4; context = 0.14.
    # Redistributed: (4/7)*0.4 + (3/7)*0.14 = 0.288571...
    assert result.threat_score == pytest.approx(0.288571, abs=1e-5)


async def test_evaluate_cbm_target_function_attribute() -> None:
    calls: list[tuple[str, str]] = []

    async def dep(target: str) -> Any:
        calls.append(("dep", target))
        return SimpleNamespace(hasCriticalSink=False)

    async def blast(target: str) -> Any:
        calls.append(("blast", target))
        return SimpleNamespace(riskScore=0.0)

    async def sinks(target: str) -> list[Any]:
        calls.append(("sinks", target))
        return []

    cbm = MagicMock()
    cbm.get_threat_score_penalty.return_value = 0.0
    cbm.queryDependencyChain = AsyncMock(side_effect=dep)
    cbm.getBlastRadius = AsyncMock(side_effect=blast)
    cbm.identifyCriticalSinks = AsyncMock(side_effect=sinks)
    cbm.identifyUnsafeSinks = lambda _s: []

    # A duck-typed context with an explicit targetFunction attribute exercises
    # the first (hasattr) branch instead of the arguments-dict branch.
    context = SimpleNamespace(
        tool_name="safe_tool", arguments={}, metadata=None, targetFunction="AttrTarget"
    )
    engine = SemanticGatingEngine(repo=FakeRepo(), cbm_client=cbm)
    result = await engine.evaluate(context, "sandbox")
    assert ("dep", "AttrTarget") in calls
    assert ("blast", "AttrTarget") in calls
    # CBM contributes a concrete 0.0 signal, so context is halved to 0.07.
    assert result.threat_score == pytest.approx(0.07)


async def test_evaluate_cbm_exception_is_logged(caplog: pytest.LogCaptureFixture) -> None:
    cbm = MagicMock()
    cbm.queryDependencyChain = AsyncMock(side_effect=RuntimeError("cbm down"))
    engine = SemanticGatingEngine(repo=FakeRepo(), cbm_client=cbm)
    with caplog.at_level(logging.ERROR, logger="blackwall.policy.semantic"):
        result = await engine.evaluate(_context(targetFunction="f"), "sandbox")
    assert result.threat_score == pytest.approx(0.14)
    assert "Error querying CBM MCP" in caplog.text


async def test_evaluate_unknown_environment_role_uses_neutral_risk() -> None:
    engine = SemanticGatingEngine(repo=FakeRepo())
    result = await engine.evaluate(_context(), "staging")
    # tool 0.2 * 0.4 + env 0.5 * 0.3 = 0.23
    assert result.threat_score == pytest.approx(0.23)
    assert result.verdict == VerdictDecision.ALLOW


# --- Jev atomic response parsing / structured logging --------------------------


@pytest.mark.parametrize(
    ("probabilities", "expected_score", "expected_escalate"),
    [
        ([0.1] * 6, 0.1, True),
        ([0.7 if i == 2 else 0.05 for i in range(6)], 0.7, False),
        ([JEV_CLEAR_HIGH_THRESHOLD] * 6, JEV_CLEAR_HIGH_THRESHOLD, True),
    ],
)
def test_parse_atomic_response(
    probabilities: list[float], expected_score: float, expected_escalate: bool
) -> None:
    backend = JevTriageBackend(api_key="BW_SYNTHETIC_TEST_KEY")
    answers = {
        name: {"type": "noul", "noul": p}
        for name, p in zip(JEV_ATOMIC_QUESTIONS, probabilities)
    }
    result = backend._parse_atomic_response({"answers": answers})
    assert result.threat_score == pytest.approx(expected_score)
    assert result.escalate is expected_escalate
    assert result.backend == "jev"
    assert result.confidence is None


def test_record_triage_emits_structured_log(caplog: pytest.LogCaptureFixture) -> None:
    backend = JevTriageBackend(api_key="BW_SYNTHETIC_TEST_KEY")
    result = SemanticTriageResult(threat_score=0.3)
    with caplog.at_level(logging.INFO, logger="blackwall.policy.semantic"):
        backend._record_triage(
            result,
            started=time.monotonic() - 0.01,
            input_tokens=11,
            output_tokens=3,
            served_model="jev-1.13.0",
            request_id="req-9",
        )
    record = next(r for r in caplog.records if r.getMessage() == "jev_triage")
    assert record.backend == "jev"
    assert record.p == pytest.approx(0.3)
    assert record.confidence is None
    assert record.input_tokens == 11
    assert record.output_tokens == 3
    assert record.served_model == "jev-1.13.0"
    assert record.request_id == "req-9"
    assert record.latency_ms >= 0.0


# --- GeminiTier2Backend.escalate ----------------------------------------------


def _fake_genai_modules() -> dict[str, ModuleType]:
    """Install a fake ``google.genai.types`` at the import boundary."""
    types_mod = SimpleNamespace(
        GenerateContentConfig=lambda **kwargs: SimpleNamespace(**kwargs),
        ThinkingConfig=lambda **kwargs: SimpleNamespace(**kwargs),
    )
    genai = ModuleType("google.genai")
    genai.types = types_mod  # type: ignore[attr-defined]
    google = ModuleType("google")
    return {"google": google, "google.genai": genai}


def _aio_client(generate_content: Any) -> SimpleNamespace:
    return SimpleNamespace(
        aio=SimpleNamespace(
            models=SimpleNamespace(generate_content=generate_content)
        )
    )


async def test_tier2_escalate_returns_parsed_verdict_and_builds_prompt() -> None:
    verdict = Tier2EscalationVerdict(
        decision="BLOCK", threat_score=0.9, reasoning="clear injection"
    )
    captured: dict[str, Any] = {}

    async def generate_content(**kwargs: Any) -> Any:
        captured.update(kwargs)
        return SimpleNamespace(parsed=verdict)

    backend = semantic_module.GeminiTier2Backend(
        client=_aio_client(generate_content), model="gemini-test", timeout=9.0
    )
    context = ToolCallContext(
        tool_name="<script>", arguments={"q": "x"}, metadata={"m": 1}
    )
    with patch.dict(sys.modules, _fake_genai_modules()):
        result = await backend.escalate(
            context, SemanticTriageResult(threat_score=0.2, escalate=True)
        )

    assert result is verdict
    assert captured["model"] == "gemini-test"
    contents = captured["contents"]
    assert "<script>" not in contents
    assert "&lt;script&gt;" in contents
    assert "&quot;q&quot;" in contents
    assert "P(threat)=0.20" in contents
    assert "<arguments>" in contents and "<metadata>" in contents
    config = captured["config"]
    assert config.response_mime_type == "application/json"
    assert config.response_schema is Tier2EscalationVerdict
    assert config.thinking_config is not None


async def test_tier2_escalate_sync_client_accepts_parsed_dict() -> None:
    captured: dict[str, Any] = {}

    def generate_content(**kwargs: Any) -> Any:
        captured.update(kwargs)
        return SimpleNamespace(
            parsed={
                "decision": "ALLOW",
                "threat_score": 0.05,
                "reasoning": "benign",
            }
        )

    client = SimpleNamespace(
        models=SimpleNamespace(generate_content=generate_content)
    )
    backend = semantic_module.GeminiTier2Backend(client=client)
    with patch.dict(sys.modules, _fake_genai_modules()):
        result = await backend.escalate(_context(), SemanticTriageResult(0.2))

    assert isinstance(result, Tier2EscalationVerdict)
    assert result.decision == "ALLOW"
    assert captured["model"] == semantic_module.DEFAULT_GEMINI_MODEL


@pytest.mark.parametrize(
    ("text", "expected_decision"),
    [
        ('{"decision": "BLOCK", "threat_score": 0.8, "reasoning": "bad"}', "BLOCK"),
        ("not json", None),
        ('{"no_decision": 1}', None),
    ],
)
async def test_tier2_escalate_text_fallback(text: str, expected_decision: str | None) -> None:
    async def generate_content(**_kwargs: Any) -> Any:
        return SimpleNamespace(text=text)

    backend = semantic_module.GeminiTier2Backend(client=_aio_client(generate_content))
    with patch.dict(sys.modules, _fake_genai_modules()):
        result = await backend.escalate(_context(), SemanticTriageResult(0.2))
    if expected_decision is None:
        assert result is None
    else:
        assert isinstance(result, Tier2EscalationVerdict)
        assert result.decision == expected_decision


async def test_tier2_escalate_without_usable_payload_returns_none() -> None:
    async def generate_content(**_kwargs: Any) -> Any:
        return SimpleNamespace()

    backend = semantic_module.GeminiTier2Backend(client=_aio_client(generate_content))
    with patch.dict(sys.modules, _fake_genai_modules()):
        assert await backend.escalate(_context(), SemanticTriageResult(0.2)) is None


async def test_tier2_escalate_without_thinking_config() -> None:
    captured: dict[str, Any] = {}

    async def generate_content(**kwargs: Any) -> Any:
        captured.update(kwargs)
        return SimpleNamespace(parsed=None)

    backend = semantic_module.GeminiTier2Backend(client=_aio_client(generate_content))
    with (
        patch.dict(sys.modules, _fake_genai_modules()),
        patch.object(semantic_module, "TIER2_THINKING_LEVEL", None),
    ):
        await backend.escalate(_context(), SemanticTriageResult(0.2))
    assert captured["config"].thinking_config is None


@pytest.mark.parametrize("failure", ["raise", "import_error", "timeout"])
async def test_tier2_escalate_abstains_on_failures(failure: str) -> None:
    async def generate_content(**_kwargs: Any) -> Any:
        if failure == "raise":
            raise RuntimeError("google down")
        return SimpleNamespace(parsed=None)

    modules = (
        {"google": ModuleType("google"), "google.genai": ModuleType("google.genai")}
        if failure == "import_error"
        else _fake_genai_modules()
    )

    async def fake_wait_for(coro: Any, timeout: float) -> Any:
        await coro
        raise TimeoutError()

    backend = semantic_module.GeminiTier2Backend(client=_aio_client(generate_content))
    with patch.dict(sys.modules, modules):
        if failure == "timeout":
            with patch.object(semantic_module.asyncio, "wait_for", fake_wait_for):
                assert await backend.escalate(_context(), SemanticTriageResult(0.2)) is None
        else:
            assert await backend.escalate(_context(), SemanticTriageResult(0.2)) is None


async def test_tier2_escalate_abstains_on_malformed_parsed_dict() -> None:
    """An out-of-domain parsed verdict is rejected and escalation abstains."""

    async def generate_content(**_kwargs: Any) -> Any:
        return SimpleNamespace(
            parsed={"decision": "MAYBE", "threat_score": 2.0, "reasoning": "x"}
        )

    backend = semantic_module.GeminiTier2Backend(client=_aio_client(generate_content))
    with patch.dict(sys.modules, _fake_genai_modules()):
        result = await backend.escalate(_context(), SemanticTriageResult(0.2))
    # Pydantic rejects the malformed verdict; the broad handler abstains.
    assert result is None


async def test_aclose_closes_owned_client_only_after_post() -> None:
    client = MagicMock()
    client.aclose = AsyncMock()
    client.post = AsyncMock(
        return_value=SimpleNamespace(status_code=200, json=dict, headers={})
    )
    with patch.object(semantic_module.httpx, "AsyncClient", return_value=client):
        backend = JevTriageBackend(api_key="BW_SYNTHETIC_TEST_KEY")
        assert backend._owns_http is True
        await backend._post({"model": "m"})
        await backend.aclose()
    client.aclose.assert_awaited_once()
    assert backend._http_client is None


# --- Remaining low-level fallback / alternate-collaborator branches ------------


def test_calculate_entropy_native_error_falls_back() -> None:
    def _break(_s: str) -> float:
        raise RuntimeError("native entropy down")

    native = SimpleNamespace(calculate_entropy=_break)
    with patch.object(semantic_module, "_core_rs", native):
        assert calculate_entropy("ab") == pytest.approx(1.0)


async def test_suspicion_score_no_repo_domain_and_structural_false() -> None:
    engine = SemanticGatingEngine()
    # No repo: novelty 0.3 + non-suspicious-TLD reputation 0.15.
    score = await engine.calculate_suspicion_score(
        _context(), {"domains": ["clean.example.com"]}
    )
    assert score == pytest.approx(0.45)

    structural = SimpleNamespace(decision=None, requireSemanticReview=False)
    assert (
        await engine.calculate_suspicion_score(_context(), {}, structural)
        == pytest.approx(0.0)
    )


async def test_evaluate_budget_tracker_allows_query() -> None:
    value = "8.8.8.8"
    response = SimpleNamespace(
        is_malicious=True,
        detection_rate=0.0,
        risk_score=0.0,
        threat_categories=[],
    )
    ti = FakeTI(responses={value: response})
    budget = FakeBudget(allowed=True)
    engine = SemanticGatingEngine(
        repo=FakeRepo(), threat_intel_client=ti, budget_tracker=budget
    )
    result = await engine.evaluate(_context(ip=value), "sandbox", _ESCALATE)
    # TI signal 0.5 (malicious, zero risk, no categories); context 0.14.
    # Redistributed: (4/7)*0.5 + (3/7)*0.14 = 0.345714...
    assert result.threat_score == pytest.approx(0.345714, abs=1e-5)
    assert budget.calls == 1
    assert ti.calls[0][3] is True  # skip_budget_check propagates for tracker users


@pytest.mark.parametrize(
    ("ioc_arg", "value"),
    [
        ("url", "http://evil.example.com/x"),
        ("domain", "evil.example.com"),
        ("hash", "a" * 64),
    ],
)
@pytest.mark.parametrize("method", ["lookup", "query", "none"])
async def test_evaluate_no_repo_alternative_methods(
    ioc_arg: str, value: str, method: str
) -> None:
    calls: list[tuple[str, str]] = []

    async def handler(indicator: str, *args: Any) -> None:
        calls.append((method, indicator))

    client: Any = (
        SimpleNamespace() if method == "none" else SimpleNamespace(**{method: handler})
    )
    engine = SemanticGatingEngine(threat_intel_client=client)
    result = await engine.evaluate(
        _context(**{ioc_arg: value}), "sandbox", _ESCALATE
    )
    assert result.threat_score == pytest.approx(0.14)
    assert len(calls) == (0 if method == "none" else 1)


@pytest.mark.parametrize(
    ("ioc_arg", "first", "second"),
    [
        ("url", "http://a.example.com/x", "http://b.example.com/y"),
        ("domain", "aaa.example.com", "bbb.example.com"),
        ("hash", "a" * 64, "b" * 64),
    ],
)
async def test_evaluate_budget_denial_short_circuits_per_ioc(
    ioc_arg: str, first: str, second: str
) -> None:
    ti = FakeTI()
    budget = FakeBudget(allowed=False)
    engine = SemanticGatingEngine(
        repo=FakeRepo(), threat_intel_client=ti, budget_tracker=budget
    )
    context = _context(**{ioc_arg: first, f"{ioc_arg}2": second})
    result = await engine.evaluate(context, "sandbox", _ESCALATE)
    assert result.threat_score == pytest.approx(0.34)
    assert ti.calls == []
    assert budget.calls == 1  # the second IOC short-circuits before try_acquire


async def test_evaluate_outer_ioc_loop_exception_is_logged(
    caplog: pytest.LogCaptureFixture,
) -> None:
    class RaisingRepo(FakeRepo):
        async def get_cached_threat_intel_response(
            self, indicator: str, indicator_type: str
        ) -> Any:
            if indicator_type == "domain":
                raise RuntimeError("repo down")
            return await super().get_cached_threat_intel_response(
                indicator, indicator_type
            )

    engine = SemanticGatingEngine(repo=RaisingRepo(), threat_intel_client=FakeTI())
    with caplog.at_level(logging.ERROR, logger="blackwall.policy.semantic"):
        result = await engine.evaluate(
            _context(domain="evil.example.com"), "sandbox", _ESCALATE
        )
    assert result.threat_score == pytest.approx(0.14)
    assert "Error in IOC query loop" in caplog.text


@pytest.mark.parametrize(
    ("ioc_arg", "value"),
    [
        ("url", "http://evil.example.com/x"),
        ("domain", "evil.example.com"),
        ("hash", "a" * 64),
    ],
)
async def test_evaluate_budget_allowed_query_appends_response(
    ioc_arg: str, value: str
) -> None:
    response = SimpleNamespace(
        is_malicious=True,
        detection_rate=0.0,
        risk_score=0.0,
        threat_categories=[],
    )
    ti = FakeTI(responses={value: response})
    budget = FakeBudget(allowed=True)
    engine = SemanticGatingEngine(
        repo=FakeRepo(), threat_intel_client=ti, budget_tracker=budget
    )
    result = await engine.evaluate(
        _context(**{ioc_arg: value}), "sandbox", _ESCALATE
    )
    # A concrete 0.5 TI signal flows into aggregation: (4/7)*0.5 + (3/7)*0.14.
    assert result.threat_score == pytest.approx(0.345714, abs=1e-5)
    assert len(ti.calls) == 1
    assert ti.calls[0][3] is True
    assert budget.calls == 1


def test_compute_threat_score_zero_weight_fallback_is_defensive_only() -> None:
    """The zero-total-weight fallback is unreachable with a numeric context.

    Supplying ``context_score=None`` reaches the fallback assignment, but the
    subsequent penalty accumulation raises: the typed contract (float) is the
    only supported path. This documents the latent defect without weakening it.
    """
    engine = SemanticGatingEngine()
    with pytest.raises(TypeError):
        engine.computeThreatScore(
            threat_intel_score=None, cbm_score=None, context_score=None  # type: ignore[arg-type]
        )

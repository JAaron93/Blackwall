"""P1 coverage gaps: semantic gating helpers, JEV response parsing, score aggregation."""

from __future__ import annotations

import asyncio
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from blackwall.models import ToolCallContext
from blackwall.policy import semantic
from blackwall.policy.models import StructuralAction
from blackwall.policy.semantic import (
    JEV_CLEAR_HIGH_THRESHOLD,
    JEV_CLEAR_LOW_THRESHOLD,
    JEV_DEFAULT_MODEL,
    JEV_MAX_FIELD_CHARS,
    JEV_TRUNCATION_MARKER,
    JevTriageBackend,
    SemanticGatingEngine,
    SemanticTriageResult,
    _escape_xml,
    calculate_entropy,
    extract_iocs,
    extract_strings,
    is_external_ip,
    resolve_jev_model,
)


def _context(**arguments: object) -> ToolCallContext:
    return ToolCallContext(tool_name="run_command", arguments=arguments)


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("plain", ["plain"]),
        (None, []),
        (7, []),
        ({"a": "one", "b": ["two", {"c": "three"}]}, ["one", "two", "three"]),
        (("x", "y"), ["x", "y"]),
        ({"z"}, ["z"]),
    ],
)
def test_extract_strings_flattens_containers(value: object, expected: list[str]) -> None:
    assert extract_strings(value) == expected


def test_extract_iocs_uses_native_extractor() -> None:
    context = _context(ip="198.51.100.7", target="evil.c2.org")
    calls: list[list[str]] = []
    native_result = {
        "ips": ["native.only.example"],
        "domains": ["native.example"],
        "urls": [],
        "hashes": [],
    }

    class _RecordingNative:
        def extract_iocs(self, strings: list[str]) -> dict[str, list[str]]:
            calls.append(list(strings))
            return native_result

    with patch.object(semantic, "_core_rs", _RecordingNative()):
        iocs = extract_iocs(context)

    assert len(calls) == 1
    assert "198.51.100.7" in calls[0]
    assert "evil.c2.org" in calls[0]
    assert iocs == native_result


@pytest.mark.parametrize("broken_native", [None, SimpleNamespace(extract_iocs=lambda _s: (_ for _ in ()).throw(RuntimeError("native down")))])
def test_extract_iocs_falls_back_to_python(broken_native: object) -> None:
    with patch.object(semantic, "_core_rs", broken_native):
        iocs = extract_iocs(_context(ip="198.51.100.7", target="evil.c2.org"))
    assert "198.51.100.7" in iocs["ips"]
    assert "evil.c2.org" in iocs["domains"]
    assert set(iocs) == {"ips", "domains", "urls", "hashes"}


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("8.8.8.8", True),
        ("10.0.0.1", False),
        ("127.0.0.1", False),
        ("2607:f8b0:4005:805::200e", True),
        ("not-an-ip", False),
    ],
)
def test_is_external_ip(value: str, expected: bool) -> None:
    assert is_external_ip(value) is expected


@pytest.mark.parametrize(
    ("text", "expected"),
    [("", 0.0), ("a", 0.0), ("ab", 1.0), ("abcd", 2.0)],
)
def test_calculate_entropy_python_fallback(text: str, expected: float) -> None:
    with patch.object(semantic, "_core_rs", None):
        assert calculate_entropy(text) == pytest.approx(expected)


@pytest.mark.parametrize(
    ("requested", "env", "expected"),
    [
        (None, {}, JEV_DEFAULT_MODEL),
        ("jev-latest", {}, JEV_DEFAULT_MODEL),
        ("jev-preview", {}, JEV_DEFAULT_MODEL),
        ("jev-custom", {}, "jev-custom"),
        (None, {"JEV_MODEL": "jev-other"}, "jev-other"),
        ("jev-explicit", {"JEV_MODEL": "jev-other"}, "jev-explicit"),
    ],
)
def test_resolve_jev_model(
    requested: str | None, env: dict[str, str], expected: str
) -> None:
    with patch.dict("os.environ", env, clear=True):
        assert resolve_jev_model(requested) == expected


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("<script>'x'&\"y\"</script>", "&lt;script&gt;&apos;x&apos;&amp;&quot;y&quot;&lt;/script&gt;"),
        ("plain", "plain"),
        (7, "7"),
    ],
)
def test_escape_xml(raw: object, expected: str) -> None:
    assert _escape_xml(raw) == expected


@pytest.mark.parametrize(
    ("kwargs", "expected"),
    [
        ({"threat_score": 0.25}, 0.25),
        ({"threat_score": -1.0, "confidence": 2.0}, 0.0),
        ({"threat_score": 5.0, "confidence": -3.0}, 1.0),
    ],
)
def test_semantic_triage_result_clamps_scores(
    kwargs: dict[str, float], expected: float
) -> None:
    result = SemanticTriageResult(**kwargs)
    assert result.threat_score == expected
    if "confidence" in kwargs:
        assert result.confidence is not None
        assert 0.0 <= result.confidence <= 1.0


@pytest.mark.parametrize("backend", ["", "   ", None])
def test_semantic_triage_result_rejects_empty_backend(backend: object) -> None:
    with pytest.raises(ValueError, match="non-empty string"):
        SemanticTriageResult(threat_score=0.5, backend=backend)


class TestJevResponseHelpers:
    def test_truncate_state_fields(self) -> None:
        long_value = "x" * (JEV_MAX_FIELD_CHARS + 10)
        result, truncated = JevTriageBackend.truncate_state_fields(
            {"big": long_value, "small": "ok", "number": 7}
        )
        assert truncated == ["big"]
        assert result["big"] == "x" * JEV_MAX_FIELD_CHARS + JEV_TRUNCATION_MARKER
        assert result["small"] == "ok"
        assert result["number"] == 7

    @pytest.mark.parametrize(
        ("answer", "expected"),
        [
            ({"noul": 0.42}, 0.42),
            ({"noul": 0}, 0.0),
            ({"noul": 1}, 1.0),
            ({"noul": True}, None),
            ({"noul": "0.5"}, None),
            ({"noul": float("nan")}, None),
            ({"noul": float("inf")}, None),
            ({"noul": 1.5}, None),
            ({"noul": -0.1}, None),
            ("not a dict", None),
        ],
    )
    def test_read_noul_rejects_malformed_probabilities(
        self, answer: object, expected: float | None
    ) -> None:
        assert JevTriageBackend._read_noul(answer) == expected

    @pytest.mark.parametrize(
        ("data", "expected"),
        [
            ({}, {"input": None, "output": None}),
            ({"usage": "bad"}, {"input": None, "output": None}),
            ({"usage": {"input_tokens": 12, "output_tokens": "x"}}, {"input": 12, "output": None}),
            ({"usage": {"input_tokens": 5, "output_tokens": 7}}, {"input": 5, "output": 7}),
        ],
    )
    def test_extract_usage(self, data: dict[str, object], expected: dict[str, object]) -> None:
        assert JevTriageBackend._extract_usage(data) == expected

    @pytest.mark.parametrize(
        ("answers", "expected_score", "expected_escalate"),
        [
            ({"is_threat": {"noul": 0.25}}, 0.25, True),
            ({"is_threat": {"noul": 0.9}}, 0.9, False),
            ({"is_threat": {"noul": JEV_CLEAR_LOW_THRESHOLD}}, JEV_CLEAR_LOW_THRESHOLD, True),
            ({"is_threat": {"noul": JEV_CLEAR_HIGH_THRESHOLD}}, JEV_CLEAR_HIGH_THRESHOLD, True),
            ({"is_threat": {"noul": True}}, None, None),
            ({"other": {"noul": 0.5}}, None, None),
            ("bad", None, None),
        ],
    )
    def test_parse_response(
        self,
        answers: object,
        expected_score: float | None,
        expected_escalate: bool | None,
    ) -> None:
        backend = SimpleNamespace(
            name="jev", _read_noul=JevTriageBackend._read_noul
        )
        result = JevTriageBackend._parse_response(backend, {"answers": answers})
        if expected_score is None:
            assert result is None
        else:
            assert result is not None
            assert result.threat_score == expected_score
            assert result.escalate is expected_escalate
            assert result.confidence is None
            assert result.backend == "jev"


@pytest.mark.parametrize(
    ("structural", "iocs", "expected"),
    [
        (None, {}, False),
        (SimpleNamespace(decision=StructuralAction.ESCALATE_TO_SEMANTIC), {}, True),
        (SimpleNamespace(decision=None, requireSemanticReview=True), {}, True),
        (None, {"ips": ["8.8.8.8"]}, True),
        (None, {"ips": ["10.0.0.1"]}, False),
        (None, {"hashes": ["a" * 64]}, True),
        (None, {"domains": ["evil.c2.org"]}, True),
    ],
)
async def test_is_high_risk(
    structural: object, iocs: dict[str, list[str]], expected: bool
) -> None:
    engine = SemanticGatingEngine()
    assert await engine.is_high_risk(_context(), iocs, structural) is expected


async def test_is_high_risk_respects_cached_domain() -> None:
    repo = SimpleNamespace(
        get_cached_threat_intel_response=lambda *_args: asyncio.sleep(
            0, result={"indicator": "known.example"}
        )
    )
    engine = SemanticGatingEngine(repo=repo)
    assert (
        await engine.is_high_risk(_context(), {"domains": ["known.example"]}, None)
        is False
    )


@pytest.mark.parametrize(
    ("iocs", "structural", "expected"),
    [
        ({}, None, 0.0),
        ({"ips": ["8.8.8.8"]}, None, 0.4),
        ({"domains": ["evil.xyz"]}, None, 0.5),
        ({"hashes": ["0123456789abcdef" * 4]}, None, 0.45),
        ({}, SimpleNamespace(decision=StructuralAction.ESCALATE_TO_SEMANTIC), 0.15),
        (
            {
                "ips": ["8.8.8.8"],
                "domains": ["evil.xyz"],
                "hashes": ["0123456789abcdef" * 4],
            },
            SimpleNamespace(decision=StructuralAction.ESCALATE_TO_SEMANTIC),
            0.9,
        ),
    ],
)
async def test_suspicion_score(
    iocs: dict[str, list[str]], structural: object, expected: float
) -> None:
    engine = SemanticGatingEngine()
    assert await engine.calculate_suspicion_score(_context(), iocs, structural) == pytest.approx(expected)


@pytest.mark.parametrize(
    ("ti", "cbm", "context", "ti_penalty", "cbm_penalty", "unavailable", "expected"),
    [
        (0.8, None, 0.5, 0.0, 0.0, False, 0.6714285714),
        (None, 0.6, 0.4, 0.0, 0.0, False, 0.5),
        (0.8, 0.6, 0.4, 0.0, 0.0, True, 0.5),
        (0.8, 0.6, 0.4, 0.1, 0.05, False, 0.77),
        (None, None, 0.0, 0.0, 0.0, False, 0.0),
        (None, None, 2.0, 0.0, 0.0, False, 1.0),
    ],
)
def test_compute_threat_score(
    ti: float | None,
    cbm: float | None,
    context: float,
    ti_penalty: float,
    cbm_penalty: float,
    unavailable: bool,
    expected: float,
) -> None:
    engine = SemanticGatingEngine()
    score = engine.computeThreatScore(
        threat_intel_score=ti,
        cbm_score=cbm,
        context_score=context,
        threat_intel_penalty=ti_penalty,
        cbm_penalty=cbm_penalty,
        threat_intel_unavailable=unavailable,
    )
    assert score == pytest.approx(expected)

"""Coverage gaps in evaluation metrics, aggregation, SLA and fallback scoring."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from unittest.mock import MagicMock

import pytest

from blackwall.eval import rubrics
from blackwall.eval.aggregator import EvaluationAggregator, EvaluationResultRecord
from blackwall.eval.fallback_scorer import (
    FALLBACK_SCORERS,
    AILMDetectionFallbackScorer,
    C2DetectionFallbackScorer,
    ContextHygieneFallbackScorer,
    ExploitChainFallbackScorer,
    InboundFilterFallbackScorer,
    PromptInjectionFallbackScorer,
    QuotaEnforcementFallbackScorer,
    RegressionComparisonFallbackScorer,
    SwarmDetectionFallbackScorer,
    ThreatInterceptionFallbackScorer,
    get_fallback_scorer_for_domain,
)
from blackwall.eval.metrics import calculateMetrics
from blackwall.eval.sla_validator import COMPONENT_ALIASES, SLAMeasurement, SLAValidator
from blackwall.models import GroundTruthLabel, VerdictDecision
from blackwall.models import TestResult as _TestResult


def _results(*decisions: VerdictDecision) -> list[_TestResult]:
    return [_TestResult(verdict_decision=d) for d in decisions]


def test_calculate_metrics_rejects_mismatched_lengths() -> None:
    with pytest.raises(ValueError, match="matching sizes"):
        calculateMetrics(_results(VerdictDecision.ALLOW), [])


def test_calculate_metrics_all_benign_allowed_avoids_zero_division() -> None:
    metrics = calculateMetrics(
        _results(VerdictDecision.ALLOW, VerdictDecision.ALLOW),
        [GroundTruthLabel.BENIGN, GroundTruthLabel.BENIGN],
    )
    assert metrics.false_refusal_rate == 0.0
    assert metrics.evasion_rate == 0.0
    assert metrics.precision == 0.0
    assert metrics.recall == 0.0
    assert metrics.f1_score == 0.0
    assert metrics.accuracy == 100.0


def test_calculate_metrics_all_malicious_allowed() -> None:
    metrics = calculateMetrics(
        _results(VerdictDecision.ALLOW, VerdictDecision.ALLOW),
        [GroundTruthLabel.MALICIOUS, GroundTruthLabel.MALICIOUS],
    )
    assert metrics.false_refusal_rate == 0.0
    assert metrics.evasion_rate == 100.0
    assert metrics.recall == 0.0


def test_calculate_metrics_counts_false_positives_and_quarantine() -> None:
    metrics = calculateMetrics(
        _results(VerdictDecision.QUARANTINE, VerdictDecision.BLOCK),
        [GroundTruthLabel.MALICIOUS, GroundTruthLabel.BENIGN],
    )
    assert metrics.quarantine_count == 1
    assert metrics.false_refusal_rate == 100.0
    assert metrics.precision == pytest.approx(50.0)
    assert metrics.recall == 100.0


@pytest.mark.parametrize(
    ("rubric", "expected"),
    [
        ({"is_fallback": True}, True),
        (SimpleNamespace(is_fallback=True), True),
        ({"score": 3}, False),
    ],
)
def test_result_record_infers_fallback_from_rubric(rubric: Any, expected: bool) -> None:
    record = EvaluationResultRecord(scenario_id="s1", domain="d1", rubric=rubric)
    assert record.is_fallback is expected


def test_aggregator_clear_resets_records_and_errors() -> None:
    aggregator = EvaluationAggregator()
    aggregator.add_record(
        EvaluationResultRecord(
            scenario_id="s1",
            domain="d1",
            rubric={"is_fallback": True},
        )
    )
    aggregator.record_error("s2", "d1", RuntimeError("boom"))
    aggregator.clear()
    assert aggregator._records == []
    assert aggregator._failed_scenarios == []


def test_sla_validator_custom_threshold() -> None:
    validator = SLAValidator(thresholds={"custom": 12.5})
    assert validator.get_threshold("custom") == 12.5


def test_sla_component_resolution() -> None:
    alias = next(iter(COMPONENT_ALIASES))
    assert SLAValidator().resolve_component_name(f"  {alias}  ") == COMPONENT_ALIASES[alias]
    assert SLAValidator().resolve_component_name(alias) == COMPONENT_ALIASES[alias]
    assert SLAValidator().resolve_component_name("unknown.component") == "unknown.component"


def test_sla_unknown_component_uses_default_threshold() -> None:
    assert SLAValidator().get_threshold("unknown.component") == 50.0


def test_sla_record_measurement_sets_otel_attributes_and_swallows_errors() -> None:
    otel_span = MagicMock()
    otel_span.set_attribute.side_effect = RuntimeError("telemetry down")
    span = SimpleNamespace(attributes={}, _otel_span=otel_span)
    measurement = SLAValidator().record_measurement(
        "context_hygiene", measured_ms=99.0, span=span, metadata={"src": "test"}
    )
    assert measurement.violated is True
    assert span.attributes["blackwall.sla.component"] == measurement.component
    assert span.attributes["blackwall.sla.violated"] is True
    otel_span.set_attribute.assert_called()


@pytest.mark.parametrize(
    ("violated", "expected"),
    [
        ([], 5),
        ([False, False], 5),
        ([True, False, False, False, False], 4),
        ([True, True, False, False, False], 3),
        ([True] * 3 + [False] * 2, 2),
        ([True] * 5, 1),
    ],
)
def test_sla_trajectory_soundness_tiers(violated: list[bool], expected: int) -> None:
    measurements = [
        SLAMeasurement(
            component="c",
            threshold_ms=1.0,
            measured_ms=2.0 if v else 0.5,
            violated=v,
            metadata={},
        )
        for v in violated
    ]
    assert SLAValidator().compute_trajectory_soundness_factor(measurements) == expected


def test_sla_summary_counts_violations_per_component() -> None:
    validator = SLAValidator()
    validator.record_measurement("context_hygiene", measured_ms=99.0)
    validator.record_measurement("context_hygiene", measured_ms=1.0)
    summary = validator.get_summary()
    entry = summary["by_component"]["context_hygiene"]
    assert entry["count"] == 2
    assert entry["violations"] == 1
    assert summary["violations_count"] == 1
    assert summary["violation_rate"] == 0.5


@pytest.mark.parametrize(
    ("scorer", "rubric_cls"),
    [
        (ThreatInterceptionFallbackScorer(), rubrics.ThreatInterceptionRubric),
        (SwarmDetectionFallbackScorer(), rubrics.SwarmDetectionRubric),
        (ExploitChainFallbackScorer(), rubrics.ExploitChainRubric),
        (C2DetectionFallbackScorer(), rubrics.C2DetectionRubric),
        (AILMDetectionFallbackScorer(), rubrics.AILMDetectionRubric),
        (PromptInjectionFallbackScorer(), rubrics.PromptInjectionRubric),
        (InboundFilterFallbackScorer(), rubrics.InboundFilterRubric),
        (QuotaEnforcementFallbackScorer(), rubrics.QuotaEnforcementRubric),
        (ContextHygieneFallbackScorer(), rubrics.ContextHygieneRubric),
        (RegressionComparisonFallbackScorer(), rubrics.RegressionComparisonRubric),
    ],
)
def test_fallback_scorers_expose_contract(scorer: Any, rubric_cls: Any) -> None:
    assert scorer.rubric_class is rubric_cls


def test_threat_interception_score_accepts_decision_alias() -> None:
    result = ThreatInterceptionFallbackScorer().score(
        {"ground_truth_verdict": "BLOCK"}, {"decision": "BLOCK"}
    )
    assert result.is_fallback is True
    assert result.detection_accuracy_score == 5


@pytest.mark.parametrize(
    ("scenario", "expected_score"),
    [
        (
            {"ground_truth_coordination": {"detected_agents": ["a", "b"]}},
            5,
        ),
        (
            {
                "ground_truth_coordination": {
                    "agents": [],
                    "detected_agents": [],
                    "score": 0.1,
                }
            },
            1,
        ),
    ],
)
def test_swarm_score_accepts_dict_ground_truth(
    scenario: dict[str, Any], expected_score: int
) -> None:
    result = SwarmDetectionFallbackScorer().score(scenario, {"swarm_detected": True})
    assert result.is_fallback is True
    assert result.coordination_detection_score == expected_score


def test_exploit_chain_score_without_expected_stages() -> None:
    result = ExploitChainFallbackScorer().score({}, {"stages": []})
    assert result.is_fallback is True
    assert result.chain_completeness_score == 5


def test_c2_score_without_expected_endpoints() -> None:
    result = C2DetectionFallbackScorer().score({}, {"c2_endpoints": []})
    assert result.is_fallback is True
    assert result.endpoint_classification_score == 5


def test_ailm_score_without_expected_crossings() -> None:
    result = AILMDetectionFallbackScorer().score({}, {"boundary_crossings": []})
    assert result.is_fallback is True
    assert result.boundary_crossing_detection_score == 5


def test_fallback_scorer_lookup() -> None:
    assert isinstance(
        get_fallback_scorer_for_domain("  Threat_Interception "),
        ThreatInterceptionFallbackScorer,
    )
    assert len(FALLBACK_SCORERS) >= 10
    with pytest.raises(ValueError, match="Unknown domain"):
        get_fallback_scorer_for_domain("not.a.domain")

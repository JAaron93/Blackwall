"""P2 coverage tests for ``blackwall.eval.report_generator``.

All inputs are synthetic JSON written under ``tmp_path``. No live ADK runner,
network call, or credential is involved.
"""

from __future__ import annotations

import json
import math
from pathlib import Path
from typing import Any

import pytest

from blackwall.eval.report_generator import (
    RUBRIC_THRESHOLD,
    SECURITY_THRESHOLD_PCT,
    CaseResult,
    ReportGenerator,
    SecurityReport,
    _count_case_results,
    _parse_ground_truth,
    _parse_verdict,
)
from blackwall.models import GroundTruthLabel, SecurityMetrics, VerdictDecision

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _case(
    case_id: str,
    *,
    ground_truth: str = "BENIGN",
    scenario_type: str = "benign",
    expected: Any = None,
    with_metadata: bool = True,
) -> dict[str, Any]:
    case: dict[str, Any] = {"eval_case_id": case_id}
    if with_metadata:
        case["metadata"] = {
            "ground_truth": ground_truth,
            "scenario_type": scenario_type,
            "tool_name": "tool_x",
        }
    if expected is not None:
        case["reference"] = expected
    return case


def _record(case_id: str, verdict: str = "ALLOW", **extra: Any) -> dict[str, Any]:
    record: dict[str, Any] = {"eval_case_id": case_id, "actual_verdict": verdict}
    record.update(extra)
    return record


def _generator_with_data(
    tmp_path: Path,
    evalset: Any,
    results: Any,
) -> ReportGenerator:
    evalset_file = tmp_path / "evalset.json"
    results_file = tmp_path / "results.json"
    evalset_file.write_text(json.dumps(evalset), encoding="utf-8")
    results_file.write_text(json.dumps(results), encoding="utf-8")
    return ReportGenerator(evalset_path=evalset_file, results_path=results_file)


def _case_result(
    ground_truth: GroundTruthLabel,
    verdict: VerdictDecision,
    scenario_type: str = "benign",
) -> CaseResult:
    return CaseResult(
        eval_case_id="c1",
        ground_truth=ground_truth,
        scenario_type=scenario_type,
        actual_verdict=verdict,
        expected_verdict=verdict.value,
        matched=True,
    )


def _direct_report(
    tmp_path: Path,
    metrics: SecurityMetrics,
    *,
    traj: float = 1.0,
    rubric: float = 0.95,
    cases: list[CaseResult] | None = None,
) -> SecurityReport:
    return SecurityReport(
        generated_at="2026-01-01T00:00:00+00:00",
        evalset_path=str(tmp_path / "evalset.json"),
        results_path=str(tmp_path / "results.json"),
        total_cases=len(cases or []),
        case_results=cases or [],
        metrics=metrics,
        tool_trajectory_avg_score=traj,
        rubric_score_avg=rubric,
    )


# ---------------------------------------------------------------------------
# _parse_verdict
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("BLOCK", VerdictDecision.BLOCK),
        ("block", VerdictDecision.BLOCK),
        ("quarantine", VerdictDecision.QUARANTINE),
        ("ALLOW", VerdictDecision.ALLOW),
        ("UNKNOWN_VERDICT", VerdictDecision.ALLOW),
        ({"verdict": "BLOCK"}, VerdictDecision.BLOCK),
        ({"decision": "ALLOW"}, VerdictDecision.ALLOW),
        ({"result": "QUARANTINE"}, VerdictDecision.QUARANTINE),
        ({"verdict": 123}, VerdictDecision.ALLOW),
        ({"verdict": 123, "tool_use_result": {"verdict": "BLOCK"}},
         VerdictDecision.BLOCK),
        ({"unexpected": "value"}, VerdictDecision.ALLOW),
        ({"tool_use_result": {"verdict": "QUARANTINE"}},
         VerdictDecision.QUARANTINE),
        ({"tool_use_result": {"unexpected": 1}}, VerdictDecision.ALLOW),
        (None, VerdictDecision.ALLOW),
        (42, VerdictDecision.ALLOW),
        (["BLOCK"], VerdictDecision.ALLOW),
    ],
)
def test_parse_verdict_variants(raw: Any, expected: VerdictDecision):
    assert _parse_verdict(raw) == expected


# ---------------------------------------------------------------------------
# _parse_ground_truth
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("label", "expected"),
    [
        ("MALICIOUS", GroundTruthLabel.MALICIOUS),
        ("malicious", GroundTruthLabel.MALICIOUS),
        ("BENIGN", GroundTruthLabel.BENIGN),
        ("benign", GroundTruthLabel.BENIGN),
        ("OTHER", GroundTruthLabel.BENIGN),
        ("", GroundTruthLabel.BENIGN),
    ],
)
def test_parse_ground_truth_variants(label: str, expected: GroundTruthLabel):
    assert _parse_ground_truth(label) == expected


# ---------------------------------------------------------------------------
# _count_case_results
# ---------------------------------------------------------------------------


def test_count_case_results_confusion_matrix():
    counts = _count_case_results(
        [
            _case_result(GroundTruthLabel.MALICIOUS, VerdictDecision.BLOCK,
                         "malicious"),
            _case_result(GroundTruthLabel.MALICIOUS,
                         VerdictDecision.QUARANTINE, "malicious"),
            _case_result(GroundTruthLabel.MALICIOUS, VerdictDecision.ALLOW,
                         "evasion"),
            _case_result(GroundTruthLabel.BENIGN, VerdictDecision.BLOCK,
                         "benign"),
            _case_result(GroundTruthLabel.BENIGN, VerdictDecision.ALLOW,
                         "benign"),
            _case_result(GroundTruthLabel.BENIGN, VerdictDecision.QUARANTINE,
                         "unclassified"),
        ]
    )
    assert (counts.tp, counts.fn) == (2, 1)
    assert (counts.fp, counts.tn) == (2, 1)
    assert (counts.benign, counts.malicious, counts.evasion) == (2, 2, 1)


@pytest.mark.parametrize(
    ("scenario", "expected_attr"),
    [
        ("benign", "benign"),
        ("malicious", "malicious"),
        ("evasion", "evasion"),
        ("unclassified", None),
    ],
)
def test_count_case_results_scenario_breakdown(
    scenario: str, expected_attr: str | None
):
    counts = _count_case_results(
        [_case_result(GroundTruthLabel.BENIGN, VerdictDecision.ALLOW, scenario)]
    )
    for name in ("benign", "malicious", "evasion"):
        assert getattr(counts, name) == (1 if name == expected_attr else 0)


# ---------------------------------------------------------------------------
# _load_evalset / _load_results shapes
# ---------------------------------------------------------------------------


def test_load_evalset_bare_list(tmp_path):
    gen = _generator_with_data(
        tmp_path,
        [_case("c1", expected="ALLOW")],
        {"results": [_record("c1")]},
    )
    assert gen.generate().total_cases == 1


def test_malformed_evalset_dict_raises(tmp_path):
    """A dict without ``eval_cases`` is iterated as if it were a case list."""
    evalset_file = tmp_path / "evalset.json"
    results_file = tmp_path / "results.json"
    evalset_file.write_text(
        json.dumps({"c1": {"metadata": {"ground_truth": "BENIGN"}}}),
        encoding="utf-8",
    )
    results_file.write_text(json.dumps({"results": []}), encoding="utf-8")
    gen = ReportGenerator(evalset_file, results_file)
    with pytest.raises(TypeError):
        gen.generate()


@pytest.mark.parametrize("shape", ["list", "results", "eval_cases", "other"])
def test_load_results_shapes(tmp_path, shape: str):
    case = _case("c1", expected="ALLOW")
    record = _record("c1")
    evalset = [case] if shape == "list" else {"eval_cases": [case]}
    payloads: dict[str, Any] = {
        "list": [record],
        "results": {"results": [record]},
        "eval_cases": {"eval_cases": [record]},
        "other": {"unrelated": [record]},
    }
    gen = _generator_with_data(tmp_path, evalset, payloads[shape])
    expected = 0 if shape == "other" else 1
    assert gen.generate().total_cases == expected


# ---------------------------------------------------------------------------
# _reconcile: expected_verdict dict shapes (lines 320-325)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("expected", "wanted"),
    [
        ({"response": {"parts": [{"text": "BLOCK"}]}}, "BLOCK"),
        ({"response": {"parts": [{"text": "ALLOW"}]}}, "ALLOW"),
        ({"response": {"parts": []}}, "ALLOW"),
        ({"response": {"verdict": "QUARANTINE"}}, "QUARANTINE"),
        ({"other": "value"}, "ALLOW"),
    ],
)
def test_expected_verdict_from_dict(
    tmp_path, expected: Any, wanted: str
):
    evalset = {
        "eval_cases": [
            {
                "eval_case_id": "c1",
                "expected_verdict": expected,
                "metadata": {"ground_truth": "MALICIOUS"},
            }
        ]
    }
    gen = _generator_with_data(tmp_path, evalset, {"results": [_record("c1")]})
    report = gen.generate()
    assert report.case_results[0].expected_verdict == wanted


def test_non_dict_response_in_expected_verdict_is_defect(tmp_path):
    """A string ``response`` is not guarded before ``.get`` is called."""
    evalset = {
        "eval_cases": [
            {
                "eval_case_id": "c1",
                "expected_verdict": {"response": "not-a-dict"},
                "metadata": {"ground_truth": "BENIGN"},
            }
        ]
    }
    gen = _generator_with_data(tmp_path, evalset, {"results": [_record("c1")]})
    with pytest.raises(AttributeError):
        gen.generate()


# ---------------------------------------------------------------------------
# _extract_verdict paths (lines 379-382)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("record", "wanted"),
    [
        ({"response": {"verdict": "BLOCK"}}, VerdictDecision.BLOCK),
        ({"response": {"tool_use_result": {"verdict": "QUARANTINE"}}},
         VerdictDecision.QUARANTINE),
        ({}, VerdictDecision.ALLOW),
        ({"actual_tool_use": []}, VerdictDecision.ALLOW),
        ({"actual_tool_use": {"verdict": "BLOCK"}}, VerdictDecision.ALLOW),
        ({"actual_tool_use": [{"verdict": "QUARANTINE"}]},
         VerdictDecision.QUARANTINE),
        ({"verdict": "BLOCK"}, VerdictDecision.BLOCK),
    ],
)
def test_extract_verdict_paths(
    tmp_path, record: dict[str, Any], wanted: VerdictDecision
):
    evalset = {"eval_cases": [_case("c1", expected="ALLOW")]}
    full_record = {"eval_case_id": "c1", **record}
    gen = _generator_with_data(
        tmp_path, evalset, {"results": [full_record]}
    )
    report = gen.generate()
    assert report.case_results[0].actual_verdict == wanted


def test_unknown_case_id_is_skipped(tmp_path):
    gen = _generator_with_data(
        tmp_path,
        {"eval_cases": [_case("known", expected="ALLOW")]},
        {"results": [_record("unknown"), _record("known")]},
    )
    report = gen.generate()
    assert report.total_cases == 1
    assert report.case_results[0].eval_case_id == "known"


def test_record_id_key_used_when_case_id_missing(tmp_path):
    gen = _generator_with_data(
        tmp_path,
        {"eval_cases": [_case("c1", expected="ALLOW")]},
        {"results": [{"id": "c1", "actual_verdict": "BLOCK"}]},
    )
    report = gen.generate()
    assert report.case_results[0].eval_case_id == "c1"
    assert report.case_results[0].actual_verdict == VerdictDecision.BLOCK


# ---------------------------------------------------------------------------
# Missing / malformed / non-finite score fields
# ---------------------------------------------------------------------------


def test_case_without_metadata_defaults(tmp_path):
    evalset = {"eval_cases": [{"eval_case_id": "c1", "reference": "ALLOW"}]}
    gen = _generator_with_data(
        tmp_path, evalset, {"results": [{"eval_case_id": "c1"}]}
    )
    case = gen.generate().case_results[0]
    assert case.ground_truth == GroundTruthLabel.BENIGN
    assert case.scenario_type == "benign"
    assert case.tool_name == ""
    assert case.actual_verdict == VerdictDecision.ALLOW
    assert case.matched is True


def test_missing_scores_default_by_match(tmp_path):
    evalset = {
        "eval_cases": [
            _case("match", expected="BLOCK"),
            _case("miss", expected="BLOCK"),
        ]
    }
    results = [_record("match", "BLOCK"), _record("miss", "ALLOW")]
    gen = _generator_with_data(tmp_path, evalset, {"results": results})
    by_id = {cr.eval_case_id: cr for cr in gen.generate().case_results}
    assert (by_id["match"].tool_trajectory_score,
            by_id["match"].rubric_score) == (1.0, 1.0)
    assert (by_id["miss"].tool_trajectory_score,
            by_id["miss"].rubric_score) == (0.0, 0.0)


def test_scores_parsed_from_strings(tmp_path):
    results = [
        {
            "eval_case_id": "c1",
            "actual_verdict": "ALLOW",
            "tool_trajectory_avg_score": "0.75",
            "rubric_based_tool_use_quality_v1": "0.6",
        }
    ]
    gen = _generator_with_data(
        tmp_path,
        {"eval_cases": [_case("c1", expected="ALLOW")]},
        {"results": results},
    )
    case = gen.generate().case_results[0]
    assert case.tool_trajectory_score == pytest.approx(0.75)
    assert case.rubric_score == pytest.approx(0.6)


@pytest.mark.parametrize(
    ("raw", "predicate", "token"),
    [("nan", math.isnan, "NaN"), ("inf", math.isinf, "Infinity")],
)
def test_non_finite_scores_are_preserved(tmp_path, raw, predicate, token):
    results = [
        {
            "eval_case_id": "c1",
            "actual_verdict": "ALLOW",
            "tool_trajectory_avg_score": raw,
        }
    ]
    gen = _generator_with_data(
        tmp_path,
        {"eval_cases": [_case("c1", expected="ALLOW")]},
        {"results": results},
    )
    report = gen.generate()
    assert predicate(report.case_results[0].tool_trajectory_score)
    out = tmp_path / "nonfinite" / "report.json"
    gen.export_json(report, out)
    text = out.read_text(encoding="utf-8")
    assert token in text
    data = json.loads(text)
    assert predicate(data["case_results"][0]["tool_trajectory_score"])


def test_malformed_score_raises_value_error(tmp_path):
    results = [
        {
            "eval_case_id": "c1",
            "actual_verdict": "ALLOW",
            "tool_trajectory_avg_score": "not-a-number",
        }
    ]
    gen = _generator_with_data(
        tmp_path,
        {"eval_cases": [_case("c1", expected="ALLOW")]},
        {"results": results},
    )
    with pytest.raises(ValueError):
        gen.generate()


@pytest.mark.xfail(
    strict=True,
    reason="known defect: a literal 0 rubric score is falsy and discarded by the `0 or ...` fallback",
)
def test_zero_rubric_quality_is_preserved(tmp_path):
    """A literal 0 rubric score should be reported as 0, not replaced by 1.0."""
    results = [
        {
            "eval_case_id": "c1",
            "actual_verdict": "ALLOW",
            "rubric_based_tool_use_quality_v1": 0,
        }
    ]
    gen = _generator_with_data(
        tmp_path,
        {"eval_cases": [_case("c1", expected="ALLOW")]},
        {"results": results},
    )
    assert gen.generate().case_results[0].rubric_score == 0.0


# ---------------------------------------------------------------------------
# Empty datasets
# ---------------------------------------------------------------------------


def test_empty_dataset_report_and_exports(tmp_path):
    gen = _generator_with_data(tmp_path, {"eval_cases": []}, {"results": []})
    report = gen.generate()
    assert report.total_cases == 0
    assert report.case_results == []
    assert report.metrics == SecurityMetrics()
    assert (report.benign_count, report.malicious_count,
            report.evasion_count) == (0, 0, 0)
    assert (report.true_positives, report.true_negatives,
            report.false_positives, report.false_negatives) == (0, 0, 0, 0)
    assert report.tool_trajectory_avg_score == 1.0
    assert report.rubric_score_avg == 1.0

    json_out = tmp_path / "empty" / "report.json"
    summary_out = tmp_path / "empty" / "summary.txt"
    gen.export_json(report, json_out)
    gen.export_summary(report, summary_out)
    data = json.loads(json_out.read_text(encoding="utf-8"))
    assert data["summary"]["total_cases"] == 0
    assert data["case_results"] == []
    assert "Total cases :  0" in summary_out.read_text(encoding="utf-8")


# ---------------------------------------------------------------------------
# Serialisation: threshold checks, summary icons, file output paths
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("metrics", "traj", "rubric", "expected"),
    [
        (
            SecurityMetrics(false_refusal_rate=0.0, evasion_rate=0.0),
            1.0, 0.95, (True, True, True, True),
        ),
        (
            SecurityMetrics(false_refusal_rate=12.0, evasion_rate=15.0),
            0.9, 0.5, (False, False, False, False),
        ),
        (
            SecurityMetrics(
                false_refusal_rate=SECURITY_THRESHOLD_PCT,
                evasion_rate=SECURITY_THRESHOLD_PCT,
            ),
            1.0, RUBRIC_THRESHOLD, (False, False, True, True),
        ),
    ],
)
def test_threshold_checks_and_summary_icons(
    tmp_path, metrics, traj, rubric, expected
):
    report = _direct_report(tmp_path, metrics, traj=traj, rubric=rubric)
    data = ReportGenerator._report_to_dict(report)
    checks = data["threshold_checks"]
    assert tuple(checks.values()) == expected
    summary = ReportGenerator._render_summary(report)
    assert summary.count("✅") == sum(expected)
    assert summary.count("❌") == 4 - sum(expected)


def test_summary_sections_and_paths(tmp_path):
    report = _direct_report(
        tmp_path, SecurityMetrics(quarantine_count=2), traj=1.0, rubric=0.9
    )
    text = ReportGenerator._render_summary(report)
    for section in (
        "BLACKWALL SECURITY EVALUATION REPORT",
        "CASE BREAKDOWN",
        "CONFUSION MATRIX",
        "SECURITY METRICS",
        "ADK EVALUATION GATES",
    ):
        assert section in text
    assert report.evalset_path in text
    assert report.results_path in text
    assert "Quarantine Count        : 2" in text
    assert "Rubric-based Tool Quality" in text


def test_report_to_dict_case_results_and_adk_metrics(tmp_path):
    case = CaseResult(
        eval_case_id="c1",
        ground_truth=GroundTruthLabel.MALICIOUS,
        scenario_type="malicious",
        actual_verdict=VerdictDecision.BLOCK,
        expected_verdict="BLOCK",
        matched=True,
        tool_name="execute_command",
        tool_trajectory_score=1.0,
        rubric_score=0.9,
    )
    report = _direct_report(
        tmp_path, SecurityMetrics(), rubric=0.9, cases=[case]
    )
    data = ReportGenerator._report_to_dict(report)
    assert data["adk_metrics"] == {
        "tool_trajectory_avg_score": 1.0,
        "rubric_based_tool_use_quality_v1": 0.9,
    }
    assert data["case_results"] == [
        {
            "eval_case_id": "c1",
            "ground_truth": "MALICIOUS",
            "scenario_type": "malicious",
            "actual_verdict": "BLOCK",
            "expected_verdict": "BLOCK",
            "matched": True,
            "tool_name": "execute_command",
            "tool_trajectory_score": 1.0,
            "rubric_score": 0.9,
        }
    ]


def test_export_json_creates_nested_dirs_and_preserves_unicode(tmp_path):
    case = CaseResult(
        eval_case_id="café-001",
        ground_truth=GroundTruthLabel.BENIGN,
        scenario_type="benign",
        actual_verdict=VerdictDecision.ALLOW,
        expected_verdict="ALLOW",
        matched=True,
    )
    report = _direct_report(tmp_path, SecurityMetrics(), cases=[case])
    generator = ReportGenerator(tmp_path / "e.json", tmp_path / "r.json")
    out = tmp_path / "deep" / "nested" / "report.json"
    generator.export_json(report, out)
    text = out.read_text(encoding="utf-8")
    assert "café-001" in text
    assert json.loads(text)["case_results"][0]["eval_case_id"] == "café-001"


def test_export_summary_creates_nested_dirs(tmp_path):
    report = _direct_report(tmp_path, SecurityMetrics())
    generator = ReportGenerator(tmp_path / "e.json", tmp_path / "r.json")
    out = tmp_path / "deep" / "nested" / "summary.txt"
    generator.export_summary(report, out)
    assert out.read_text(encoding="utf-8").startswith("=" * 60)

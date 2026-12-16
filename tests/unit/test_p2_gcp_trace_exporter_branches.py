"""P2 coverage tests for the GCP Cloud Trace exporter.

All OpenTelemetry / Google Cloud modules are faked at the ``sys.modules``
boundary. No test here reaches the network, loads ADC, or reads credentials.
"""

from __future__ import annotations

import json
import sys
import types
from contextlib import contextmanager
from unittest.mock import MagicMock, patch

import pytest

from blackwall.enterprise.advanced_threat_detection.gcp_trace_exporter import (
    GCPCloudTraceExporter,
    GCPTraceSpan,
)


@pytest.fixture
def clean_trace_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """Remove ambient GCP project / trace-export environment variables."""
    for name in (
        "GCP_PROJECT",
        "GOOGLE_CLOUD_PROJECT",
        "PROJECT_ID",
        "BLACKWALL_DISABLE_CLOUD_TRACE",
        "BLACKWALL_EXPORT_CLOUD_TRACE",
    ):
        monkeypatch.delenv(name, raising=False)


@pytest.fixture
def otel():
    """Install fake OpenTelemetry modules for the duration of a test."""
    exporter_instance = MagicMock(name="cloud-trace-exporter")
    exporter_cls = MagicMock(name="CloudTraceSpanExporter")
    exporter_cls.return_value = exporter_instance
    processor_cls = MagicMock(name="BatchSpanProcessor")
    processor_instance = processor_cls.return_value
    tracer = MagicMock(name="tracer")
    provider_cls = MagicMock(name="TracerProvider")
    provider = provider_cls.return_value
    provider.get_tracer.return_value = tracer

    class StatusCode:
        OK = "OK"
        ERROR = "ERROR"

    class Status:
        def __init__(self, code, description=None):
            self.code = code
            self.description = description

    cloud_trace = types.ModuleType("opentelemetry.exporter.cloud_trace")
    cloud_trace.CloudTraceSpanExporter = exporter_cls
    exporter_pkg = types.ModuleType("opentelemetry.exporter")
    exporter_pkg.__path__ = []
    sdk_trace = types.ModuleType("opentelemetry.sdk.trace")
    sdk_trace.TracerProvider = provider_cls
    sdk_trace.__path__ = []
    sdk_export = types.ModuleType("opentelemetry.sdk.trace.export")
    sdk_export.BatchSpanProcessor = processor_cls
    otel_trace = types.ModuleType("opentelemetry.trace")
    otel_trace.Status = Status
    otel_trace.StatusCode = StatusCode

    fake_modules = {
        "opentelemetry.exporter": exporter_pkg,
        "opentelemetry.exporter.cloud_trace": cloud_trace,
        "opentelemetry.sdk.trace": sdk_trace,
        "opentelemetry.sdk.trace.export": sdk_export,
        "opentelemetry.trace": otel_trace,
    }
    with patch.dict(sys.modules, fake_modules):
        yield types.SimpleNamespace(
            exporter_cls=exporter_cls,
            exporter_instance=exporter_instance,
            processor_cls=processor_cls,
            processor_instance=processor_instance,
            provider_cls=provider_cls,
            provider=provider,
            tracer=tracer,
            Status=Status,
            StatusCode=StatusCode,
        )


@contextmanager
def _cloud_trace_unavailable():
    """Force ``from opentelemetry.exporter.cloud_trace import ...`` to fail."""
    with patch.dict(sys.modules, {"opentelemetry.exporter.cloud_trace": None}):
        yield


# ---------------------------------------------------------------------------
# GCPTraceSpan
# ---------------------------------------------------------------------------


def test_span_duration_ms_open_span():
    span = GCPTraceSpan(name="open", start_time_ns=1_000_000_000)
    assert span.end_time_ns is None
    assert span.duration_ms > 0.0


def test_span_duration_ms_finished_span():
    span = GCPTraceSpan(
        name="closed",
        start_time_ns=1_000_000_000,
        end_time_ns=1_005_000_000,
    )
    assert span.duration_ms == pytest.approx(5.0)


@pytest.mark.parametrize("status", ["OK", "ERROR", "QUARANTINE"])
def test_span_finish_sets_status_and_timestamp(status):
    span = GCPTraceSpan(name="s")
    span.finish(status=status)
    assert span.status_code == status
    assert span.end_time_ns is not None


# ---------------------------------------------------------------------------
# __init__: project id and export-flag resolution
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("env", "explicit", "expected"),
    [
        ({}, "explicit-proj", "explicit-proj"),
        ({"GCP_PROJECT": "env-gcp"}, None, "env-gcp"),
        ({"GOOGLE_CLOUD_PROJECT": "env-google"}, None, "env-google"),
        ({"PROJECT_ID": "env-pid"}, None, "env-pid"),
        ({}, None, "blackwall-security-eval"),
    ],
)
def test_project_id_resolution(otel, clean_trace_env, monkeypatch, env, explicit, expected):
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    exporter = GCPCloudTraceExporter(project_id=explicit)
    assert exporter.project_id == expected


@pytest.mark.parametrize(
    ("env", "explicit", "expected"),
    [
        ({"BLACKWALL_DISABLE_CLOUD_TRACE": "true"}, True, False),
        ({"BLACKWALL_DISABLE_CLOUD_TRACE": "1"}, None, False),
        ({"BLACKWALL_DISABLE_CLOUD_TRACE": "yes"}, None, False),
        ({"BLACKWALL_DISABLE_CLOUD_TRACE": "false"}, False, False),
        ({}, False, False),
        ({}, True, True),
        ({"BLACKWALL_EXPORT_CLOUD_TRACE": "true"}, None, True),
        ({"BLACKWALL_EXPORT_CLOUD_TRACE": "1"}, None, True),
        ({"BLACKWALL_EXPORT_CLOUD_TRACE": "yes"}, None, True),
        ({"BLACKWALL_EXPORT_CLOUD_TRACE": "false"}, None, False),
        ({"BLACKWALL_EXPORT_CLOUD_TRACE": "garbage"}, None, False),
        ({}, None, True),
    ],
)
def test_export_to_cloud_resolution(otel, clean_trace_env, monkeypatch, env, explicit, expected):
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    exporter = GCPCloudTraceExporter(export_to_cloud=explicit)
    assert exporter._export_to_cloud is expected


# ---------------------------------------------------------------------------
# _init_cloud_trace branches
# ---------------------------------------------------------------------------


def test_init_cloud_trace_available(otel, clean_trace_env):
    exporter = GCPCloudTraceExporter(project_id="proj-a", export_to_cloud=True)
    assert exporter.is_cloud_trace_available is True
    otel.provider_cls.assert_called_once_with()
    otel.exporter_cls.assert_called_once_with(project_id="proj-a")
    otel.processor_cls.assert_called_once_with(otel.exporter_instance)
    otel.provider.add_span_processor.assert_called_once_with(
        otel.processor_instance
    )
    otel.provider.get_tracer.assert_called_once_with("blackwall.evaluation")
    assert exporter._tracer is otel.tracer


def test_init_cloud_trace_disabled_keeps_in_memory_mode(otel, clean_trace_env):
    exporter = GCPCloudTraceExporter(project_id="proj-b", export_to_cloud=False)
    assert exporter.is_cloud_trace_available is False
    otel.exporter_cls.assert_not_called()
    otel.processor_cls.assert_not_called()
    otel.provider.add_span_processor.assert_not_called()
    # The tracer is still configured, just without a Cloud Trace processor.
    assert exporter._tracer is otel.tracer


def test_init_cloud_trace_import_error(clean_trace_env):
    with _cloud_trace_unavailable():
        exporter = GCPCloudTraceExporter(project_id="proj-c", export_to_cloud=True)
    assert exporter.is_cloud_trace_available is False
    assert exporter._tracer is None
    assert exporter._tracer_provider is None
    assert exporter._cloud_trace_exporter is None
    assert exporter._span_processor is None


def test_init_cloud_trace_generic_exception(otel, clean_trace_env):
    otel.exporter_cls.side_effect = RuntimeError("no credentials available")
    exporter = GCPCloudTraceExporter(project_id="proj-d", export_to_cloud=True)
    assert exporter.is_cloud_trace_available is False
    assert exporter._tracer is None
    assert exporter._span_processor is None


# ---------------------------------------------------------------------------
# start_span
# ---------------------------------------------------------------------------


def test_start_span_all_optional_attributes(otel, clean_trace_env):
    exporter = GCPCloudTraceExporter(project_id="proj-e", export_to_cloud=True)
    span = exporter.start_span(
        name="eval.all",
        model="model-x",
        metric_name="metric",
        domain="domain",
        judge_model="judge",
        thinking_level="high",
        attributes={"custom.key": "val"},
    )
    assert span.attributes == {
        "gen_ai.system": "vertex_ai",
        "gen_ai.request.model": "model-x",
        "gcp.project_id": "proj-e",
        "gen_ai.request.thinking_level": "high",
        "gen_ai.evaluation.metric_name": "metric",
        "gen_ai.evaluation.domain": "domain",
        "gen_ai.evaluation.judge_model": "judge",
        "custom.key": "val",
    }
    assert span._otel_span is otel.tracer.start_span.return_value
    otel.tracer.start_span.assert_called_once_with(
        name="eval.all", start_time=span.start_time_ns
    )


def test_start_span_filters_non_scalar_otel_attributes(otel, clean_trace_env):
    exporter = GCPCloudTraceExporter(project_id="proj-f", export_to_cloud=True)
    span = exporter.start_span(
        name="eval.filter",
        attributes={
            "nested": {"k": "v"},
            "items": [1, 2],
            "flag": True,
            "count": 3,
            "ratio": 0.5,
            "text": "s",
        },
    )
    assert span.attributes["nested"] == {"k": "v"}
    assert span.attributes["items"] == [1, 2]
    set_keys = {
        call.args[0] for call in otel.tracer.start_span.return_value.set_attribute.call_args_list
    }
    assert "nested" not in set_keys
    assert "items" not in set_keys
    assert {"flag", "count", "ratio", "text"} <= set_keys


def test_start_span_otel_failure_still_records_span(otel, clean_trace_env):
    otel.tracer.start_span.side_effect = RuntimeError("otel unavailable")
    exporter = GCPCloudTraceExporter(project_id="proj-g", export_to_cloud=True)
    span = exporter.start_span(name="eval.fail")
    assert span._otel_span is None
    assert exporter.exported_spans == [span]


def test_start_span_without_tracer(clean_trace_env):
    with _cloud_trace_unavailable():
        exporter = GCPCloudTraceExporter(project_id="proj-h", export_to_cloud=True)
    span = exporter.start_span(name="eval.no_tracer", metric_name="m")
    assert span._otel_span is None
    assert span.attributes["gen_ai.evaluation.metric_name"] == "m"
    assert exporter.exported_spans == [span]


def test_exported_spans_returns_copy(clean_trace_env):
    exporter = GCPCloudTraceExporter(project_id="proj-i", export_to_cloud=False)
    exporter.start_span("a")
    spans = exporter.exported_spans
    spans.clear()
    assert len(exporter.exported_spans) == 1


def test_clear_removes_all_spans(clean_trace_env):
    exporter = GCPCloudTraceExporter(project_id="proj-j", export_to_cloud=False)
    exporter.start_span("a")
    exporter.start_span("b")
    assert len(exporter.exported_spans) == 2
    exporter.clear()
    assert exporter.exported_spans == []


# ---------------------------------------------------------------------------
# record_evaluation_result
# ---------------------------------------------------------------------------


def test_record_evaluation_result_all_fields(otel, clean_trace_env):
    exporter = GCPCloudTraceExporter(project_id="proj-k", export_to_cloud=True)
    span = exporter.start_span(name="eval.result")
    exporter.record_evaluation_result(
        span=span,
        score=0.9,
        verdict="BLOCK",
        input_tokens=10,
        output_tokens=20,
        thought_tokens=30,
        thinking_level="high",
        total_cost=0.001,
        domain="d",
        judge_model="j",
        rubric_scores={"a": 1, "b": 2},
        is_fallback=False,
        mean_score=0.8,
    )
    attrs = span.attributes
    assert attrs["gen_ai.evaluation.score"] == 0.9
    assert attrs["blackwall.verdict"] == "BLOCK"
    assert attrs["gen_ai.usage.input_tokens"] == 10
    assert attrs["gen_ai.usage.output_tokens"] == 20
    assert attrs["gen_ai.usage.thought_tokens"] == 30
    assert attrs["gen_ai.request.thinking_level"] == "high"
    assert attrs["gen_ai.usage.total_cost"] == 0.001
    assert attrs["gen_ai.evaluation.domain"] == "d"
    assert attrs["gen_ai.evaluation.judge_model"] == "j"
    assert json.loads(attrs["gen_ai.evaluation.rubric_scores"]) == {
        "a": 1,
        "b": 2,
    }
    assert attrs["gen_ai.evaluation.is_fallback"] is False
    assert attrs["gen_ai.evaluation.mean_score"] == 0.8
    assert span.status_code == "OK"

    otel_span = span._otel_span
    status = otel_span.set_status.call_args.args[0]
    assert isinstance(status, otel.Status)
    assert status.code == otel.StatusCode.OK
    otel_span.end.assert_called_once_with(end_time=span.end_time_ns)


def test_record_evaluation_result_minimal_omits_optional_fields(
    otel, clean_trace_env
):
    exporter = GCPCloudTraceExporter(project_id="proj-l", export_to_cloud=True)
    span = exporter.start_span(name="eval.minimal")
    exporter.record_evaluation_result(span, score=1.0, verdict="ALLOW")
    attrs = span.attributes
    assert attrs["gen_ai.evaluation.score"] == 1.0
    assert attrs["blackwall.verdict"] == "ALLOW"
    assert "gen_ai.usage.input_tokens" not in attrs
    assert "gen_ai.evaluation.rubric_scores" not in attrs
    assert "gen_ai.evaluation.mean_score" not in attrs


def test_record_evaluation_result_otel_skips_non_scalar(otel, clean_trace_env):
    exporter = GCPCloudTraceExporter(project_id="proj-z", export_to_cloud=True)
    span = exporter.start_span(name="eval.skip", attributes={"nested": {"a": 1}})
    exporter.record_evaluation_result(span, score=0.5, verdict="ALLOW")
    set_keys = {
        call.args[0] for call in span._otel_span.set_attribute.call_args_list
    }
    assert "nested" not in set_keys


def test_record_evaluation_result_fallback_skips_non_scalar(
    otel, clean_trace_env
):
    exporter = GCPCloudTraceExporter(project_id="proj-aa", export_to_cloud=True)
    span = GCPTraceSpan(name="eval.skip_fb", attributes={"nested": {"a": 1}})
    fallback = otel.tracer.start_as_current_span.return_value.__enter__.return_value
    exporter.record_evaluation_result(span, score=0.5, verdict="ALLOW")
    set_keys = {call.args[0] for call in fallback.set_attribute.call_args_list}
    assert "nested" not in set_keys


def test_record_evaluation_result_otel_failure_is_swallowed(
    otel, clean_trace_env
):
    exporter = GCPCloudTraceExporter(project_id="proj-m", export_to_cloud=True)
    span = exporter.start_span(name="eval.otel_fail")
    span._otel_span.set_status.side_effect = RuntimeError("export failed")
    exporter.record_evaluation_result(span, score=0.5, verdict="ALLOW")
    assert span.status_code == "OK"
    assert span.end_time_ns is not None


def test_record_evaluation_result_fallback_streams_span(otel, clean_trace_env):
    exporter = GCPCloudTraceExporter(project_id="proj-n", export_to_cloud=True)
    span = GCPTraceSpan(name="eval.fallback")
    fallback = otel.tracer.start_as_current_span.return_value.__enter__.return_value
    exporter.record_evaluation_result(span, score=0.7, verdict="BLOCK")
    otel.tracer.start_as_current_span.assert_called_once_with(
        span.name, start_time=span.start_time_ns
    )
    status = fallback.set_status.call_args.args[0]
    assert status.code == otel.StatusCode.OK
    assert (
        "gen_ai.evaluation.score",
        0.7,
    ) in [call.args for call in fallback.set_attribute.call_args_list]


def test_record_evaluation_result_fallback_failure_is_swallowed(
    otel, clean_trace_env
):
    exporter = GCPCloudTraceExporter(project_id="proj-o", export_to_cloud=True)
    span = GCPTraceSpan(name="eval.fallback_fail")
    otel.tracer.start_as_current_span.side_effect = RuntimeError("stream failed")
    exporter.record_evaluation_result(span, score=0.2, verdict="BLOCK")
    assert span.status_code == "OK"


def test_record_evaluation_result_no_tracer(clean_trace_env):
    with _cloud_trace_unavailable():
        exporter = GCPCloudTraceExporter(project_id="proj-p", export_to_cloud=True)
    span = GCPTraceSpan(name="eval.no_tracer")
    exporter.record_evaluation_result(span, score=0.3, verdict="ALLOW")
    assert span.status_code == "OK"
    assert span.end_time_ns is not None


# ---------------------------------------------------------------------------
# record_evaluation_error
# ---------------------------------------------------------------------------


def test_record_evaluation_error_string(otel, clean_trace_env):
    exporter = GCPCloudTraceExporter(project_id="proj-q", export_to_cloud=True)
    span = exporter.start_span(name="eval.error")
    exporter.record_evaluation_error(span, error="boom", status="CUSTOM")
    assert span.attributes["error"] == "boom"
    assert span.attributes["blackwall.status"] == "CUSTOM"
    assert span.status_code == "CUSTOM"

    otel_span = span._otel_span
    set_calls = [call.args for call in otel_span.set_attribute.call_args_list]
    assert ("error", "boom") in set_calls
    assert ("blackwall.status", "CUSTOM") in set_calls
    status = otel_span.set_status.call_args.args[0]
    assert status.code == otel.StatusCode.ERROR
    assert status.description == "boom"
    otel_span.record_exception.assert_not_called()
    otel_span.end.assert_called_once_with(end_time=span.end_time_ns)


def test_record_evaluation_error_exception_records_exception(otel, clean_trace_env):
    exporter = GCPCloudTraceExporter(project_id="proj-r", export_to_cloud=True)
    span = exporter.start_span(name="eval.error_exc")
    error = ValueError("bad input")
    exporter.record_evaluation_error(span, error=error)
    span._otel_span.record_exception.assert_called_once_with(error)
    assert span.status_code == "ERROR"


def test_record_evaluation_error_otel_failure_is_swallowed(
    otel, clean_trace_env
):
    exporter = GCPCloudTraceExporter(project_id="proj-s", export_to_cloud=True)
    span = exporter.start_span(name="eval.error_fail")
    span._otel_span.set_status.side_effect = RuntimeError("export failed")
    exporter.record_evaluation_error(span, error="boom")
    assert span.status_code == "ERROR"


def test_record_evaluation_error_fallback_streams_span(otel, clean_trace_env):
    exporter = GCPCloudTraceExporter(project_id="proj-t", export_to_cloud=True)
    span = GCPTraceSpan(name="eval.error_fallback")
    fallback = otel.tracer.start_as_current_span.return_value.__enter__.return_value
    error = RuntimeError("bad")
    exporter.record_evaluation_error(span, error=error)
    status = fallback.set_status.call_args.args[0]
    assert status.code == otel.StatusCode.ERROR
    assert status.description == "bad"
    fallback.record_exception.assert_called_once_with(error)


def test_record_evaluation_error_fallback_skips_non_scalar(
    otel, clean_trace_env
):
    exporter = GCPCloudTraceExporter(project_id="proj-ab", export_to_cloud=True)
    span = GCPTraceSpan(name="eval.err_skip_fb", attributes={"nested": {"a": 1}})
    fallback = otel.tracer.start_as_current_span.return_value.__enter__.return_value
    exporter.record_evaluation_error(span, error="boom")
    set_keys = {call.args[0] for call in fallback.set_attribute.call_args_list}
    assert "nested" not in set_keys


def test_record_evaluation_error_fallback_non_exception(
    otel, clean_trace_env
):
    exporter = GCPCloudTraceExporter(project_id="proj-ac", export_to_cloud=True)
    span = GCPTraceSpan(name="eval.err_fb_str")
    fallback = otel.tracer.start_as_current_span.return_value.__enter__.return_value
    exporter.record_evaluation_error(span, error="plain string error")
    fallback.record_exception.assert_not_called()
    assert fallback.set_status.call_args.args[0].description == (
        "plain string error"
    )


def test_record_evaluation_error_fallback_failure_is_swallowed(
    otel, clean_trace_env
):
    exporter = GCPCloudTraceExporter(project_id="proj-u", export_to_cloud=True)
    span = GCPTraceSpan(name="eval.error_fallback_fail")
    otel.tracer.start_as_current_span.side_effect = RuntimeError("stream failed")
    exporter.record_evaluation_error(span, error="boom")
    assert span.status_code == "ERROR"


def test_record_evaluation_error_no_tracer(clean_trace_env):
    with _cloud_trace_unavailable():
        exporter = GCPCloudTraceExporter(project_id="proj-v", export_to_cloud=True)
    span = GCPTraceSpan(name="eval.error_no_tracer")
    exporter.record_evaluation_error(span, error=ValueError("boom"))
    assert span.attributes["error"] == "boom"
    assert span.status_code == "ERROR"
    assert span.end_time_ns is not None


# ---------------------------------------------------------------------------
# flush
# ---------------------------------------------------------------------------


def test_flush_success(otel, clean_trace_env):
    exporter = GCPCloudTraceExporter(project_id="proj-w", export_to_cloud=True)
    exporter.flush()
    otel.processor_instance.force_flush.assert_called_once_with()


def test_flush_failure_is_swallowed(otel, clean_trace_env):
    exporter = GCPCloudTraceExporter(project_id="proj-x", export_to_cloud=True)
    otel.processor_instance.force_flush.side_effect = RuntimeError("flush failed")
    exporter.flush()


def test_flush_without_processor(clean_trace_env):
    with _cloud_trace_unavailable():
        exporter = GCPCloudTraceExporter(project_id="proj-y", export_to_cloud=True)
    exporter.flush()

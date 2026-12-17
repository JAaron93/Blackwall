"""Remaining P1 branch coverage for BatchResolver batch submission paths."""

from __future__ import annotations

import json
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from blackwall.exceptions import APIRateLimitException
from blackwall.models import (
    BatchResponse,
    CallbackToken,
    ToolCallContext,
    Verdict,
    VerdictDecision,
)
from blackwall.resolver import BatchResolver

_RATE_ERRORS = ["429 rate limit", "RESOURCE_EXHAUSTED", "rate_limit exceeded"]


def _token(decision: VerdictDecision | None = None) -> CallbackToken:
    token = CallbackToken(
        thread_id="thread-1",
        tool_context=ToolCallContext(tool_name="run_command", arguments={"cmd": "ls"}),
    )
    token._decision_hint = decision  # type: ignore[attr-defined]
    return token


def _response(decisions: list[VerdictDecision], cache_hits: int = 0) -> BatchResponse:
    return BatchResponse(
        verdicts=[
            Verdict(decision=d, reasoning="parsed", confidence_score=0.8) for d in decisions
        ],
        processing_time=1.5,
        tokens_consumed=42,
        cache_hit_count=cache_hits,
    )


_ABA_DEFAULT = object()


def _resolver(*, aba: Any = _ABA_DEFAULT) -> BatchResolver:
    resolved = MagicMock() if aba is _ABA_DEFAULT else aba
    return BatchResolver(client=MagicMock(), aba=resolved)


@patch("blackwall.telemetry.get_metric", return_value=None)
@patch("blackwall.telemetry.get_tracer")
async def test_process_batch_empty_returns_empty_response(
    tracer: MagicMock, _metric: MagicMock
) -> None:
    response = await _resolver().process_batch([])
    assert response.verdicts == []
    assert response.processing_time == 0.0
    assert response.cache_hit_count == 0


@patch("blackwall.telemetry.get_metric", return_value=None)
@patch("blackwall.telemetry.get_tracer")
async def test_process_batch_delegates_and_dispatches_aba(
    tracer: MagicMock, _metric: MagicMock
) -> None:
    resolver = _resolver()
    aba = resolver.aba
    aba.generateSignature = AsyncMock(return_value=None)
    aba.triggerRefactoring = AsyncMock(return_value=None)
    resolver.submit_to_gemini_sync = AsyncMock(  # type: ignore[method-assign]
        return_value=_response([VerdictDecision.BLOCK, VerdictDecision.QUARANTINE], cache_hits=1)
    )
    tokens = [_token(), _token()]

    response = await resolver.process_batch(tokens)

    assert len(response.verdicts) == 2
    assert resolver.cache_hits == 1
    await resolver.flush_background_tasks()
    aba.generateSignature.assert_awaited_once()
    aba.triggerRefactoring.assert_awaited_once()


@pytest.mark.parametrize("error", _RATE_ERRORS)
@patch("blackwall.telemetry.get_metric", return_value=None)
@patch("blackwall.telemetry.get_tracer")
async def test_process_batch_retries_rate_limits_then_succeeds(
    tracer: MagicMock, _metric: MagicMock, error: str
) -> None:
    resolver = _resolver(aba=None)
    resolver.submit_to_gemini_sync = AsyncMock(  # type: ignore[method-assign]
        side_effect=[RuntimeError(error), _response([VerdictDecision.ALLOW])]
    )
    with patch("blackwall.resolver.asyncio.sleep", new=AsyncMock()):
        response = await resolver.process_batch([_token()])
    assert response.verdicts[0].decision is VerdictDecision.ALLOW
    assert resolver.submit_to_gemini_sync.await_count == 2


@patch("blackwall.telemetry.get_metric", return_value=None)
@patch("blackwall.telemetry.get_tracer")
async def test_process_batch_exhausts_retries_and_fails_closed(
    tracer: MagicMock, _metric: MagicMock
) -> None:
    resolver = _resolver(aba=None)
    resolver.submit_to_gemini_sync = AsyncMock(  # type: ignore[method-assign]
        side_effect=APIRateLimitException("429")
    )
    with patch("blackwall.resolver.asyncio.sleep", new=AsyncMock()):
        response = await resolver.process_batch([_token(), _token()])
    assert resolver.submit_to_gemini_sync.await_count == 4
    assert all(v.decision is VerdictDecision.QUARANTINE for v in response.verdicts)


@patch("blackwall.telemetry.get_metric", return_value=None)
@patch("blackwall.telemetry.get_tracer")
async def test_process_batch_permanent_error_fails_closed(
    tracer: MagicMock, _metric: MagicMock
) -> None:
    resolver = _resolver(aba=None)
    resolver.submit_to_gemini_sync = AsyncMock(  # type: ignore[method-assign]
        side_effect=RuntimeError("upstream down")
    )
    response = await resolver.process_batch([_token()])
    assert resolver.submit_to_gemini_sync.await_count == 1
    assert response.verdicts[0].decision is VerdictDecision.QUARANTINE


class _AsyncInteractions:
    def __init__(self, interaction: Any) -> None:
        self.create = AsyncMock(return_value=interaction)


def _async_client(interaction: Any) -> MagicMock:
    client = MagicMock()
    client.aio.interactions = _AsyncInteractions(interaction)
    return client


async def test_submit_sync_uses_native_parsed_output_and_cache_id() -> None:
    interaction = SimpleNamespace(
        id="interaction-1",
        parsed=[{"decision": "ALLOW", "reasoning": "ok", "confidence_score": 0.9}],
        usage=SimpleNamespace(total_tokens=12.7, cached_content_token_count=3.2),
    )
    client = _async_client(interaction)
    resolver = BatchResolver(client=client)
    result = await resolver.submit_to_gemini_sync(
        [ToolCallContext(tool_name="run", arguments={})]
    )
    assert result.verdicts[0].decision is VerdictDecision.ALLOW
    assert result.tokens_consumed == 12
    assert result.cache_hit_count == 1
    assert resolver.last_interaction_id == "interaction-1"
    assert client.aio.interactions.create.call_args.kwargs["timeout"] == 25.0


async def test_submit_sync_falls_back_to_output_text() -> None:
    payload = json.dumps([{"decision": "QUARANTINE"}])
    interaction = SimpleNamespace(output_text=payload, usage=None)
    result = await BatchResolver(client=_async_client(interaction)).submit_to_gemini_sync(
        [ToolCallContext(tool_name="run", arguments={})]
    )
    assert result.verdicts[0].decision is VerdictDecision.QUARANTINE
    assert result.tokens_consumed == 0
    assert result.cache_hit_count == 0


@pytest.mark.parametrize("error", _RATE_ERRORS)
async def test_submit_sync_wraps_rate_limit_errors(error: str) -> None:
    client = MagicMock()
    client.aio.interactions.create = AsyncMock(side_effect=RuntimeError(error))
    with pytest.raises(APIRateLimitException):
        await BatchResolver(client=client).submit_to_gemini_sync(
            [ToolCallContext(tool_name="run", arguments={})]
        )


async def test_submit_sync_propagates_non_rate_errors() -> None:
    client = MagicMock()
    client.aio.interactions.create = AsyncMock(side_effect=RuntimeError("boom"))
    with pytest.raises(RuntimeError, match="boom"):
        await BatchResolver(client=client).submit_to_gemini_sync(
            [ToolCallContext(tool_name="run", arguments={})]
        )


async def test_submit_background_async_create_sets_webhook_and_counts() -> None:
    client = MagicMock()
    client.interactions.create = AsyncMock(return_value=SimpleNamespace(id="bg-1"))
    resolver = BatchResolver(client=client, webhook_port=9999)
    task_id = await resolver.submit_to_gemini_background(
        ToolCallContext(tool_name="run", arguments={}), [], []
    )
    assert task_id == "bg-1"
    kwargs = client.interactions.create.call_args.kwargs
    assert kwargs["background"] is True
    assert kwargs["webhook_config"]["uris"] == [
        "http://localhost:9999/webhook/analysis_complete"
    ]
    assert resolver.background_tasks_submitted == 1


async def test_submit_background_sync_create_in_executor() -> None:
    client = MagicMock()
    client.interactions.create = MagicMock(return_value=SimpleNamespace(id="sync-bg"))
    resolver = BatchResolver(client=client)
    task_id = await resolver.submit_to_gemini_background(
        ToolCallContext(tool_name="run", arguments={}), [], []
    )
    assert task_id == "sync-bg"
    client.interactions.create.assert_called_once()


@pytest.mark.parametrize("error", _RATE_ERRORS)
async def test_submit_background_wraps_rate_limit_errors(error: str) -> None:
    client = MagicMock()
    client.interactions.create = AsyncMock(side_effect=RuntimeError(error))
    with pytest.raises(APIRateLimitException):
        await BatchResolver(client=client).submit_to_gemini_background(
            ToolCallContext(tool_name="run", arguments={}), [], []
        )

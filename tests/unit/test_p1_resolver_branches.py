"""P1 coverage gaps: resolver token bucket, context hygiene, verdict parsing, lifecycle."""

from __future__ import annotations

import asyncio
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

import blackwall
from blackwall.exceptions import APIRateLimitException
from blackwall.models import ToolCallContext, Verdict, VerdictDecision
from blackwall.resolver import (
    BatchResolver,
    ContextHygiene,
    TokenBucketRateLimiter,
    create_resolver,
)

CUSTOM_PATTERNS = [
    ("password", r"(password\s*=\s*)([^\s]+)", "[[PASSWORD]]"),
    ("bearer_token", r"(Bearer\s+)([A-Za-z0-9._-]+)", "[[BEARER_TOKEN]]"),
    ("host", r"\b(internal\.local)\b", "[[HOST]]"),
]


def _resolver() -> BatchResolver:
    return BatchResolver(client=MagicMock(), aba=MagicMock())


@pytest.mark.parametrize(
    ("amounts", "expected"),
    [
        ([1.0, 1.0, 1.0], [True, True, False]),
        ([2.5], [False]),
        ([0.0], [True]),
    ],
)
async def test_token_bucket_consumes_until_exhausted(
    amounts: list[float], expected: list[bool]
) -> None:
    limiter = TokenBucketRateLimiter(capacity=2.0, refill_rate=0.0)
    assert [await limiter.consume(amount) for amount in amounts] == expected


async def test_token_bucket_refills_over_time() -> None:
    limiter = TokenBucketRateLimiter(capacity=1.0, refill_rate=1.0)
    assert await limiter.consume(1.0) is True
    limiter.last_refill -= 1.0
    assert await limiter.consume(1.0) is True


class TestProductionContextHygiene:
    def test_custom_patterns_preserve_prefixes_and_use_direct_substitution(self) -> None:
        hygiene = ContextHygiene(patterns=CUSTOM_PATTERNS)
        sanitized = hygiene.sanitize_string(
            "password=hunter2 Bearer abc123 internal.local"
        )
        assert "hunter2" not in sanitized
        assert "abc123" not in sanitized
        assert "internal.local" not in sanitized
        assert "password=" in sanitized
        assert "Bearer " in sanitized
        assert "[[PASSWORD]]" in sanitized
        assert "[[BEARER_TOKEN]]" in sanitized
        assert "[[HOST]]" in sanitized

    def test_sanitize_value_recurses_through_dicts_and_lists(self) -> None:
        hygiene = ContextHygiene(patterns=CUSTOM_PATTERNS)
        value = {
            "cmd": "password=s3cret",
            "nested": ["Bearer token123", 7, None],
            "safe": "ok",
        }
        result = hygiene.sanitize_value(value)
        assert result["cmd"] == "password=[[PASSWORD]]"
        assert result["nested"][0] == "Bearer [[BEARER_TOKEN]]"
        assert result["nested"][1:] == [7, None]
        assert result["safe"] == "ok"

    def test_sanitize_context_preserves_tool_name_and_clears_empty_metadata(self) -> None:
        hygiene = ContextHygiene(patterns=CUSTOM_PATTERNS)
        context = ToolCallContext(
            tool_name="run_command",
            arguments={"arg": "password=s3cret"},
            metadata=None,
        )
        result = hygiene.sanitize_context(context)
        assert result.tool_name == "run_command"
        assert result.arguments["arg"] == "password=[[PASSWORD]]"
        assert result.metadata is None

    def test_rust_failure_falls_back_to_python(self) -> None:
        class _FailingSanitizer:
            def __init__(self, _patterns: object) -> None:
                pass

            def sanitize_string(self, _text: str, _preserve: bool) -> str:
                raise RuntimeError("native unavailable")

        with patch.object(blackwall, "_core_rs", SimpleNamespace(ContextSanitizer=_FailingSanitizer)):
            hygiene = ContextHygiene()
            result = hygiene.sanitize_string("password=s3cret")
        assert "s3cret" not in result
        assert "[[PASSWORD]]" in result

    def test_missing_native_extension_uses_python_patterns(self) -> None:
        with patch.object(blackwall, "_core_rs", None):
            hygiene = ContextHygiene()
        assert "s3cret" not in hygiene.sanitize_string("password=s3cret")


class TestVerdictParsing:
    @pytest.mark.parametrize(
        ("output", "size", "expected_decisions"),
        [
            ([], 0, []),
            ([{"decision": "ALLOW", "reasoning": "ok", "confidence_score": 0.9}], 1, ["ALLOW"]),
            ({"verdicts": [{"decision": "BLOCK"}]}, 1, ["BLOCK"]),
            ('```json\n[{"decision": "QUARANTINE"}]\n```', 1, ["QUARANTINE"]),
            ([Verdict(decision=VerdictDecision.ALLOW, reasoning="x", confidence_score=1.0)], 1, ["ALLOW"]),
        ],
    )
    def test_valid_payloads(
        self, output: object, size: int, expected_decisions: list[str]
    ) -> None:
        verdicts = _resolver()._parse_verdicts(output, size)
        assert [v.decision.value for v in verdicts] == expected_decisions

    @pytest.mark.parametrize(
        ("output", "size"),
        [
            ("not json", 2),
            ({"unexpected": "shape"}, 2),
            ([{"decision": "ALLOW"}], 2),
            (["unsupported"], 1),
            ([{"decision": "NOT_A_DECISION"}], 1),
            (None, 1),
        ],
    )
    def test_malformed_payloads_fail_closed(self, output: object, size: int) -> None:
        verdicts = _resolver()._parse_verdicts(output, size)
        assert len(verdicts) == size
        assert all(v.decision is VerdictDecision.QUARANTINE for v in verdicts)
        assert all(v.confidence_score == 1.0 for v in verdicts)


class TestResolverLifecycle:
    @pytest.mark.asyncio
    async def test_rate_limit_token_exhaustion_raises_and_counts(self) -> None:
        resolver = _resolver()
        resolver.rate_limiter = SimpleNamespace(consume=lambda _amount: asyncio.sleep(0, result=False))
        with pytest.raises(APIRateLimitException):
            await resolver._acquire_rate_limit_token()
        assert resolver.rate_limit_hits == 1

    @pytest.mark.asyncio
    async def test_rate_limit_token_available(self) -> None:
        resolver = _resolver()
        resolver.rate_limiter = SimpleNamespace(consume=lambda _amount: asyncio.sleep(0, result=True))
        await resolver._acquire_rate_limit_token()
        assert resolver.rate_limit_hits == 0

    @pytest.mark.parametrize(
        ("batches", "callbacks", "latency", "hits", "cache", "expected"),
        [
            (0, 0, 0.0, 0, 0, (0.0, 0.0, 0.0)),
            (4, 12, 400.0, 2, 1, (3.0, 100.0, 0.25)),
        ],
    )
    def test_metrics_averages(
        self,
        batches: int,
        callbacks: int,
        latency: float,
        hits: int,
        cache: int,
        expected: tuple[float, float, float],
    ) -> None:
        resolver = _resolver()
        resolver.total_batches = batches
        resolver.total_callbacks = callbacks
        resolver.total_latency_ms = latency
        resolver.rate_limit_hits = hits
        resolver.cache_hits = cache
        metrics = resolver.get_metrics()
        assert (
            metrics.average_batch_size,
            metrics.average_latency_ms,
            metrics.cache_hit_rate,
        ) == expected
        assert metrics.rate_limit_hits == hits

    def test_tracking_counters(self) -> None:
        resolver = _resolver()
        resolver.track_background_submission()
        resolver.track_webhook_callback(12.5)
        assert resolver.background_tasks_submitted == 1
        assert resolver.webhook_callbacks_received == 1
        assert resolver.total_webhook_latency_ms == 12.5

    def test_schedule_task_without_loop_closes_coroutine(self) -> None:
        async def _noop() -> None:
            return None

        coro = _noop()
        try:
            _resolver()._schedule_task(coro)
            assert coro.cr_frame is None
        finally:
            coro.close()

    @pytest.mark.asyncio
    async def test_scheduled_task_is_flushed(self) -> None:
        resolver = _resolver()

        async def _noop() -> None:
            return None

        resolver._schedule_task(_noop())
        await resolver.flush_background_tasks()
        assert resolver._background_tasks == set()
        await resolver.close()

    @pytest.mark.parametrize(
        ("env", "expected_type"),
        [
            ({"BLACKWALL_RESOLVER_MODE": "sync"}, "sync"),
            ({"BLACKWALL_TIER": "free"}, "sync"),
            ({}, "batch"),
        ],
    )
    def test_create_resolver_selects_mode(
        self, env: dict[str, str], expected_type: str
    ) -> None:
        with (
            patch.dict("os.environ", env, clear=True),
            patch("blackwall.sync_resolver.SyncResolver") as sync_cls,
        ):
            result = create_resolver(MagicMock())
        if expected_type == "sync":
            sync_cls.assert_called_once()
        else:
            assert isinstance(result, BatchResolver)
            sync_cls.assert_not_called()

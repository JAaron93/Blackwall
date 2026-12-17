"""Remaining P1 branch coverage for the Tier-1 Jev / Tier-2 escalation seams."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from blackwall.models import ToolCallContext
from blackwall.policy import semantic as semantic_module
from blackwall.policy.semantic import (
    JEV_DEFAULT_MODEL,
    JevTriageBackend,
    JevUnavailableError,
    SemanticGatingEngine,
    SemanticTriageResult,
)


def _context(**arguments: Any) -> ToolCallContext:
    return ToolCallContext(tool_name="run_command", arguments=arguments)


def _backend(**kwargs: Any) -> JevTriageBackend:
    return JevTriageBackend(api_key="BW_SYNTHETIC_TEST_KEY", **kwargs)


@pytest.mark.parametrize("api_key", [None, "", "   "])
def test_jev_backend_requires_api_key(api_key: str | None) -> None:
    with (
        patch.dict("os.environ", {}, clear=True),
        pytest.raises(JevUnavailableError, match="TYPESAFE_API_KEY"),
    ):
        JevTriageBackend(api_key=api_key)


def test_jev_backend_resolves_endpoint_model_and_timeout() -> None:
    backend = _backend(
        base_url="https://example.invalid/root/",
        model="jev-latest",
        timeout=7.5,
    )
    assert backend.endpoint == "https://example.invalid/root/v1/systemone"
    assert backend.model == JEV_DEFAULT_MODEL
    assert backend.timeout == 7.5


def test_build_state_rejects_oversized_field(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(semantic_module, "JEV_MAX_FIELD_CHARS", 4)
    with pytest.raises(JevUnavailableError, match="oversized argument"):
        JevTriageBackend.build_state(_context(arg="12345"))


def test_build_state_rejects_oversized_serialized(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(semantic_module, "JEV_MAX_STATE_BYTES", 10)
    with pytest.raises(JevUnavailableError, match="request limit"):
        JevTriageBackend.build_state(_context(arg="value"))


def test_build_state_returns_sanitized_object() -> None:
    state = JevTriageBackend.build_state(_context(arg="value"))
    assert state == {"tool": {"name": "run_command"}, "arguments": {"arg": "value"}, "metadata": {}}


def test_payloads_use_exact_egress_allowlist() -> None:
    backend = _backend()
    context = _context(arg="value")
    payload = backend._build_payload(context)
    assert set(payload) == {"model", "state", "questions"}
    assert isinstance(payload["state"], str)
    atomic = backend._build_atomic_payload(context)
    assert set(atomic) == {"model", "state", "questions"}
    assert isinstance(atomic["state"], dict)


async def test_post_creates_owned_client_and_sets_auth_header() -> None:
    client = MagicMock()
    client.aclose = AsyncMock()
    client.post = AsyncMock(
        return_value=SimpleNamespace(status_code=200, json=dict, headers={})
    )
    with patch.object(semantic_module.httpx, "AsyncClient", return_value=client) as ctor:
        backend = _backend()
        await backend._post({"model": "m"})
    ctor.assert_called_once_with(timeout=backend.timeout)
    kwargs = client.post.call_args.kwargs
    assert kwargs["headers"]["Authorization"].startswith("Bearer ")
    assert kwargs["json"] == {"model": "m"}
    await backend.aclose()
    client.aclose.assert_awaited_once()


async def test_aclose_leaves_injected_client_open() -> None:
    client = MagicMock()
    backend = _backend(http_client=client)
    await backend.aclose()
    client.aclose.assert_not_called()


@pytest.mark.parametrize(
    ("status", "posts"),
    [(200, 1), (429, 2), (529, 2), (500, 1)],
)
async def test_post_with_one_retry(status: int, posts: int) -> None:
    client = MagicMock()
    client.post = AsyncMock(
        return_value=SimpleNamespace(status_code=status, json=dict, headers={})
    )
    backend = _backend(http_client=client, sleep=AsyncMock())
    await backend._post_with_one_retry({"model": "m"})
    assert client.post.await_count == posts
    if posts == 2:
        backend._sleep.assert_awaited_once_with(semantic_module.JEV_RETRY_DELAY_S)


async def test_triage_success_records_result() -> None:
    data = {
        "answers": {"is_threat": {"noul": 0.31}},
        "usage": {"input_tokens": 5, "output_tokens": 2},
        "model": JEV_DEFAULT_MODEL,
    }
    response = SimpleNamespace(
        status_code=200, json=lambda: data, headers={"x-typesafe-request-id": "r-1"}
    )
    backend = _backend()
    backend._post_with_one_retry = AsyncMock(return_value=response)  # type: ignore[method-assign]
    backend._record_triage = MagicMock()  # type: ignore[method-assign]
    result = await backend.triage(_context(arg="value"))
    assert result.threat_score == 0.31
    assert result.escalate is True
    kwargs = backend._record_triage.call_args.kwargs
    assert kwargs["input_tokens"] == 5
    assert kwargs["request_id"] == "r-1"
    assert kwargs["served_model"] == JEV_DEFAULT_MODEL


@pytest.mark.parametrize(
    ("response", "message"),
    [
        (SimpleNamespace(status_code=503, json=dict, headers={}), "HTTP 503"),
        (SimpleNamespace(status_code=200, json=MagicMock(side_effect=ValueError("bad json")), headers={}), "non-JSON"),
        (SimpleNamespace(status_code=200, json=MagicMock(return_value={"unexpected": True}), headers={}), "malformed"),
    ],
)
async def test_triage_rejects_bad_responses(response: Any, message: str) -> None:
    backend = _backend()
    backend._post_with_one_retry = AsyncMock(return_value=response)  # type: ignore[method-assign]
    with pytest.raises(JevUnavailableError, match=message):
        await backend.triage(_context())


async def test_triage_wraps_transport_failure() -> None:
    backend = _backend()
    backend._post_with_one_retry = AsyncMock(side_effect=OSError("connection refused"))  # type: ignore[method-assign]
    with pytest.raises(JevUnavailableError, match="OSError"):
        await backend.triage(_context())


@pytest.mark.parametrize(
    ("client", "expected"),
    [
        (None, False),
        (SimpleNamespace(), False),
        (SimpleNamespace(models=object()), True),
        (SimpleNamespace(aio=SimpleNamespace(models=object())), True),
    ],
)
def test_tier2_available(client: Any, expected: bool) -> None:
    from blackwall.policy.semantic import GeminiTier2Backend

    assert GeminiTier2Backend(client=client).available is expected


async def test_tier2_escalate_abstains_without_client() -> None:
    from blackwall.policy.semantic import GeminiTier2Backend

    result = GeminiTier2Backend(client=None).escalate(
        _context(), SemanticTriageResult(threat_score=0.2)
    )
    assert await result is None


@pytest.mark.parametrize(
    ("config", "ti_url", "cbm_url"),
    [
        (None, None, None),
        (SimpleNamespace(threatIntel=None, codebaseMemory=None), None, None),
        (
            SimpleNamespace(
                threatIntel=SimpleNamespace(url="https://ti.invalid"),
                codebaseMemory=SimpleNamespace(url="https://cbm.invalid"),
            ),
            "https://ti.invalid",
            "https://cbm.invalid",
        ),
    ],
)
def test_apply_policy_mcp_config(config: Any, ti_url: str | None, cbm_url: str | None) -> None:
    ti = SimpleNamespace(base_url="")
    cbm = SimpleNamespace(base_url="")
    engine = SemanticGatingEngine(threat_intel_client=ti, cbm_client=cbm)
    engine.apply_policy_mcp_config(config)
    assert ti.base_url == (ti_url or "")
    assert cbm.base_url == (cbm_url or "")

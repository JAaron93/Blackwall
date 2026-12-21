"""Remaining P2 branch coverage for the judge-agent factory and local stubs."""

from __future__ import annotations

import sys
from contextlib import ExitStack
from types import ModuleType, SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from pydantic import BaseModel

from blackwall.eval.judge_factory import (
    Agent,
    CapabilitiesConfig,
    LocalAgentConfig,
    create_judge_agent,
    validate_evaluation_tier_contract,
)


class _Rubric(BaseModel):
    score: int


class _Response:
    def __init__(self, text: str) -> None:
        self.text = text


def _genai(generate: Any, *, thinking_error: bool = False) -> ModuleType:
    genai = ModuleType("google.genai")

    class _HttpOptions:
        def __init__(self, timeout: int) -> None:
            self.timeout = timeout

    class _GenerateContentConfig:
        def __init__(self) -> None:
            self.response_mime_type: str | None = None
            self.response_schema: Any = None
            self.thinking_config: Any = None
            self.max_output_tokens: int | None = None

    class _ThinkingConfig:
        def __init__(self, thinking_level: str) -> None:
            if thinking_error:
                raise RuntimeError("unsupported thinking level")
            self.thinking_level = thinking_level

    types_stub = SimpleNamespace(
        HttpOptions=_HttpOptions,
        GenerateContentConfig=_GenerateContentConfig,
        ThinkingConfig=_ThinkingConfig,
    )
    generate_mock = AsyncMock()
    if isinstance(generate, (list, Exception)):
        generate_mock.side_effect = generate
    else:
        generate_mock.return_value = generate
    client = MagicMock()
    client.aio.models.generate_content = generate_mock
    genai.Client = MagicMock(return_value=client)  # type: ignore[attr-defined]
    genai.types = types_stub  # type: ignore[attr-defined]
    return genai


def _genai_patch(genai: Any) -> ExitStack:
    """Patch both sys.modules and the parent package attribute for `from google import genai`."""
    google_pkg = sys.modules.get("google") or ModuleType("google")
    stack = ExitStack()
    stack.enter_context(
        patch.dict(sys.modules, {"google": google_pkg, "google.genai": genai})
    )
    stack.enter_context(patch.object(google_pkg, "genai", genai, create=True))
    return stack


def _config(**overrides: Any) -> LocalAgentConfig:
    payload: dict[str, Any] = {
        "vertex": True,
        "project": "test-project",
        "location": "us-central1",
        "model": "gemini-3.5-flash-lite",
        "response_schema": _Rubric,
        "capabilities": CapabilitiesConfig(),
        "timeout": 5.0,
    }
    payload.update(overrides)
    return LocalAgentConfig(**payload)


@pytest.mark.asyncio
async def test_local_agent_context_manager() -> None:
    agent = Agent(config=_config())
    async with agent as active:
        assert active is agent


@pytest.mark.asyncio
async def test_chat_requires_project(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("GCP_PROJECT", raising=False)
    monkeypatch.delenv("GOOGLE_CLOUD_PROJECT", raising=False)
    with pytest.raises(RuntimeError, match="SDK is not installed"):
        await Agent(config=_config(project=None)).chat("hello")


@pytest.mark.asyncio
async def test_chat_requires_genai_module(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GCP_PROJECT", "test-project")
    with (
        _genai_patch(None),
        pytest.raises(RuntimeError, match="SDK is not installed"),
    ):
        await Agent(config=_config()).chat("hello")


@pytest.mark.asyncio
async def test_chat_builds_request_with_schema_and_options(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("GCP_LOCATION", "GLOBAL")
    genai = _genai(_Response('{"score": 5}'))
    with _genai_patch(genai):
        text = await Agent(
            config=_config(
                thinking_level="HIGH",
                max_output_tokens=1024,
                timeout=3.0,
            )
        ).chat("prompt")

    assert text == '{"score": 5}'
    kwargs = genai.Client.call_args.kwargs  # type: ignore[attr-defined]
    assert kwargs == {
        "vertexai": True,
        "project": "test-project",
        "location": "global",
        "http_options": kwargs["http_options"],
    }
    assert kwargs["http_options"].timeout == 3000
    call_kwargs = genai.Client.return_value.aio.models.generate_content.call_args.kwargs
    assert call_kwargs["model"] == "gemini-3.5-flash-lite"
    assert call_kwargs["contents"] == "prompt"
    assert call_kwargs["config"].response_mime_type == "application/json"
    assert call_kwargs["config"].response_schema is _Rubric
    assert call_kwargs["config"].thinking_config.thinking_level == "HIGH"
    assert call_kwargs["config"].max_output_tokens == 1024


@pytest.mark.asyncio
async def test_chat_ignores_thinking_config_errors(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("GCP_PROJECT", "test-project")
    genai = _genai(_Response("ok"), thinking_error=True)
    with _genai_patch(genai):
        await Agent(config=_config(thinking_level="HIGH")).chat("prompt")
    call_kwargs = genai.Client.return_value.aio.models.generate_content.call_args.kwargs
    assert call_kwargs["config"].thinking_config is None


@pytest.mark.asyncio
async def test_chat_falls_back_on_quota_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("GCP_PROJECT", "test-project")
    genai = _genai([RuntimeError("429 rate limit"), _Response('{"score": 1}')])
    agent = Agent(config=_config(model="gemini-primary"))
    with _genai_patch(genai):
        text = await agent.chat("prompt")
    assert text == '{"score": 1}'
    assert agent.config.model == "gemini-3.5-flash-lite"
    calls = genai.Client.return_value.aio.models.generate_content.call_args_list
    assert [c.kwargs["model"] for c in calls] == [
        "gemini-primary",
        "gemini-3.5-flash-lite",
    ]


@pytest.mark.asyncio
@pytest.mark.parametrize("error", [RuntimeError("boom"), RuntimeError("504 deadline")])
async def test_chat_reraises_non_quota_or_default_model_errors(
    error: RuntimeError, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GCP_PROJECT", "test-project")
    genai = _genai(error)
    with (
        _genai_patch(genai),
        pytest.raises(RuntimeError, match=str(error)),
    ):
        await Agent(config=_config()).chat("prompt")
    assert genai.Client.return_value.aio.models.generate_content.await_count == 1


def test_tier_contract_rejects_missing_project(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GEMINI_TIER", "paid")
    monkeypatch.setenv("BLACKWALL_TIER", "paid")
    monkeypatch.delenv("GCP_PROJECT", raising=False)
    monkeypatch.delenv("GOOGLE_CLOUD_PROJECT", raising=False)
    with pytest.raises(ValueError, match="GCP_PROJECT"):
        validate_evaluation_tier_contract()


def test_create_judge_agent_without_enforce_uses_placeholder_project(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("GCP_PROJECT", raising=False)
    monkeypatch.delenv("GOOGLE_CLOUD_PROJECT", raising=False)
    agent = create_judge_agent("d", _Rubric, enforce_tier=False)
    assert agent.config.project == "blackwall-eval-project"


def test_create_judge_agent_location_and_explicit_overrides(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("GCP_PROJECT", "  proj-env  ")
    monkeypatch.delenv("GCP_LOCATION", raising=False)
    monkeypatch.setenv("GOOGLE_CLOUD_LOCATION", "europe-west1")
    agent = create_judge_agent(
        "d",
        _Rubric,
        enforce_tier=False,
        model="custom-model",
        thinking_level="LOW",
        max_output_tokens=999,
        timeout=7.5,
    )
    assert agent.config.project == "proj-env"
    assert agent.config.location == "europe-west1"
    assert agent.config.model == "custom-model"
    assert agent.config.thinking_level == "LOW"
    assert agent.config.max_output_tokens == 999
    assert agent.config.timeout == 7.5

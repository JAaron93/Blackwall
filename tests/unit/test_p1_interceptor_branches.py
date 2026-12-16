"""Branch coverage for the MCP gateway ``PayloadInterceptor``.

Covers payload shape rejection, null arguments, scalar pass-through, the client
metadata allowlist/denylist, and the ``redact_for_storage`` branches for
non-dict payloads/params and list/string arguments and ``_meta``.
"""

from __future__ import annotations

from typing import Any

import pytest

from blackwall.gateway import interceptor as interceptor_module
from blackwall.gateway.exceptions import MalformedPayloadError
from blackwall.gateway.interceptor import PayloadInterceptor
from blackwall.models import ToolCallContext


class _StubHygiene:
    """Dependency stub: records sanitization without spawning any worker."""

    def sanitize_string(self, text: str) -> str:
        return f"redacted<{text}>"


@pytest.fixture
def interceptor() -> PayloadInterceptor:
    return PayloadInterceptor(hygiene=_StubHygiene())


def _tools_call(params: dict[str, Any], request_id: Any = "req-1") -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": request_id,
        "method": "tools/call",
        "params": params,
    }


# --- intercept payload shapes -------------------------------------------------


def test_intercept_rejects_non_object_payload(interceptor: PayloadInterceptor) -> None:
    with pytest.raises(MalformedPayloadError, match="JSON-RPC request object"):
        interceptor.intercept("[1, 2, 3]")


def test_intercept_null_arguments_become_empty_dict(
    interceptor: PayloadInterceptor,
) -> None:
    context, request_id = interceptor.intercept(
        _tools_call({"name": "noop", "arguments": None})
    )

    assert isinstance(context, ToolCallContext)
    assert context.arguments == {}
    assert request_id == "req-1"


def test_client_meta_allowlist_and_disallowed_overrides(
    interceptor: PayloadInterceptor,
) -> None:
    payload = _tools_call(
        {
            "name": "shell",
            "arguments": {},
            "_meta": {
                "CLIENT_NAME": "BW_SYNTHETIC_CLI",
                "client_version": "1.0",
                "progress_token": "token-1",
                "traceparent": "trace-parent",
                "tracestate": "trace-state",
                "environment_role": "sandbox",
                "agent_id": "spoofed-agent",
                "session_id": "spoofed-session",
                "unlisted_key": "drop-me",
            },
        }
    )

    context, _ = interceptor.intercept(payload)

    assert context.metadata is not None
    assert context.metadata["environment_role"] == "production"
    assert context.metadata["client_meta"] == {
        "CLIENT_NAME": "redacted<BW_SYNTHETIC_CLI>",
        "client_version": "redacted<1.0>",
        "progress_token": "redacted<token-1>",
        "traceparent": "redacted<trace-parent>",
        "tracestate": "redacted<trace-state>",
    }
    for spoofed in ("agent_id", "session_id", "unlisted_key"):
        assert spoofed not in context.metadata["client_meta"]
        assert spoofed not in context.metadata


def test_disallowed_meta_key_is_filtered_even_if_allowlisted(
    interceptor: PayloadInterceptor, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        interceptor_module,
        "ALLOWED_CLIENT_META_KEYS",
        frozenset({"environment_role"}),
    )
    payload = _tools_call(
        {
            "name": "shell",
            "arguments": {},
            "_meta": {"environment_role": "sandbox"},
        }
    )

    context, _ = interceptor.intercept(payload)

    assert context.metadata is not None
    assert context.metadata["client_meta"] == {}
    assert context.metadata["environment_role"] == "production"


# --- _sanitize_value / _parse_json --------------------------------------------


def test_sanitize_value_passes_through_scalars(
    interceptor: PayloadInterceptor,
) -> None:
    for value in (42, 3.14, True, None):
        assert interceptor._sanitize_value(value) == value


def test_sanitize_value_masks_sensitive_keys_and_recurses(
    interceptor: PayloadInterceptor,
) -> None:
    value = {
        "password": "BW_SYNTHETIC_TEST_SECRET",
        "api_key": "BW_SYNTHETIC_TEST_SECRET",
        "AUTH-TOKEN": "BW_SYNTHETIC_TEST_SECRET",
        "nested": ["BW_SYNTHETIC_TEST_SECRET", 7],
    }

    sanitized = interceptor._sanitize_value(value)

    assert sanitized["password"] == "[[PASSWORD]]"
    assert sanitized["api_key"] == "[[API_KEY]]"
    assert sanitized["AUTH-TOKEN"] == "[[API_KEY]]"
    assert sanitized["nested"] == ["redacted<BW_SYNTHETIC_TEST_SECRET>", 7]


def test_parse_json_rejects_malformed_strings(interceptor: PayloadInterceptor) -> None:
    for malformed in ("{ not json", "[1, 2", "{'single': 'quotes'}"):
        with pytest.raises(MalformedPayloadError):
            interceptor._parse_json(malformed)


# --- redact_for_storage -------------------------------------------------------


def test_redact_for_storage_non_object_payload(
    interceptor: PayloadInterceptor,
) -> None:
    assert interceptor.redact_for_storage("[1, 2, 3]") == {"sanitized": "[1, 2, 3]"}


def test_redact_for_storage_non_object_params(
    interceptor: PayloadInterceptor,
) -> None:
    payload = {"jsonrpc": "2.0", "params": ["not-a-dict"]}

    redacted = interceptor.redact_for_storage(payload)

    assert redacted == payload


def test_redact_for_storage_list_arguments(interceptor: PayloadInterceptor) -> None:
    payload = {
        "jsonrpc": "2.0",
        "params": {"arguments": ["password: BW_SYNTHETIC_TEST_SECRET", "plain"]},
    }

    redacted = interceptor.redact_for_storage(payload)

    assert redacted["params"]["arguments"] == [
        "redacted<password: BW_SYNTHETIC_TEST_SECRET>",
        "redacted<plain>",
    ]
    assert payload["params"]["arguments"][0] == "password: BW_SYNTHETIC_TEST_SECRET"


def test_redact_for_storage_string_arguments(interceptor: PayloadInterceptor) -> None:
    payload = {"jsonrpc": "2.0", "params": {"arguments": "password: BW_SYNTHETIC_TEST_SECRET"}}

    redacted = interceptor.redact_for_storage(payload)

    assert redacted["params"]["arguments"] == (
        "redacted<password: BW_SYNTHETIC_TEST_SECRET>"
    )


def test_redact_for_storage_dict_meta(interceptor: PayloadInterceptor) -> None:
    payload = {
        "jsonrpc": "2.0",
        "params": {
            "_meta": {
                "client_name": "BW_SYNTHETIC_CLI",
                "password": "BW_SYNTHETIC_TEST_SECRET",
            }
        },
    }

    redacted = interceptor.redact_for_storage(payload)

    assert redacted["params"]["_meta"] == {
        "client_name": "redacted<BW_SYNTHETIC_CLI>",
        "password": "[[PASSWORD]]",
    }


def test_redact_for_storage_list_meta(interceptor: PayloadInterceptor) -> None:
    payload = {"jsonrpc": "2.0", "params": {"_meta": ["BW_SYNTHETIC_TEST_SECRET", 7]}}

    redacted = interceptor.redact_for_storage(payload)

    assert redacted["params"]["_meta"] == [
        "redacted<BW_SYNTHETIC_TEST_SECRET>",
        7,
    ]


def test_redact_for_storage_string_meta(interceptor: PayloadInterceptor) -> None:
    payload = {"jsonrpc": "2.0", "params": {"_meta": "BW_SYNTHETIC_TEST_SECRET"}}

    redacted = interceptor.redact_for_storage(payload)

    assert redacted["params"]["_meta"] == "redacted<BW_SYNTHETIC_TEST_SECRET>"


def test_redact_for_storage_nested_secrets_in_dict_arguments(
    interceptor: PayloadInterceptor,
) -> None:
    payload = _tools_call(
        {
            "name": "configure",
            "arguments": {
                "access_token": "BW_SYNTHETIC_TEST_SECRET",
                "nested": {"passwd": "BW_SYNTHETIC_TEST_SECRET"},
            },
        }
    )

    redacted = interceptor.redact_for_storage(payload)

    args = redacted["params"]["arguments"]
    assert args["access_token"] == "[[API_KEY]]"
    assert args["nested"]["passwd"] == "[[PASSWORD]]"
    assert payload["params"]["arguments"]["access_token"] == (
        "BW_SYNTHETIC_TEST_SECRET"
    )

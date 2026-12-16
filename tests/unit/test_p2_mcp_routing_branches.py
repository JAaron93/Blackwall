"""P2 coverage gaps: MCP routing allowlists, escape detection, and kwarg mapping."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock

import pytest

from blackwall.mcp.mcp_routing import (
    ARG_INVALID_CHARS,
    DENY_KEYWORDS,
    INVALID_CHARS,
    CodebaseMemoryRouter,
    MCPRoutingViolation,
    ThreatIntelRouter,
    _detect_escape_attempt,
)


@pytest.mark.parametrize(
    ("operation", "kwargs"),
    [
        (f"lookup_{char}", {}) for char in sorted(INVALID_CHARS)
    ]
    + [(f"run_{kw}", {}) for kw in sorted(DENY_KEYWORDS)],
)
def test_escape_attempt_in_operation(operation: str, kwargs: dict[str, Any]) -> None:
    with pytest.raises(MCPRoutingViolation, match=r"ESCAPE_ATTEMPT"):
        _detect_escape_attempt("TestRouter", operation, kwargs)


@pytest.mark.parametrize("char", sorted(ARG_INVALID_CHARS))
def test_escape_attempt_in_argument_value(char: str) -> None:
    with pytest.raises(MCPRoutingViolation, match=r"restricted characters"):
        _detect_escape_attempt("TestRouter", "lookup_domain", {"target": f"abc{char}def"})


@pytest.mark.parametrize("keyword", sorted(DENY_KEYWORDS))
def test_escape_attempt_in_argument_keyword(keyword: str) -> None:
    with pytest.raises(MCPRoutingViolation, match=r"restricted keywords"):
        _detect_escape_attempt("TestRouter", "lookup_domain", {"target": f"prefix{keyword}suffix"})


def test_escape_attempt_message_redacts_argument_value() -> None:
    secret = "BW_SYNTHETIC_TEST_SECRET"
    with pytest.raises(MCPRoutingViolation) as exc:
        _detect_escape_attempt("TestRouter", "lookup_domain", {"target": f"{secret};x"})
    assert secret not in str(exc.value)
    assert exc.value.router == "TestRouter"
    assert exc.value.operation == "lookup_domain"
    assert exc.value.reason


@pytest.mark.parametrize(
    ("kwargs", "expected"),
    [
        ({}, {}),
        ({"function_name": "run_tool"}, {"functionName": "run_tool"}),
        ({"module_name": "blackwall.core"}, {"moduleName": "blackwall.core"}),
        ({"variable_name": "x"}, {"variableName": "x"}),
        ({"source": "src"}, {"variableName": "src"}),
        ({"context": "ctx"}, {"context": "ctx"}),
        ({"sink": "sink"}, {"context": "sink"}),
        ({"target_node": "n1"}, {"targetNode": "n1"}),
        ({"limit": 10}, {"limit": 10}),
    ],
)
def test_map_kwargs_generic(kwargs: dict[str, Any], expected: dict[str, Any]) -> None:
    router = CodebaseMemoryRouter(client=SimpleNamespace())
    assert router._map_kwargs("query_dependency_chain", kwargs) == expected


@pytest.mark.parametrize(
    ("operation", "expected"),
    [
        ("identify_critical_sinks", {"moduleName": "mod"}),
        ("get_blast_radius", {"targetNode": "mod"}),
        ("query_dependency_chain", {"functionName": "mod"}),
        ("trace_data_flow", {"functionName": "mod"}),
    ],
)
def test_map_kwargs_function_name_per_operation(
    operation: str, expected: dict[str, Any]
) -> None:
    router = CodebaseMemoryRouter(client=SimpleNamespace())
    assert router._map_kwargs(operation, {"function_name": "mod"}) == expected


@pytest.mark.asyncio
@pytest.mark.parametrize("operation", sorted(CodebaseMemoryRouter.PERMITTED_OPS))
async def test_codebase_router_delegates_to_camel_case(operation: str) -> None:
    method_name = CodebaseMemoryRouter.CBM_METHOD_MAP[operation]
    client = SimpleNamespace(**{method_name: AsyncMock(return_value="result")})
    router = CodebaseMemoryRouter(client=client)

    result = await router.route(operation, function_name="target")

    assert result == "result"
    expected_kwargs = CodebaseMemoryRouter(client=SimpleNamespace())._map_kwargs(
        operation, {"function_name": "target"}
    )
    getattr(client, method_name).assert_awaited_once_with(**expected_kwargs)


@pytest.mark.asyncio
async def test_codebase_router_blocks_non_permitted_operation() -> None:
    client = SimpleNamespace(queryDependencyChain=AsyncMock())
    router = CodebaseMemoryRouter(client=client)
    with pytest.raises(MCPRoutingViolation, match="not in permitted list"):
        await router.route("delete_file", target="x")
    client.queryDependencyChain.assert_not_awaited()


@pytest.mark.asyncio
async def test_codebase_router_checks_escape_before_allowlist() -> None:
    client = SimpleNamespace(queryDependencyChain=AsyncMock())
    router = CodebaseMemoryRouter(client=client)
    with pytest.raises(MCPRoutingViolation, match="ESCAPE_ATTEMPT"):
        await router.route("query_dependency_chain", target="x; rm -rf /")
    client.queryDependencyChain.assert_not_awaited()


@pytest.mark.parametrize("operation", sorted(CodebaseMemoryRouter.PERMITTED_OPS))
def test_codebase_router_validate_accepts_permitted_ops(operation: str) -> None:
    CodebaseMemoryRouter(client=SimpleNamespace())._validate(operation)


@pytest.mark.asyncio
@pytest.mark.parametrize("operation", sorted(ThreatIntelRouter.PERMITTED_OPS))
async def test_threat_router_delegates_for_async_contexts(operation: str) -> None:
    client = SimpleNamespace(**{operation: AsyncMock(return_value="ti-result")})
    router = ThreatIntelRouter(client=client)

    result = await router.route(
        ThreatIntelRouter.ExecutionContext.ASYNC_ANALYSIS, operation, indicator="x"
    )

    assert result == "ti-result"
    getattr(client, operation).assert_awaited_once_with(indicator="x")


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "context",
    [
        ThreatIntelRouter.ExecutionContext.SYNC_INTERCEPTION,
        "sync_interception",
        "unexpected-context",
        None,
    ],
)
async def test_threat_router_blocks_forbidden_context(context: object) -> None:
    client = SimpleNamespace(lookup_ip=AsyncMock())
    router = ThreatIntelRouter(client=client)
    with pytest.raises(MCPRoutingViolation, match="forbidden"):
        await router.route(context, "lookup_ip", indicator="x")
    client.lookup_ip.assert_not_awaited()


@pytest.mark.asyncio
async def test_threat_router_blocks_non_permitted_operation() -> None:
    client = SimpleNamespace(delete_file=AsyncMock())
    router = ThreatIntelRouter(client=client)
    with pytest.raises(MCPRoutingViolation, match="not permitted"):
        await router.route(
            ThreatIntelRouter.ExecutionContext.BATCH_RESOLUTION,
            "delete_file",
            indicator="x",
        )
    client.delete_file.assert_not_awaited()


@pytest.mark.asyncio
async def test_threat_router_uses_custom_name_in_messages() -> None:
    router = ThreatIntelRouter(client=SimpleNamespace(), router_name="CustomTI")
    with pytest.raises(MCPRoutingViolation, match=r"\[CustomTI\]"):
        await router.route(
            ThreatIntelRouter.ExecutionContext.SYNC_INTERCEPTION,
            "lookup_ip",
            indicator="x",
        )


@pytest.mark.asyncio
async def test_threat_router_detects_escape_before_context_validation() -> None:
    client = SimpleNamespace(lookup_ip=AsyncMock())
    router = ThreatIntelRouter(client=client)
    with pytest.raises(MCPRoutingViolation, match="ESCAPE_ATTEMPT"):
        await router.route(
            ThreatIntelRouter.ExecutionContext.SYNC_INTERCEPTION,
            "lookup_ip",
            indicator="x|evil",
        )
    client.lookup_ip.assert_not_awaited()

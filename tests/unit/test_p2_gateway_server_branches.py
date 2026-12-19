"""Branch-focused unit tests for ``blackwall.gateway.server``.

Every HTTP/stdio surface is exercised by calling handler methods directly with
lightweight fakes. No real sockets, subprocesses, or process-group signals are
used; aiohttp transport objects are replaced at the module boundary.
"""

from __future__ import annotations

import asyncio
import json
from typing import Any, ClassVar
from unittest.mock import AsyncMock, MagicMock

import pytest
from aiohttp import web

import blackwall.gateway.server as server_mod
from blackwall.gateway.exceptions import (
    DuplicateRequestIdError,
    MalformedPayloadError,
    QueueOverflowError,
)
from blackwall.gateway.server import MCPGatewayServer
from blackwall.models import Verdict, VerdictDecision


class _FakeRequest:
    """Minimal request stand-in carrying only what server handlers read."""

    def __init__(
        self,
        payload: Any = None,
        headers: dict[str, str] | None = None,
        json_exc: Exception | None = None,
    ) -> None:
        self.headers = headers or {}
        self._payload = payload
        self._json_exc = json_exc

    async def json(self) -> Any:
        if self._json_exc is not None:
            raise self._json_exc
        return self._payload


class _FakeStreamResponse:
    """Captures SSE writes without preparing a real network response."""

    instances: ClassVar[list[_FakeStreamResponse]] = []

    def __init__(self, *, status: int, headers: dict[str, str]) -> None:
        self.status = status
        self.headers = headers
        self.writes: list[bytes] = []
        self.prepared = False
        type(self).instances.append(self)

    async def prepare(self, request: Any) -> None:
        self.prepared = True

    async def write(self, payload: bytes) -> None:
        self.writes.append(payload)


class _FakeAppRunner:
    def __init__(self, app: web.Application) -> None:
        self.app = app
        self.setup_calls = 0

    async def setup(self) -> None:
        self.setup_calls += 1

    async def cleanup(self) -> None:
        pass


class _FakeTCPSite:
    instances: ClassVar[list[_FakeTCPSite]] = []

    def __init__(self, runner: Any, host: str, port: int) -> None:
        self.runner = runner
        self.host = host
        self.port = port
        self.started = False
        type(self).instances.append(self)

    async def start(self) -> None:
        self.started = True


class _Writer:
    """Stdout stand-in that optionally omits ``drain`` entirely."""

    def __init__(self, *, with_drain: bool = True) -> None:
        self.buffer = bytearray()
        self.drains = 0
        if with_drain:
            self.drain = self._drain

    def write(self, data: bytes) -> None:
        self.buffer.extend(data)

    async def _drain(self) -> None:
        self.drains += 1


class _SyncResolver:
    def __init__(self, verdict: Verdict) -> None:
        self.verdict = verdict
        self.contexts: list[Any] = []

    def evaluate(self, context: Any) -> Verdict:
        self.contexts.append(context)
        return self.verdict


class _Tray:
    def __init__(self) -> None:
        self.published: list[tuple[Verdict, Any]] = []

    def publish_verdict(self, verdict: Verdict, context: Any) -> None:
        self.published.append((verdict, context))


def _verdict(decision: VerdictDecision) -> Verdict:
    return Verdict(decision=decision, reasoning="branch test", confidence_score=0.9)


def _tool_call(req_id: Any = "tc-1", name: str = "read_file") -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "method": "tools/call",
        "params": {"name": name, "arguments": {"path": "/tmp/example"}},
    }


def _feed(reader: asyncio.StreamReader, *lines: str | bytes) -> None:
    for line in lines:
        data = line if isinstance(line, bytes) else line.encode("utf-8")
        reader.feed_data(data)
    reader.feed_eof()


class TestLoopbackAndSecurityMiddleware:
    @pytest.mark.parametrize(
        ("host", "expected"),
        [
            ("127.0.0.1", True),
            ("127.42.7.9", True),
            ("localhost", True),
            ("::1", True),
            ("[::1]", True),
            ("0.0.0.0", False),
            ("gateway.example.com", False),
        ],
    )
    def test_is_loopback_host_covers_127_prefix(self, host: str, expected: bool) -> None:
        assert MCPGatewayServer._is_loopback_host(host) is expected

    @pytest.mark.asyncio
    async def test_middleware_without_host_or_origin_delegates(self) -> None:
        server = MCPGatewayServer()

        async def handler(request: Any) -> web.Response:
            return web.Response(text="delegated")

        resp = await server._security_middleware(_FakeRequest(), handler)
        assert resp.status == 200
        assert resp.text == "delegated"

    @pytest.mark.asyncio
    async def test_malformed_host_header_falls_back_and_is_rejected(self) -> None:
        server = MCPGatewayServer()

        async def handler(request: Any) -> web.Response:
            return web.Response(text="must not be called")

        resp = await server._security_middleware(
            _FakeRequest(headers={"Host": "[bad"}), handler
        )
        assert resp.status == 403
        assert "[bad" in resp.text

    @pytest.mark.parametrize(
        ("origin", "should_pass"),
        [
            ("http://127.0.0.1:9999", True),
            ("http://localhost:3000", True),
            ("https://evil.example.com", False),
        ],
    )
    @pytest.mark.asyncio
    async def test_origin_validation_allows_loopback_and_rejects_external(
        self, origin: str, should_pass: bool
    ) -> None:
        server = MCPGatewayServer()

        async def handler(request: Any) -> web.Response:
            return web.Response(text="passed")

        resp = await server._security_middleware(
            _FakeRequest(headers={"Host": "127.0.0.1:9229", "Origin": origin}),
            handler,
        )
        assert resp.status == (200 if should_pass else 403)
        assert (resp.text == "passed") is should_pass


class TestPostMcpBranches:
    @pytest.mark.asyncio
    async def test_unparseable_json_body_returns_parse_error(self) -> None:
        server = MCPGatewayServer()
        resp = await server._handle_post_mcp(
            _FakeRequest(json_exc=ValueError("bad body"))
        )
        payload = json.loads(resp.text)
        assert resp.status == 200
        assert payload["error"]["code"] == -32700
        assert "bad body" in payload["error"]["message"]
        assert payload["id"] is None

    @pytest.mark.asyncio
    async def test_notification_post_returns_204_no_content(self) -> None:
        server = MCPGatewayServer()
        notification = {
            "jsonrpc": "2.0",
            "method": "notifications/started",
            "params": {},
        }
        resp = await server._handle_post_mcp(_FakeRequest(payload=notification))
        assert resp.status == 204
        assert resp.body in (None, b"")


class TestSseSessionBranches:
    @pytest.mark.asyncio
    async def test_timeout_emits_ping_then_breaks_on_shutdown(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _FakeStreamResponse.instances.clear()
        server = MCPGatewayServer()
        calls = 0

        async def fake_wait_for(awaitable: Any, timeout: float) -> Any:
            nonlocal calls
            calls += 1
            awaitable.close()
            if calls == 1:
                raise TimeoutError()
            server._shutdown_event.set()
            return ""

        monkeypatch.setattr(server_mod.asyncio, "wait_for", fake_wait_for)
        monkeypatch.setattr(server_mod.web, "StreamResponse", _FakeStreamResponse)

        resp = await server._handle_get_mcp(_FakeRequest())
        assert calls == 2
        assert resp.prepared is True
        assert b": ping\n\n" in resp.writes
        assert server.active_sse_sessions == 0

    @pytest.mark.asyncio
    async def test_cancelled_error_is_swallowed_and_session_removed(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _FakeStreamResponse.instances.clear()
        server = MCPGatewayServer()

        async def fake_wait_for(awaitable: Any, timeout: float) -> Any:
            awaitable.close()
            raise asyncio.CancelledError()

        monkeypatch.setattr(server_mod.asyncio, "wait_for", fake_wait_for)
        monkeypatch.setattr(server_mod.web, "StreamResponse", _FakeStreamResponse)

        resp = await server._handle_get_mcp(_FakeRequest())
        assert len(resp.writes) == 1
        assert resp.writes[0].startswith(b": connected session=")
        assert server.active_sse_sessions == 0

    @pytest.mark.asyncio
    async def test_preexisting_shutdown_skips_stream_loop(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _FakeStreamResponse.instances.clear()
        server = MCPGatewayServer()
        server._shutdown_event.set()
        monkeypatch.setattr(server_mod.web, "StreamResponse", _FakeStreamResponse)

        async def forbidden_wait_for(awaitable: Any, timeout: float) -> Any:
            pytest.fail("wait_for must not be called after shutdown")

        monkeypatch.setattr(server_mod.asyncio, "wait_for", forbidden_wait_for)

        resp = await server._handle_get_mcp(_FakeRequest())
        assert len(resp.writes) == 1
        assert server.active_sse_sessions == 0

    @pytest.mark.asyncio
    async def test_broadcast_skips_queues_that_reject_put_nowait(self) -> None:
        server = MCPGatewayServer()
        good: asyncio.Queue[str] = asyncio.Queue()
        full = MagicMock()
        full.put_nowait.side_effect = RuntimeError("queue full")
        server._sse_sessions = {"good": good, "full": full}

        delivered = await server.broadcast_sse("alert", {"rule": "guard"})
        assert delivered == 1
        assert good.get_nowait() == 'event: alert\ndata: {"rule": "guard"}\n\n'


class TestProcessMessageErrors:
    @pytest.mark.parametrize(
        "raw", ["{not json", "not json at all", "[1, 2", ""]
    )
    @pytest.mark.asyncio
    async def test_unparseable_string_is_parse_error(self, raw: str) -> None:
        server = MCPGatewayServer()
        resp = await server.process_message(raw)
        assert resp["error"]["code"] == -32700
        assert resp["id"] is None

    @pytest.mark.parametrize(
        ("message", "expected_id"),
        [
            ([1, 2, 3], None),
            ("null", None),
            (42, None),
            ({}, None),
            ({"jsonrpc": "1.0", "id": "abc", "method": "ping"}, "abc"),
            ({"id": 9, "method": "ping"}, 9),
        ],
    )
    @pytest.mark.asyncio
    async def test_invalid_request_preserves_any_id(
        self, message: Any, expected_id: Any
    ) -> None:
        server = MCPGatewayServer()
        resp = await server.process_message(message)
        assert resp["error"]["code"] == -32600
        assert resp["id"] == expected_id

    @pytest.mark.asyncio
    async def test_unknown_method_is_method_not_found(self) -> None:
        server = MCPGatewayServer()
        resp = await server.process_message(
            {"jsonrpc": "2.0", "id": "u-1", "method": "does/not/exist"}
        )
        assert resp["error"]["code"] == -32601
        assert "does/not/exist" in resp["error"]["message"]
        assert resp["id"] == "u-1"


class TestPassthroughBranches:
    @pytest.mark.parametrize(
        ("params", "expected"),
        [
            ({"requestId": "req-9"}, "req-9"),
            ({"id": "req-10"}, "req-10"),
            ({}, None),
        ],
    )
    @pytest.mark.asyncio
    async def test_cancellation_notification_cancel_id_handling(
        self,
        monkeypatch: pytest.MonkeyPatch,
        params: dict[str, Any],
        expected: str | None,
    ) -> None:
        server = MCPGatewayServer()
        cancel = MagicMock()
        monkeypatch.setattr(server.flow_controller, "cancel_request", cancel)

        message = {
            "jsonrpc": "2.0",
            "method": "notifications/cancelled",
            "params": params,
        }
        resp = await server.process_message(message)
        assert resp == {}
        if expected is None:
            cancel.assert_not_called()
        else:
            cancel.assert_called_once_with(expected)

    @pytest.mark.parametrize("is_async", [False, True])
    @pytest.mark.asyncio
    async def test_downstream_notification_error_is_suppressed(
        self, is_async: bool
    ) -> None:
        calls: list[dict[str, Any]] = []

        if is_async:

            async def handler(payload: dict[str, Any]) -> dict[str, Any]:
                calls.append(payload)
                raise RuntimeError("async notification failure")

        else:

            def handler(payload: dict[str, Any]) -> dict[str, Any]:
                calls.append(payload)
                raise RuntimeError("sync notification failure")

        server = MCPGatewayServer(downstream_handler=handler)
        message = {
            "jsonrpc": "2.0",
            "method": "notifications/progress",
            "params": {},
        }
        resp = await server.process_message(message)
        assert resp == {}
        assert calls == [message]

    @pytest.mark.parametrize("is_async", [False, True])
    @pytest.mark.asyncio
    async def test_downstream_notification_returns_no_response(
        self, is_async: bool
    ) -> None:
        calls: list[dict[str, Any]] = []

        if is_async:

            async def handler(payload: dict[str, Any]) -> dict[str, Any]:
                calls.append(payload)
                return {"jsonrpc": "2.0", "result": "must be ignored"}

        else:

            def handler(payload: dict[str, Any]) -> dict[str, Any]:
                calls.append(payload)
                return {"jsonrpc": "2.0", "result": "must be ignored"}

        server = MCPGatewayServer(downstream_handler=handler)
        message = {
            "jsonrpc": "2.0",
            "method": "notifications/started",
            "params": {},
        }
        resp = await server.process_message(message)
        assert resp == {}
        assert calls == [message]

    @pytest.mark.parametrize("is_async", [False, True])
    @pytest.mark.asyncio
    async def test_downstream_passthrough_response_is_returned(
        self, is_async: bool
    ) -> None:
        expected = {"jsonrpc": "2.0", "id": "a-1", "result": {"tools": []}}

        if is_async:

            async def handler(payload: dict[str, Any]) -> dict[str, Any]:
                return expected

        else:

            def handler(payload: dict[str, Any]) -> dict[str, Any]:
                return expected

        server = MCPGatewayServer(downstream_handler=handler)
        resp = await server.process_message(
            {"jsonrpc": "2.0", "id": "a-1", "method": "tools/list"}
        )
        assert resp is expected

    @pytest.mark.asyncio
    async def test_downstream_passthrough_error_becomes_internal_error(self) -> None:
        async def handler(payload: dict[str, Any]) -> dict[str, Any]:
            raise RuntimeError("downstream refused")

        server = MCPGatewayServer(downstream_handler=handler)
        resp = await server.process_message(
            {"jsonrpc": "2.0", "id": "p-1", "method": "tools/list"}
        )
        assert resp["error"]["code"] == -32603
        assert "tools/list" in resp["error"]["message"]

    @pytest.mark.parametrize(
        ("method", "expected"),
        [
            ("tools/list", {"tools": []}),
            ("ping", {}),
            ("prompts/list", {}),
            ("resources/list", {}),
            ("resources/templates/list", {}),
        ],
    )
    @pytest.mark.asyncio
    async def test_standalone_passthrough_defaults(
        self, method: str, expected: dict[str, Any]
    ) -> None:
        server = MCPGatewayServer()
        resp = await server.process_message(
            {"jsonrpc": "2.0", "id": "s-1", "method": method}
        )
        assert resp["id"] == "s-1"
        assert resp["result"] == expected

    @pytest.mark.asyncio
    async def test_initialize_standalone_default(self) -> None:
        server = MCPGatewayServer()
        resp = await server.process_message(
            {"jsonrpc": "2.0", "id": "init-1", "method": "initialize", "params": {}}
        )
        result = resp["result"]
        assert result["protocolVersion"] == server.PROTOCOL_VERSION
        assert result["capabilities"] == {"tools": {"listChanged": False}}
        assert result["serverInfo"] == {
            "name": server.SERVER_NAME,
            "version": server.SERVER_VERSION,
        }

    @pytest.mark.asyncio
    async def test_notification_without_downstream_returns_empty(self) -> None:
        server = MCPGatewayServer()
        resp = await server.process_message(
            {"jsonrpc": "2.0", "method": "notifications/initialized"}
        )
        assert resp == {}


class TestToolCallBranches:
    @pytest.mark.asyncio
    async def test_malformed_payload_returns_invalid_params(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        server = MCPGatewayServer()
        monkeypatch.setattr(
            server.interceptor,
            "intercept",
            MagicMock(side_effect=MalformedPayloadError("bad shape")),
        )
        resp = await server.process_message(_tool_call())
        assert resp["error"]["code"] == -32602
        assert "Invalid params" in resp["error"]["message"]
        assert "bad shape" in resp["error"]["message"]

    @pytest.mark.asyncio
    async def test_queue_overflow_returns_server_error(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        server = MCPGatewayServer()
        monkeypatch.setattr(
            server.flow_controller,
            "hold_request",
            AsyncMock(side_effect=QueueOverflowError("queue saturated")),
        )
        resp = await server.process_message(_tool_call())
        assert resp["error"]["code"] == -32000
        assert "queue saturated" in resp["error"]["message"]

    @pytest.mark.asyncio
    async def test_duplicate_request_id_returns_invalid_request(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        server = MCPGatewayServer()
        monkeypatch.setattr(
            server.flow_controller,
            "hold_request",
            AsyncMock(side_effect=DuplicateRequestIdError("duplicate id")),
        )
        resp = await server.process_message(_tool_call())
        assert resp["error"]["code"] == -32600
        assert "duplicate id" in resp["error"]["message"]

    @pytest.mark.asyncio
    async def test_sync_resolver_without_downstream_is_fail_closed(self) -> None:
        server = MCPGatewayServer(resolver=_SyncResolver(_verdict(VerdictDecision.ALLOW)))
        resp = await server.process_message(_tool_call())
        assert resp["error"]["code"] == -32603
        assert "no downstream server is configured" in resp["error"]["message"]

    @pytest.mark.asyncio
    async def test_sync_downstream_response_is_returned_unchanged(self) -> None:
        def downstream(payload: dict[str, Any]) -> dict[str, Any]:
            return {"jsonrpc": "2.0", "id": payload["id"], "result": {"ok": True}}

        server = MCPGatewayServer(
            resolver=_SyncResolver(_verdict(VerdictDecision.ALLOW)),
            downstream_handler=downstream,
        )
        resp = await server.process_message(_tool_call())
        assert resp["result"] == {"ok": True}

    @pytest.mark.asyncio
    async def test_downstream_execution_error_is_synthesized(self) -> None:
        def downstream(payload: dict[str, Any]) -> dict[str, Any]:
            raise RuntimeError("tool crashed")

        server = MCPGatewayServer(
            resolver=_SyncResolver(_verdict(VerdictDecision.ALLOW)),
            downstream_handler=downstream,
        )
        resp = await server.process_message(_tool_call())
        assert resp["error"]["code"] == -32603
        assert resp["error"]["message"] == "Downstream tool execution failed"

    @pytest.mark.asyncio
    async def test_resolver_evaluation_error_is_synthesized(self) -> None:
        class ExplodingResolver:
            def evaluate(self, context: Any) -> Verdict:
                raise RuntimeError("resolver exploded")

        server = MCPGatewayServer(resolver=ExplodingResolver())
        resp = await server.process_message(_tool_call())
        assert resp["error"]["code"] == -32603
        assert resp["error"]["message"] == "Blackwall Firewall: Internal evaluation error"

    @pytest.mark.parametrize(
        ("decision", "code"),
        [
            (VerdictDecision.BLOCK, -32603),
            (VerdictDecision.QUARANTINE, -32001),
        ],
    )
    @pytest.mark.asyncio
    async def test_blocking_verdict_publishes_to_tray(
        self, decision: VerdictDecision, code: int
    ) -> None:
        tray = _Tray()
        verdict = _verdict(decision)
        server = MCPGatewayServer(
            resolver=_SyncResolver(verdict), tray_bridge=tray
        )
        resp = await server.process_message(_tool_call())
        assert resp["error"]["code"] == code

        if server._tray_tasks:
            await asyncio.gather(*list(server._tray_tasks))
        await asyncio.sleep(0)

        assert len(tray.published) == 1
        published_verdict, context = tray.published[0]
        assert published_verdict.decision == decision
        assert context.tool_name == "read_file"

    @pytest.mark.parametrize(
        ("cancelled", "exception"),
        [
            (True, None),
            (False, RuntimeError("publish failed")),
            (False, None),
        ],
    )
    def test_tray_done_callback_discards_task_without_raising(
        self, cancelled: bool, exception: Exception | None
    ) -> None:
        server = MCPGatewayServer()
        task = MagicMock()
        task.cancelled.return_value = cancelled
        task.exception.return_value = exception
        server._tray_tasks.add(task)

        server._on_tray_publish_done(task)
        assert task not in server._tray_tasks


class TestStdioBranches:
    @pytest.mark.asyncio
    async def test_writer_without_drain_still_receives_response(self) -> None:
        server = MCPGatewayServer()
        reader = asyncio.StreamReader()
        _feed(reader, json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ping"}))
        writer = _Writer(with_drain=False)

        await server.handle_stdio_stream(reader, writer)
        resp = json.loads(writer.buffer.decode("utf-8").strip())
        assert resp["result"] == {}
        assert writer.drains == 0

    @pytest.mark.asyncio
    async def test_processing_exception_is_swallowed(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        server = MCPGatewayServer()
        calls: list[str] = []

        async def exploding(message: str) -> dict[str, Any]:
            calls.append(message)
            raise RuntimeError("processing exploded")

        monkeypatch.setattr(server, "process_message", exploding)
        reader = asyncio.StreamReader()
        _feed(reader, json.dumps({"jsonrpc": "2.0", "id": 2, "method": "ping"}))
        writer = _Writer()

        await server.handle_stdio_stream(reader, writer)
        assert len(calls) == 1
        assert writer.buffer == bytearray()

    @pytest.mark.asyncio
    async def test_blank_lines_are_ignored(self) -> None:
        server = MCPGatewayServer()
        reader = asyncio.StreamReader()
        _feed(
            reader,
            "\n",
            json.dumps({"jsonrpc": "2.0", "id": 3, "method": "ping"}),
        )
        writer = _Writer()

        await server.handle_stdio_stream(reader, writer)
        lines = [line for line in writer.buffer.decode("utf-8").split("\n") if line]
        assert len(lines) == 1
        assert json.loads(lines[0])["id"] == 3

    @pytest.mark.parametrize("line", ["plain text", "{not valid json"])
    @pytest.mark.asyncio
    async def test_non_object_or_broken_json_yields_parse_error(self, line: str) -> None:
        server = MCPGatewayServer()
        reader = asyncio.StreamReader()
        _feed(reader, line)
        writer = _Writer()

        await server.handle_stdio_stream(reader, writer)
        resp = json.loads(writer.buffer.decode("utf-8").strip())
        assert resp["error"]["code"] == -32700
        assert resp["id"] is None

    @pytest.mark.asyncio
    async def test_immediate_eof_skips_task_gather(self) -> None:
        server = MCPGatewayServer()
        reader = asyncio.StreamReader()
        reader.feed_eof()
        writer = _Writer()

        await server.handle_stdio_stream(reader, writer)
        assert writer.buffer == bytearray()


class TestLifecycle:
    @pytest.mark.asyncio
    async def test_health_endpoint_reports_server_identity(self) -> None:
        server = MCPGatewayServer()
        resp = await server._handle_health(_FakeRequest())
        payload = json.loads(resp.text)
        assert resp.status == 200
        assert payload["status"] == "ok"
        assert payload["version"] == server.SERVER_VERSION
        assert payload["protocol_version"] == server.PROTOCOL_VERSION
        assert payload["active_requests"] == 0

    @pytest.mark.asyncio
    async def test_start_http_sets_up_runner_and_site(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _FakeTCPSite.instances.clear()
        monkeypatch.setattr(server_mod.web, "AppRunner", _FakeAppRunner)
        monkeypatch.setattr(server_mod.web, "TCPSite", _FakeTCPSite)
        server = MCPGatewayServer(host="127.0.0.2", port=12345)

        await server.start_http()
        runner = server._runner
        site = server._site
        assert isinstance(runner, _FakeAppRunner)
        assert runner.setup_calls == 1
        assert (site.runner, site.host, site.port) == (runner, "127.0.0.2", 12345)
        assert site.started is True

    @pytest.mark.asyncio
    async def test_stop_closes_sse_and_transport_with_failure_tolerance(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        server = MCPGatewayServer()
        healthy: asyncio.Queue[str] = asyncio.Queue()
        broken = MagicMock()
        broken.put_nowait.side_effect = RuntimeError("queue full")
        server._sse_sessions = {"healthy": healthy, "broken": broken}
        site = server._site = AsyncMock()
        runner = server._runner = AsyncMock()
        cleanup = MagicMock()
        monkeypatch.setattr(server.flow_controller, "cleanup_abandoned", cleanup)

        await server.stop()

        assert server._shutdown_event.is_set()
        assert server.active_sse_sessions == 0
        assert healthy.get_nowait() == ""
        site.stop.assert_awaited_once()
        runner.cleanup.assert_awaited_once()
        cleanup.assert_called_once_with(max_age_seconds=0.0)
        assert server._site is None
        assert server._runner is None

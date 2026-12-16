"""P2 branch coverage for :mod:`blackwall.gateway.upstream`.

Complements ``tests/unit/gateway/test_upstream.py`` (which uses real child
processes and a local aiohttp server) by driving the remaining branches with
in-memory fakes.  No network calls and no child processes are spawned: HTTP
transport and subprocess primitives are mocked at the module boundary.

Covered:
* stdio newline framing (malformed/blank/non-dict/unknown-id lines, pending
  future resolution, reader errors, cancellation, process reaping fallbacks).
* ``send_request`` not-found, notification, stdin-unavailable, timeout and
  wrapped-error paths; ``stop`` pending rejection and SIGKILL fallback.
* HTTP status/payload/error branches, session creation and ownership cleanup.
* UpstreamManager YAML/config validation, discovery edge cases and every
  ``handle_request`` routing arm.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import signal
from types import SimpleNamespace
from typing import Any, Self
from unittest.mock import AsyncMock, MagicMock, patch

import aiohttp
import pytest
import yaml

from blackwall.gateway import upstream as upstream_module
from blackwall.gateway.exceptions import (
    InvalidGatewayConfigError,
    UpstreamProcessError,
    UpstreamServerNotFoundError,
    UpstreamTimeoutError,
)
from blackwall.gateway.upstream import (
    HttpUpstreamServer,
    StdioUpstreamServer,
    UpstreamManager,
)

VALID_CONFIG: dict[str, Any] = {
    "upstream_servers": [{"name": "s", "command": "echo hi"}]
}


# ---------------------------------------------------------------------------
# Fakes
# ---------------------------------------------------------------------------


class _OsShim:
    """Delegate to real ``os`` but override process-group calls."""

    def __init__(self, **overrides: Any) -> None:
        self._overrides = overrides

    def __getattr__(self, name: str) -> Any:
        if name in self._overrides:
            return self._overrides[name]
        return getattr(os, name)


def _fake_process(
    *, pid: int = 424242, stdout: Any = None, stderr: Any = None, returncode: Any = None
) -> MagicMock:
    proc = MagicMock()
    proc.pid = pid
    proc.returncode = returncode
    proc.stdout = stdout
    proc.stderr = stderr
    proc.wait = AsyncMock(return_value=0)
    proc.terminate = MagicMock()
    proc.kill = MagicMock()
    proc.poll = MagicMock(return_value=None)
    return proc


def _stdio_server(**proc_attrs: Any) -> tuple[StdioUpstreamServer, MagicMock]:
    server = StdioUpstreamServer("s", "echo hi")
    proc = _fake_process()
    for key, value in proc_attrs.items():
        setattr(proc, key, value)
    server._proc = proc
    return server, proc


class _FakeStdin:
    def __init__(self, write_exc: Exception | None = None, drain_exc: Exception | None = None) -> None:
        self.writes: list[bytes] = []
        self._write_exc = write_exc
        self._drain_exc = drain_exc

    def write(self, data: bytes) -> None:
        self.writes.append(data)
        if self._write_exc is not None:
            raise self._write_exc

    async def drain(self) -> None:
        if self._drain_exc is not None:
            raise self._drain_exc


def _reader(lines: list[bytes]) -> asyncio.StreamReader:
    reader = asyncio.StreamReader()
    for line in lines:
        reader.feed_data(line)
    reader.feed_eof()
    return reader


class _Response:
    def __init__(
        self,
        status: int = 200,
        data: Any = None,
        text: str = "",
        json_exc: Exception | None = None,
    ) -> None:
        self.status = status
        self._data = data
        self._text = text
        self._json_exc = json_exc

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(self, *exc: object) -> bool:
        return False

    async def text(self) -> str:
        return self._text

    async def json(self) -> Any:
        if self._json_exc is not None:
            raise self._json_exc
        return self._data


class _Session:
    def __init__(
        self,
        response: _Response | None = None,
        post_exc: Exception | None = None,
        closed: bool = False,
    ) -> None:
        self.closed = closed
        self._response = response
        self._post_exc = post_exc
        self.close = AsyncMock()
        self.calls: list[tuple[str, dict[str, Any]]] = []

    def post(self, url: str, **kwargs: Any) -> _Response:
        self.calls.append((url, kwargs))
        if self._post_exc is not None:
            raise self._post_exc
        assert self._response is not None
        return self._response


def _mock_server(
    name: str = "s",
    tools: list[Any] | None = None,
    response: dict[str, Any] | None = None,
    send_exc: Exception | None = None,
) -> MagicMock:
    server = MagicMock()
    server.name = name
    server._tools = list(tools or [])
    server.tools = list(tools or [])
    server.send_request = AsyncMock(
        return_value=response if response is not None else {}
    )
    if send_exc is not None:
        server.send_request.side_effect = send_exc
    server.start = AsyncMock()
    server.stop = AsyncMock()
    return server


def _manager_with_servers(*servers: MagicMock) -> UpstreamManager:
    manager = UpstreamManager(config=VALID_CONFIG)
    manager.servers = list(servers)
    return manager


# ---------------------------------------------------------------------------
# StdioUpstreamServer branches
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("command", ["", "   ", []])
def test_empty_command_rejected(command: Any) -> None:
    with pytest.raises(ValueError, match="command cannot be empty"):
        StdioUpstreamServer("s", command)


def test_list_command_preserved() -> None:
    assert StdioUpstreamServer("s", ["echo", "hi"]).command_args == ["echo", "hi"]


async def test_start_is_idempotent(monkeypatch: pytest.MonkeyPatch) -> None:
    fake = _fake_process()
    create = AsyncMock(return_value=fake)
    monkeypatch.setattr(upstream_module.asyncio, "create_subprocess_exec", create)
    monkeypatch.setattr(
        upstream_module,
        "os",
        _OsShim(getpgid=lambda pid: pid, killpg=lambda pgid, sig: None),
    )
    server = StdioUpstreamServer("s", "echo hi")

    await server.start()
    await server.start()

    create.assert_awaited_once()
    await server.stop()


async def test_start_merges_custom_env(monkeypatch: pytest.MonkeyPatch) -> None:
    create = AsyncMock(return_value=_fake_process())
    monkeypatch.setattr(upstream_module.asyncio, "create_subprocess_exec", create)
    monkeypatch.setattr(
        upstream_module,
        "os",
        _OsShim(getpgid=lambda pid: pid, killpg=lambda pgid, sig: None),
    )
    server = StdioUpstreamServer("s", "echo hi", env={"BW_TEST_FLAG": "yes"})

    await server.start()

    assert create.call_args.kwargs["env"]["BW_TEST_FLAG"] == "yes"
    await server.stop()


async def test_start_spawn_failure_wrapped(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        upstream_module.asyncio,
        "create_subprocess_exec",
        AsyncMock(side_effect=OSError("boom")),
    )
    with pytest.raises(UpstreamProcessError, match="Failed to spawn"):
        await StdioUpstreamServer("s", "echo hi").start()


@pytest.mark.parametrize(
    ("raw",),
    [
        (b"\n",),
        (b"not json\n",),
        (b"[1, 2, 3]\n",),
        (b'{"id": 999, "result": {}}\n',),
        (b'{"result": {}}\n',),
    ],
)
async def test_stdout_loop_skips_unrelated_lines(raw: bytes) -> None:
    server, proc = _stdio_server(stdout=_reader([raw]))
    await server._stdout_loop()
    assert server._pending == {}
    proc.poll.assert_called()


async def test_stdout_loop_resolves_pending_future() -> None:
    server, _ = _stdio_server(
        stdout=_reader([b'{"jsonrpc":"2.0","id":"r1","result":{"ok":true}}\n'])
    )
    future = asyncio.get_running_loop().create_future()
    server._pending["r1"] = future

    await server._stdout_loop()

    assert future.result()["result"]["ok"] is True
    assert "r1" not in server._pending


@pytest.mark.parametrize("has_proc", [True, False])
async def test_stdout_loop_noop_without_stream(has_proc: bool) -> None:
    server = StdioUpstreamServer("s", "echo hi")
    if has_proc:
        server._proc = _fake_process(stdout=None)
    await server._stdout_loop()  # returns without reading


async def test_stdout_loop_read_error_fails_pending() -> None:
    reader = MagicMock()

    async def _bad_readline() -> bytes:
        raise RuntimeError("reader exploded")

    reader.readline = _bad_readline
    server, _ = _stdio_server(stdout=reader)
    future = asyncio.get_running_loop().create_future()
    server._pending["r1"] = future

    await server._stdout_loop()

    with pytest.raises(UpstreamProcessError, match="reader failed"):
        future.result()
    assert server._pending == {}


async def test_stdout_loop_cancellation_breaks_cleanly() -> None:
    reader = MagicMock()

    async def _cancelled_readline() -> bytes:
        raise asyncio.CancelledError()

    reader.readline = _cancelled_readline
    server, _ = _stdio_server(stdout=reader)
    await server._stdout_loop()  # no propagation


async def test_reap_process_via_transport_fallback() -> None:
    subproc = SimpleNamespace(poll=MagicMock(return_value=0))

    class _NoPollProc:
        def __init__(self) -> None:
            self.returncode = None
            self._transport = SimpleNamespace(
                get_extra_info=lambda name: subproc
            )

    server = StdioUpstreamServer("s", "echo hi")
    server._proc = _NoPollProc()
    server._reap_process()
    subproc.poll.assert_called_once()


async def test_reap_process_swallows_poll_error() -> None:
    server, proc = _stdio_server()
    proc.poll.side_effect = OSError("gone")
    server._reap_process()  # no propagation


async def test_stderr_loop_drains_lines(caplog: pytest.LogCaptureFixture) -> None:
    server, _ = _stdio_server(stderr=_reader([b"[upstream] warning\n"]))
    with caplog.at_level(logging.DEBUG):
        await server._stderr_loop()
    assert "[s stderr] [upstream] warning" in caplog.text


async def test_stderr_loop_noop_without_stream() -> None:
    server = StdioUpstreamServer("s", "echo hi")
    await server._stderr_loop()
    server._proc = _fake_process(stderr=None)
    await server._stderr_loop()


async def test_stderr_loop_error_breaks_cleanly() -> None:
    reader = MagicMock()

    async def _bad_readline() -> bytes:
        raise RuntimeError("stderr gone")

    reader.readline = _bad_readline
    server, _ = _stdio_server(stderr=reader)
    await server._stderr_loop()  # no propagation


@pytest.mark.parametrize("returncode", [None, 1])
async def test_send_request_requires_running_process(returncode: Any) -> None:
    server = StdioUpstreamServer("s", "echo hi")
    if returncode is not None:
        server._proc = _fake_process(returncode=returncode)
    with pytest.raises(UpstreamProcessError, match="not running"):
        await server.send_request({"id": 1, "method": "x"})


async def test_send_request_notification_returns_empty() -> None:
    stdin = _FakeStdin()
    server, _ = _stdio_server(stdin=stdin)
    payload = {"jsonrpc": "2.0", "method": "notifications/initialized"}

    assert await server.send_request(payload) == {}
    assert json.loads(stdin.writes[0].decode().strip()) == payload


async def test_send_request_stdin_unavailable_cleans_pending() -> None:
    server, _ = _stdio_server(stdin=None)
    with pytest.raises(UpstreamProcessError, match="stdin unavailable"):
        await server.send_request({"id": "a", "method": "x"})
    assert server._pending == {}


async def test_send_request_wraps_generic_error() -> None:
    stdin = _FakeStdin(drain_exc=RuntimeError("pipe broke"))
    server, _ = _stdio_server(stdin=stdin)
    with pytest.raises(UpstreamProcessError, match="Error communicating"):
        await server.send_request({"id": "b", "method": "x"})
    assert server._pending == {}


async def test_send_request_timeout_cleans_pending() -> None:
    server, _ = _stdio_server(stdin=_FakeStdin())
    with pytest.raises(UpstreamTimeoutError, match="timed out"):
        await server.send_request({"id": "t", "method": "x"}, timeout=0.05)
    assert server._pending == {}


@pytest.mark.parametrize(
    ("returncode", "expected"),
    [("running", True), ("exited", False), ("no_proc", False)],
)
async def test_stdio_is_healthy(returncode: str, expected: bool) -> None:
    server = StdioUpstreamServer("s", "echo hi")
    if returncode == "running":
        server._proc = _fake_process(returncode=None)
    elif returncode == "exited":
        server._proc = _fake_process(returncode=2)
    assert await server.is_healthy() is expected


async def test_stop_rejects_in_flight_requests() -> None:
    server, _ = _stdio_server(returncode=5)
    future = asyncio.get_running_loop().create_future()
    server._pending["inflight"] = future

    await server.stop()

    with pytest.raises(UpstreamProcessError, match="stopped while request"):
        future.result()
    assert server._pending == {}


async def test_stop_sigkill_fallback(monkeypatch: pytest.MonkeyPatch) -> None:
    signals: list[int] = []

    async def _fake_wait_for(awaitable: Any, timeout: float) -> Any:
        if timeout == 1.5:
            await awaitable
            raise TimeoutError()
        return await awaitable

    monkeypatch.setattr(upstream_module.asyncio, "wait_for", _fake_wait_for)
    monkeypatch.setattr(
        upstream_module,
        "os",
        _OsShim(
            getpgid=lambda pid: pid,
            killpg=lambda pgid, sig: signals.append(sig),
        ),
    )
    server, _ = _stdio_server()

    await server.stop()

    assert signal.SIGTERM in signals
    assert signal.SIGKILL in signals


async def test_stop_swallows_os_error(monkeypatch: pytest.MonkeyPatch) -> None:
    def _bad_killpg(pgid: int, sig: int) -> None:
        raise OSError("no such group")

    monkeypatch.setattr(
        upstream_module,
        "os",
        _OsShim(getpgid=lambda pid: pid, killpg=_bad_killpg),
    )
    server, _ = _stdio_server()
    await server.stop()  # no propagation


async def test_stop_uses_terminate_and_kill_without_process_groups(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class _LimitedOs:
        setsid = os.setsid
        environ = os.environ

    monkeypatch.setattr(upstream_module, "os", _LimitedOs())
    server, proc = _stdio_server()
    proc.wait = AsyncMock(side_effect=[TimeoutError(), 0])

    await server.stop()

    proc.terminate.assert_called_once()
    proc.kill.assert_called_once()


async def test_stop_cancels_reader_and_stderr_tasks() -> None:
    server = StdioUpstreamServer("s", "echo hi")
    reader = asyncio.create_task(asyncio.sleep(60))
    stderr = asyncio.create_task(asyncio.sleep(60))
    server._reader_task = reader
    server._stderr_task = stderr

    await server.stop()

    assert server._reader_task is None and server._stderr_task is None
    assert reader.cancelled() and stderr.cancelled()


# ---------------------------------------------------------------------------
# HttpUpstreamServer branches
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("response", "post_exc", "exc_type", "match", "expected"),
    [
        (_Response(status=204), None, None, None, {}),
        (
            _Response(status=500, text="upstream exploded"),
            None,
            UpstreamProcessError,
            "returned status 500",
            None,
        ),
        (
            _Response(status=200, data={"id": 1, "result": "ok"}),
            None,
            None,
            None,
            {"id": 1, "result": "ok"},
        ),
        (
            _Response(status=200, data=["not", "a", "dict"]),
            None,
            UpstreamProcessError,
            "non-dict response",
            None,
        ),
        (
            _Response(status=200, json_exc=json.JSONDecodeError("bad", "doc", 0)),
            None,
            UpstreamProcessError,
            "payload error",
            None,
        ),
        (
            None,
            TimeoutError(),
            UpstreamTimeoutError,
            "timed out",
            None,
        ),
        (
            None,
            aiohttp.ClientError("connection refused"),
            UpstreamProcessError,
            "connection or payload error",
            None,
        ),
    ],
)
async def test_http_send_request_branches(
    response: _Response | None,
    post_exc: Exception | None,
    exc_type: type[Exception] | None,
    match: str | None,
    expected: Any,
) -> None:
    session = _Session(response=response, post_exc=post_exc)
    server = HttpUpstreamServer("h", "http://example.invalid/mcp", session=session)
    payload = {"jsonrpc": "2.0", "id": 1, "method": "x"}

    if exc_type is None:
        assert await server.send_request(payload, timeout=1.0) == expected
    else:
        with pytest.raises(exc_type, match=match):
            await server.send_request(payload, timeout=1.0)
    assert session.calls and session.calls[0][0] == "http://example.invalid/mcp"


async def test_http_send_request_restarts_closed_session() -> None:
    closed = _Session(closed=True)
    replacement = _Session(response=_Response(data={"ok": True}))
    server = HttpUpstreamServer("h", "http://example.invalid/mcp", session=closed)

    with (
        patch.object(upstream_module.aiohttp, "TCPConnector"),
        patch.object(
            upstream_module.aiohttp, "ClientSession", return_value=replacement
        ),
    ):
        assert await server.send_request({"id": 1}) == {"ok": True}


async def test_http_start_creates_pooled_session() -> None:
    fake = _Session()
    with (
        patch.object(upstream_module.aiohttp, "TCPConnector") as connector,
        patch.object(
            upstream_module.aiohttp, "ClientSession", return_value=fake
        ) as session_cls,
    ):
        server = HttpUpstreamServer(
            "h", "http://example.invalid/mcp", headers={"X-Token": "t"}
        )
        await server.start()

    assert connector.call_args.kwargs == {"limit": 100, "limit_per_host": 20}
    assert session_cls.call_args.kwargs["headers"] == {"X-Token": "t"}
    assert server._owns_session is True
    await server.stop()


async def test_http_start_noop_when_session_open() -> None:
    session = _Session()
    server = HttpUpstreamServer("h", "http://example.invalid/mcp", session=session)
    with patch.object(upstream_module.aiohttp, "ClientSession") as session_cls:
        await server.start()
    session_cls.assert_not_called()
    assert server._session is session and server._owns_session is False


@pytest.mark.parametrize(
    ("state", "expected"),
    [("none", False), ("closed", False), ("open", True)],
)
async def test_http_is_healthy(state: str, expected: bool) -> None:
    server = HttpUpstreamServer("h", "http://example.invalid/mcp")
    if state == "open":
        server._session = _Session()
    elif state == "closed":
        server._session = _Session(closed=True)
    assert await server.is_healthy() is expected


async def test_http_stop_closes_only_owned_session() -> None:
    borrowed = _Session()
    server = HttpUpstreamServer("h", "url", session=borrowed)
    await server.stop()
    borrowed.close.assert_not_awaited()
    assert server._session is None

    owned = _Session()
    owned_server = HttpUpstreamServer("h", "url")
    owned_server._session = owned
    owned_server._owns_session = True
    await owned_server.stop()
    owned.close.assert_awaited_once()


# ---------------------------------------------------------------------------
# UpstreamManager config / discovery / routing branches
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "kwargs",
    [
        {},
        {"config_path": "/definitely/not/a/real/gateway.yaml"},
    ],
)
def test_manager_requires_a_config_source(kwargs: dict[str, Any]) -> None:
    with pytest.raises(InvalidGatewayConfigError):
        UpstreamManager(**kwargs)


@pytest.mark.parametrize(
    ("content", "match"),
    [
        ("- a\n- b\n", "must be a YAML dictionary"),
        ("a: [1, 2\n", "Failed to parse gateway YAML"),
    ],
)
def test_load_yaml_config_errors(
    tmp_path: Any, content: str, match: str
) -> None:
    path = tmp_path / "gateway.yaml"
    path.write_text(content)
    with pytest.raises(InvalidGatewayConfigError, match=match):
        UpstreamManager(config_path=str(path))


@pytest.mark.parametrize(
    ("cfg", "match"),
    [
        ({}, "non-empty 'upstream_servers'"),
        ({"upstream_servers": "oops"}, "non-empty 'upstream_servers'"),
        ({"upstream_servers": [42]}, "must be a dictionary"),
        ({"upstream_servers": [{"transport": "stdio"}]}, "missing required 'name'"),
        (
            {"upstream_servers": [{"name": "s", "transport": "stdio"}]},
            "requires a 'command'",
        ),
        (
            {"upstream_servers": [{"name": "s", "transport": "http"}]},
            "requires a 'url'",
        ),
        (
            {"upstream_servers": [{"name": "s", "transport": "grpc"}]},
            "Unsupported transport",
        ),
    ],
)
def test_configure_from_dict_errors(cfg: dict[str, Any], match: str) -> None:
    with pytest.raises(InvalidGatewayConfigError, match=match):
        UpstreamManager(config=cfg)


def test_configure_stdio_and_http_servers() -> None:
    manager = UpstreamManager(
        config={
            "upstream_servers": [
                {
                    "name": "h",
                    "transport": "http",
                    "url": "http://example.invalid/mcp",
                    "headers": {"X-Token": "t"},
                },
                {"name": "s", "command": "echo hi", "env": {"A": "B"}},
            ]
        }
    )
    assert isinstance(manager.servers[0], HttpUpstreamServer)
    assert manager.servers[0].headers == {"X-Token": "t"}
    assert isinstance(manager.servers[1], StdioUpstreamServer)
    assert manager.servers[1].env == {"A": "B"}


async def test_discover_tools_skips_malformed_entries() -> None:
    tools = [{"name": "good"}, "not-a-dict", {"description": "no name"}, 42]
    server = _mock_server(response={"result": {"tools": tools}})
    manager = _manager_with_servers(server)

    await manager.discover_tools()

    assert manager._tool_to_server == {"good": server}
    assert server._tools == tools


async def test_discover_tools_ignores_non_list_and_errors() -> None:
    malformed = _mock_server(response={"result": {"tools": "oops"}})
    failing = _mock_server(send_exc=RuntimeError("discovery failed"))
    manager = _manager_with_servers(malformed, failing)

    await manager.discover_tools()  # neither raises out

    assert manager._tool_to_server == {}


async def test_manager_stop_logs_errors_and_clears_state() -> None:
    good = _mock_server()
    bad = _mock_server()
    bad.stop.side_effect = RuntimeError("stop failed")
    manager = _manager_with_servers(good, bad)
    manager._tool_to_server["stale"] = good

    await manager.stop()

    good.stop.assert_awaited_once()
    bad.stop.assert_awaited_once()
    assert manager.servers == []
    assert manager._tool_to_server == {}


async def test_handle_request_initialize_without_servers() -> None:
    manager = UpstreamManager(config=VALID_CONFIG)
    manager.servers = []

    response = await manager.handle_request(
        {"jsonrpc": "2.0", "id": 1, "method": "initialize"}
    )

    assert response["result"]["protocolVersion"] == "2025-03-26"
    assert response["result"]["serverInfo"]["name"] == "blackwall-gateway"


@pytest.mark.parametrize("method", ["notifications/initialized", "custom/notice"])
async def test_handle_request_notifications_and_missing_id(method: str) -> None:
    first = _mock_server()
    second = _mock_server(send_exc=RuntimeError("ignore me"))
    manager = _manager_with_servers(first, second)
    payload = {"jsonrpc": "2.0", "method": method}

    assert await manager.handle_request(payload) == {}
    first.send_request.assert_awaited_once_with(payload)
    second.send_request.assert_awaited_once_with(payload)


async def test_handle_request_default_passthrough_and_empty_graph() -> None:
    primary = _mock_server(response={"id": 7, "result": "primary"})
    secondary = _mock_server()
    manager = _manager_with_servers(primary, secondary)
    payload = {"jsonrpc": "2.0", "id": 7, "method": "custom/ping", "params": {}}

    assert (await manager.handle_request(payload))["result"] == "primary"
    primary.send_request.assert_awaited_once_with(payload)
    secondary.send_request.assert_not_called()

    empty = _manager_with_servers()
    assert await empty.handle_request(payload) == {
        "jsonrpc": "2.0",
        "id": 7,
        "result": {},
    }


@pytest.mark.parametrize("method", ["tools/list", "tools/call"])
async def test_handle_request_wrap_mode_forwards(method: str) -> None:
    manager = UpstreamManager(wrap_command="echo hi")
    server = _mock_server(response={"id": 1, "result": {"via": "wrap"}})
    manager.servers = [server]
    payload = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": method,
        "params": {"name": "x"},
    }

    assert (await manager.handle_request(payload))["result"] == {"via": "wrap"}
    server.send_request.assert_awaited_once_with(payload)


async def test_handle_request_unknown_tool_raises() -> None:
    manager = _manager_with_servers(_mock_server())
    with pytest.raises(UpstreamServerNotFoundError, match="No upstream server"):
        await manager.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "missing"},
            }
        )


# ---------------------------------------------------------------------------
# Remaining stdio edge branches
# ---------------------------------------------------------------------------


async def test_tools_and_pid_properties() -> None:
    server = StdioUpstreamServer("s", "echo hi")
    assert server.tools == []
    assert server.pid is None
    server._proc = _fake_process(pid=99)
    assert server.pid == 99


async def test_start_installs_poll_shim(monkeypatch: pytest.MonkeyPatch) -> None:
    class _ProcNoPoll:
        def __init__(self) -> None:
            self.pid = 100
            self.returncode = 0  # stop() skips the kill path
            self.stdout = None
            self.stderr = None
            self.wait = AsyncMock(return_value=0)
            self._transport = SimpleNamespace(
                get_extra_info=lambda name: SimpleNamespace(poll=lambda: 7)
            )

    proc = _ProcNoPoll()
    monkeypatch.setattr(
        upstream_module.asyncio,
        "create_subprocess_exec",
        AsyncMock(return_value=proc),
    )
    server = StdioUpstreamServer("s", "echo hi")

    await server.start()

    assert callable(proc.poll)  # type: ignore[attr-defined]
    assert proc.poll() == 7  # type: ignore[attr-defined,operator]
    await server.stop()


async def test_reap_process_transport_poll_error_swallowed() -> None:
    subproc = SimpleNamespace(
        poll=MagicMock(side_effect=OSError("already reaped"))
    )

    class _NoPollProc:
        def __init__(self) -> None:
            self.returncode = None
            self._transport = SimpleNamespace(
                get_extra_info=lambda name: subproc
            )

    server = StdioUpstreamServer("s", "echo hi")
    server._proc = _NoPollProc()
    server._reap_process()  # no propagation


@pytest.mark.parametrize("method_name", ["_stdout_loop", "_stderr_loop"])
async def test_reader_loops_noop_when_stopping(method_name: str) -> None:
    server, _ = _stdio_server(
        stdout=_reader([b'{"id": "x"}\n']),
        stderr=_reader([b"noise\n"]),
    )
    server._stopping = True
    await getattr(server, method_name)()


async def test_stdout_eof_skips_already_done_futures() -> None:
    server, _ = _stdio_server(stdout=_reader([]))
    done = asyncio.get_running_loop().create_future()
    done.set_result({"already": True})
    server._pending["done"] = done

    await server._stdout_loop()

    assert server._pending == {}
    assert done.result() == {"already": True}


async def test_stdout_eof_rejects_pending_futures() -> None:
    server, _ = _stdio_server(stdout=_reader([]))
    pending = asyncio.get_running_loop().create_future()
    server._pending["pending"] = pending

    await server._stdout_loop()

    with pytest.raises(UpstreamProcessError, match="exited abruptly"):
        pending.result()
    assert server._pending == {}


async def test_poll_shim_swallows_transport_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class _ProcNoPoll:
        def __init__(self) -> None:
            self.pid = 101
            self.returncode = 0
            self.stdout = None
            self.stderr = None
            self.wait = AsyncMock(return_value=0)
            bad_subproc = SimpleNamespace(
                poll=MagicMock(side_effect=OSError("gone"))
            )
            self._transport = SimpleNamespace(
                get_extra_info=lambda name: bad_subproc
            )

    proc = _ProcNoPoll()
    monkeypatch.setattr(
        upstream_module.asyncio,
        "create_subprocess_exec",
        AsyncMock(return_value=proc),
    )
    server = StdioUpstreamServer("s", "echo hi")
    await server.start()

    assert proc.poll() == 0  # type: ignore[attr-defined,operator]
    await server.stop()


async def test_stdout_read_error_while_stopping_is_silent() -> None:
    reader = MagicMock()

    async def _bad_readline() -> bytes:
        raise RuntimeError("late error")

    reader.readline = _bad_readline
    server, _ = _stdio_server(stdout=reader)
    server._stopping = True
    future = asyncio.get_running_loop().create_future()
    server._pending["r1"] = future

    await server._stdout_loop()

    assert not future.done()
    assert server._pending == {"r1": future}


async def test_stderr_blank_line_is_skipped() -> None:
    server, _ = _stdio_server(stderr=_reader([b"\n", b"real warning\n"]))
    await server._stderr_loop()  # blank line ignored, no propagation


async def test_send_request_timeout_without_id() -> None:
    stdin = _FakeStdin(drain_exc=TimeoutError())
    server, _ = _stdio_server(stdin=stdin)
    with pytest.raises(UpstreamTimeoutError, match="timed out"):
        await server.send_request({"method": "notifications/x"})


async def test_stop_skips_done_futures() -> None:
    server, _ = _stdio_server(returncode=9)
    done = asyncio.get_running_loop().create_future()
    done.set_result({"ok": True})
    server._pending["done"] = done

    await server.stop()

    assert done.result() == {"ok": True}
    assert server._pending == {}


async def test_stop_sigkill_tolerates_missing_group(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls = {"getpgid": 0}

    def _getpgid(pid: int) -> int:
        calls["getpgid"] += 1
        if calls["getpgid"] > 1:
            raise ProcessLookupError()
        return pid

    async def _fake_wait_for(awaitable: Any, timeout: float) -> Any:
        if timeout == 1.5:
            await awaitable
            raise TimeoutError()
        return await awaitable

    monkeypatch.setattr(upstream_module.asyncio, "wait_for", _fake_wait_for)
    monkeypatch.setattr(
        upstream_module,
        "os",
        _OsShim(getpgid=_getpgid, killpg=lambda pgid, sig: None),
    )
    server, _ = _stdio_server()
    await server.stop()  # ProcessLookupError on second getpgid is swallowed


# ---------------------------------------------------------------------------
# Remaining manager branches
# ---------------------------------------------------------------------------


def test_load_valid_yaml_config(tmp_path: Any) -> None:
    path = tmp_path / "gateway.yaml"
    path.write_text(yaml.safe_dump(VALID_CONFIG))
    manager = UpstreamManager(config_path=str(path))
    assert isinstance(manager.servers[0], StdioUpstreamServer)


async def test_manager_start_success_and_rollback_stop_error() -> None:
    first = _mock_server(response={"result": {"tools": [{"name": "t"}]}})
    second = _mock_server(response={"result": {"tools": []}})
    manager = _manager_with_servers(first, second)

    await manager.start()

    first.start.assert_awaited_once()
    second.start.assert_awaited_once()
    assert manager._tool_to_server == {"t": first}

    first_stop_fail = _mock_server()
    first_stop_fail.stop.side_effect = RuntimeError("stop exploded")
    second_start_fail = _mock_server()
    second_start_fail.start.side_effect = RuntimeError("start exploded")
    rollback = _manager_with_servers(first_stop_fail, second_start_fail)

    with pytest.raises(RuntimeError, match="start exploded"):
        await rollback.start()
    first_stop_fail.stop.assert_awaited_once()
    second_start_fail.stop.assert_not_called()


async def test_handle_request_aggregation_and_routing() -> None:
    first = _mock_server(tools=[{"name": "tool_a"}])
    second = _mock_server(
        tools=[{"name": "tool_b"}],
        response={"id": "call", "result": {"from": "b"}},
    )
    manager = _manager_with_servers(first, second)
    manager._tool_to_server = {"tool_a": first, "tool_b": second}

    listing = await manager.handle_request(
        {"jsonrpc": "2.0", "id": "list", "method": "tools/list"}
    )
    assert listing["result"]["tools"] == [{"name": "tool_a"}, {"name": "tool_b"}]

    with pytest.raises(ValueError, match="Missing 'name'"):
        await manager.handle_request(
            {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {}}
        )

    call = await manager.handle_request(
        {
            "jsonrpc": "2.0",
            "id": "call",
            "method": "tools/call",
            "params": {"name": "tool_b"},
        }
    )
    assert call["result"] == {"from": "b"}

    primary = _mock_server(response={"id": "init", "result": "primary-init"})
    manager.servers = [primary]
    initialized = await manager.handle_request(
        {"jsonrpc": "2.0", "id": "init", "method": "initialize"}
    )
    assert initialized["result"] == "primary-init"

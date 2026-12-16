"""Branch coverage for the async middleware ``ContextHygiene``.

Targets the pure-Python regex worker protocol, ``KillableRegexWorker`` lifecycle,
native sanitizer availability, and the redaction/sanitize fallback paths. All
workers created by the module under test are closed by fixtures/teardowns, so no
spawned child processes leak into the rest of the suite.
"""

from __future__ import annotations

import builtins
import queue
import sys
import types
from collections.abc import Iterator
from typing import Any

import pytest

from blackwall.middleware import context_hygiene as crh
from blackwall.middleware.context_hygiene import ContextHygiene
from blackwall.models import ToolCallContext


class _RecordingQueue:
    """In-process stand-in for a multiprocessing Queue (no child processes)."""

    def __init__(self, items: list[Any] | None = None) -> None:
        self._items = list(items or [])
        self.put_calls: list[Any] = []

    def put(self, item: Any) -> None:
        self.put_calls.append(item)

    def get(self, timeout: float | None = None) -> Any:
        if self._items:
            return self._items.pop(0)
        return None  # worker treats None as the shutdown sentinel

    def get_nowait(self) -> Any:
        return self._items.pop(0)

    def empty(self) -> bool:
        return not self._items


class _FakeQueue:
    """Configurable queue used to drive KillableRegexWorker edge cases."""

    def __init__(
        self,
        *,
        get_results: list[Any] | None = None,
        get_raises: BaseException | None = None,
        empty_results: list[bool] | None = None,
        get_nowait_raises: BaseException | None = None,
        nowait_results: list[Any] | None = None,
    ) -> None:
        self.get_results = list(get_results or [])
        self.get_raises = get_raises
        self.empty_results = list(empty_results or [])
        self.get_nowait_raises = get_nowait_raises
        self.nowait_results = list(nowait_results or [])
        self.nowait_calls = 0
        self.put_calls: list[Any] = []

    def put(self, item: Any) -> None:
        self.put_calls.append(item)

    def get(self, timeout: float | None = None) -> Any:
        if self.get_results:
            return self.get_results.pop(0)
        if self.get_raises is not None:
            raise self.get_raises
        return "READY"

    def get_nowait(self) -> Any:
        self.nowait_calls += 1
        if self.nowait_results:
            return self.nowait_results.pop(0)
        if self.get_nowait_raises is not None:
            raise self.get_nowait_raises
        return "READY"

    def empty(self) -> bool:
        if self.empty_results:
            return self.empty_results.pop(0)
        return True


class _FakeProcess:
    def __init__(
        self,
        *,
        alive_after_terminate: bool = False,
        terminate_error: BaseException | None = None,
    ) -> None:
        self.daemon = False
        self.started = False
        self.terminated = False
        self.joined = False
        self.killed = False
        self.alive_after_terminate = alive_after_terminate
        self.terminate_error = terminate_error
        self.target: Any = None
        self.args: Any = None

    def start(self) -> None:
        self.started = True

    def terminate(self) -> None:
        if self.terminate_error is not None:
            raise self.terminate_error
        self.terminated = True

    def join(self, timeout: float | None = None) -> None:
        self.joined = True

    def kill(self) -> None:
        self.killed = True

    def is_alive(self) -> bool:
        return self.terminated and self.alive_after_terminate


class _FakeContext:
    def __init__(self, queues: list[_FakeQueue], processes: list[_FakeProcess]) -> None:
        self._queues = iter(queues)
        self._processes = iter(processes)

    def Queue(self) -> _FakeQueue:
        return next(self._queues)

    def Process(self, target: Any, args: Any) -> _FakeProcess:
        process = next(self._processes)
        process.target = target
        process.args = args
        return process


def _install_fake_mp(
    monkeypatch: pytest.MonkeyPatch,
    queues: list[_FakeQueue],
    processes: list[_FakeProcess],
) -> _FakeContext:
    ctx = _FakeContext(queues, processes)
    monkeypatch.setattr(crh.multiprocessing, "get_context", lambda _method: ctx)
    return ctx


class _StubWorker:
    """Drop-in worker whose apply/close outcomes are scripted by the test."""

    def __init__(
        self,
        *,
        apply_exc: BaseException | None = None,
        close_exc: BaseException | None = None,
    ) -> None:
        self.apply_exc = apply_exc
        self.close_exc = close_exc
        self.apply_calls = 0
        self.close_calls = 0

    def apply(self, *args: Any, **kwargs: Any) -> Any:
        self.apply_calls += 1
        if self.apply_exc is not None:
            raise self.apply_exc
        return "unchanged", []

    def close(self) -> None:
        self.close_calls += 1
        if self.close_exc is not None:
            raise self.close_exc


class _FakeNativeSanitizer:
    def __init__(self, *args: Any, **kwargs: Any) -> None:
        pass

    def sanitize(self, text: str, preserve: bool) -> tuple[str, list[Any]]:
        return text, []


@pytest.fixture
def hygiene() -> Iterator[ContextHygiene]:
    instance = ContextHygiene()
    yield instance
    worker = getattr(instance, "worker", None)
    if worker is not None and hasattr(worker, "close"):
        worker.close()


# --- _apply_pattern_worker ---------------------------------------------------


def test_apply_pattern_worker_replaces_and_records_redactions() -> None:
    task = (
        r"\b(?:\d{1,3}\.){3}\d{1,3}\b",
        "[[IP_ADDRESS]]",
        "IP_ADDRESS",
        "host 192.168.1.100",
    )
    task_queue = _RecordingQueue([task])
    result_queue = _RecordingQueue()

    crh._apply_pattern_worker(task_queue, result_queue)

    assert result_queue.put_calls[0] == "READY"
    status, result_text, redactions = result_queue.put_calls[1]
    assert status == "OK"
    assert result_text == "host [[IP_ADDRESS]]"
    assert len(redactions) == 1
    assert redactions[0]["pattern_matched"] == "IP_ADDRESS"
    assert redactions[0]["placeholder_used"] == "[[IP_ADDRESS]]"
    assert redactions[0]["context_size"] == len("host 192.168.1.100")
    assert redactions[0]["original_hash"]


def test_apply_pattern_worker_reports_regex_errors() -> None:
    task_queue = _RecordingQueue([("[unclosed", "[[BAD]]", "BAD", "text")])
    result_queue = _RecordingQueue()

    crh._apply_pattern_worker(task_queue, result_queue)

    assert result_queue.put_calls[0] == "READY"
    status, detail, redactions = result_queue.put_calls[-1]
    assert status == "ERROR"
    assert detail
    assert redactions == []


# --- KillableRegexWorker lifecycle -------------------------------------------


def test_worker_start_rejects_unexpected_message(monkeypatch: pytest.MonkeyPatch) -> None:
    result = _FakeQueue(get_results=["BOGUS"])
    process = _FakeProcess()
    _install_fake_mp(monkeypatch, [_FakeQueue(), result], [process])

    with pytest.raises(RuntimeError, match="Unexpected startup message"):
        crh.KillableRegexWorker()

    assert process.terminated is True
    assert process.joined is True


def test_worker_start_timeout_is_reported(monkeypatch: pytest.MonkeyPatch) -> None:
    result = _FakeQueue(get_raises=queue.Empty())
    process = _FakeProcess()
    _install_fake_mp(monkeypatch, [_FakeQueue(), result], [process])

    with pytest.raises(RuntimeError, match="failed to start"):
        crh.KillableRegexWorker()

    assert process.terminated is True
    assert process.joined is True


def test_worker_apply_drains_stale_results(monkeypatch: pytest.MonkeyPatch) -> None:
    task = _FakeQueue()
    result = _FakeQueue(
        get_results=["READY", ("OK", "scrubbed", [])],
        empty_results=[False],
        get_nowait_raises=queue.Empty(),
    )
    process = _FakeProcess()
    _install_fake_mp(monkeypatch, [task, result], [process])

    worker = crh.KillableRegexWorker()
    text, redactions = worker.apply("x", "[[X]]", "X", "raw", 0.5)

    assert text == "scrubbed"
    assert redactions == []
    assert task.put_calls == [("x", "[[X]]", "X", "raw")]
    worker.close()


def test_worker_apply_removes_queued_stale_result(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    task = _FakeQueue()
    result = _FakeQueue(
        get_results=["READY", ("OK", "fresh", [])],
        empty_results=[False, False],
        nowait_results=["STALE"],
        get_nowait_raises=queue.Empty(),
    )
    process = _FakeProcess()
    _install_fake_mp(monkeypatch, [task, result], [process])

    worker = crh.KillableRegexWorker()
    text, redactions = worker.apply("x", "[[X]]", "X", "raw", 0.5)

    assert text == "fresh"
    assert redactions == []
    assert result.nowait_results == []
    assert result.nowait_calls == 2
    assert task.put_calls == [("x", "[[X]]", "X", "raw")]
    worker.close()


def test_worker_apply_error_status_raises(monkeypatch: pytest.MonkeyPatch) -> None:
    result = _FakeQueue(get_results=["READY", ("ERROR", "bad regex", [])])
    _install_fake_mp(monkeypatch, [_FakeQueue(), result], [_FakeProcess()])

    worker = crh.KillableRegexWorker()
    with pytest.raises(RuntimeError, match="bad regex"):
        worker.apply("[", "[[X]]", "X", "raw", 0.5)
    worker.close()


def test_worker_apply_timeout_restarts_process(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    first_result = _FakeQueue(get_results=["READY"], get_raises=queue.Empty())
    second_result = _FakeQueue(get_results=["READY"])
    first_process = _FakeProcess()
    second_process = _FakeProcess()
    _install_fake_mp(
        monkeypatch,
        [_FakeQueue(), first_result, _FakeQueue(), second_result],
        [first_process, second_process],
    )

    worker = crh.KillableRegexWorker()
    with pytest.raises(TimeoutError, match="timed out"):
        worker.apply("x", "[[X]]", "X", "raw", 0.01)

    assert first_process.terminated is True
    assert second_process.started is True
    assert worker.process is second_process
    worker.close()


def test_worker_terminate_force_kills_still_alive_process(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    process = _FakeProcess(alive_after_terminate=True)
    _install_fake_mp(monkeypatch, [_FakeQueue(), _FakeQueue()], [process])

    worker = crh.KillableRegexWorker()
    worker.close()

    assert process.terminated is True
    assert process.killed is True
    assert process.joined is True


def test_worker_terminate_swallows_process_errors(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    process = _FakeProcess(terminate_error=RuntimeError("terminate failed"))
    _install_fake_mp(monkeypatch, [_FakeQueue(), _FakeQueue()], [process])

    worker = crh.KillableRegexWorker()
    worker.close()  # must not propagate

    assert process.terminated is False


# --- ContextHygiene construction / worker access -----------------------------


def test_init_uses_fallback_import_when_package_import_fails(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    real_import = builtins.__import__
    fake_module = types.ModuleType("_core_rs")
    fake_module.ContextSanitizer = _FakeNativeSanitizer

    def fake_import(
        name: str,
        globals: Any = None,
        locals: Any = None,
        fromlist: Any = (),
        level: int = 0,
    ) -> Any:
        if name == "blackwall" and "_core_rs" in (fromlist or ()):
            raise ImportError("simulated package import failure")
        return real_import(name, globals, locals, fromlist, level)

    with monkeypatch.context() as m:
        m.setattr(builtins, "__import__", fake_import)
        m.setitem(sys.modules, "_core_rs", fake_module)
        instance = ContextHygiene()

    assert isinstance(instance._rust_sanitizer, _FakeNativeSanitizer)


def test_init_without_native_sanitizer(monkeypatch: pytest.MonkeyPatch) -> None:
    real_import = builtins.__import__

    def fake_import(
        name: str,
        globals: Any = None,
        locals: Any = None,
        fromlist: Any = (),
        level: int = 0,
    ) -> Any:
        if name == "blackwall" and "_core_rs" in (fromlist or ()):
            raise ImportError("simulated package import failure")
        if name == "_core_rs":
            raise ImportError("simulated top-level import failure")
        return real_import(name, globals, locals, fromlist, level)

    with monkeypatch.context() as m:
        m.setattr(builtins, "__import__", fake_import)
        instance = ContextHygiene()

    assert instance._rust_sanitizer is None


def test_get_worker_is_lazy_and_cached(
    hygiene: ContextHygiene, monkeypatch: pytest.MonkeyPatch
) -> None:
    _install_fake_mp(
        monkeypatch,
        [_FakeQueue(), _FakeQueue(get_results=["READY"])],
        [_FakeProcess()],
    )
    assert hygiene.worker is None
    first = hygiene._get_worker()
    assert hygiene._get_worker() is first
    first.close()


def test_del_closes_worker(hygiene: ContextHygiene) -> None:
    spy = _StubWorker()
    hygiene.worker = spy  # type: ignore[assignment]

    hygiene.__del__()

    assert spy.close_calls == 1
    hygiene.worker = None


def test_del_swallows_close_errors(hygiene: ContextHygiene) -> None:
    hygiene.worker = _StubWorker(close_exc=RuntimeError("close failed"))  # type: ignore[assignment]

    hygiene.__del__()  # must not propagate

    hygiene.worker = None


def test_default_patterns_initialized(hygiene: ContextHygiene) -> None:
    assert [p.name for p in hygiene.patterns] == [
        "API_KEY",
        "IP_ADDRESS",
        "URL",
        "FILE_PATH",
        "PASSWORD",
        "PASSWORD",
        "EMAIL",
    ]


def test_register_pattern_adds_custom_pattern(hygiene: ContextHygiene) -> None:
    assert (
        hygiene.register_pattern(
            "BW_SYNTHETIC_TEST_SECRET", r"BW_SYNTHETIC_TEST_SECRET", "[[SYNTHETIC]]"
        )
        is True
    )
    assert hygiene._is_custom is True


def test_register_pattern_rejects_invalid_regex(hygiene: ContextHygiene) -> None:
    assert hygiene.register_pattern("BAD", "[unclosed", "[[BAD]]") is False
    assert hygiene._is_custom is False


# --- apply_redaction paths ----------------------------------------------------


@pytest.mark.asyncio
async def test_apply_redaction_native_fast_path(hygiene: ContextHygiene) -> None:
    synthetic_redaction = types.SimpleNamespace(
        timestamp="2026-01-02T03:04:05+00:00",
        original_hash="synthetic-hash",
        pattern_matched="IP_ADDRESS",
        placeholder_used="[[IP_ADDRESS]]",
        context_size=12,
    )

    def native_sanitize(text: str, preserve: bool) -> tuple[str, list[Any]]:
        assert preserve is False
        return text + "!", [synthetic_redaction]

    hygiene._rust_sanitizer = types.SimpleNamespace(sanitize=native_sanitize)
    hygiene.patterns = []

    text, redactions = await hygiene.apply_redaction("hello")

    assert text == "hello!"
    assert len(redactions) == 1
    assert redactions[0].pattern_matched == "IP_ADDRESS"
    assert redactions[0].context_size == 12


@pytest.mark.asyncio
async def test_apply_redaction_falls_back_when_native_fails(
    hygiene: ContextHygiene,
) -> None:
    class _FailingSanitizer:
        def sanitize(self, text: str, preserve: bool) -> tuple[str, list[Any]]:
            raise RuntimeError("native sanitizer unavailable")

    hygiene._rust_sanitizer = _FailingSanitizer()

    text, redactions = await hygiene.apply_redaction("host 192.168.1.100")

    assert "[[IP_ADDRESS]]" in text
    assert any(r.pattern_matched == "IP_ADDRESS" for r in redactions)


@pytest.mark.asyncio
async def test_apply_redaction_survives_worker_errors(
    hygiene: ContextHygiene,
) -> None:
    worker = _StubWorker(apply_exc=RuntimeError("worker exploded"))
    hygiene._rust_sanitizer = None
    hygiene.patterns = [crh.RegexPattern("ONE", "hello", "[[ONE]]")]
    hygiene.worker = worker  # type: ignore[assignment]

    text, redactions = await hygiene.apply_redaction("hello")

    assert text == "hello"
    assert redactions == []
    assert worker.apply_calls == 1


@pytest.mark.asyncio
async def test_apply_redaction_timeout_kill_switch(hygiene: ContextHygiene) -> None:
    pattern = crh.RegexPattern("SLOW", "hello", "[[SLOW]]")
    hygiene.patterns = [pattern]
    hygiene._rust_sanitizer = None
    worker = _StubWorker(apply_exc=TimeoutError("simulated timeout"))
    hygiene.worker = worker  # type: ignore[assignment]

    for expected in range(1, 11):
        text, _ = await hygiene.apply_redaction("hello")
        assert text == "hello"
        assert pattern.consecutive_timeouts == expected

    assert pattern.enabled is False
    await hygiene.apply_redaction("hello")  # disabled pattern is skipped
    assert pattern.consecutive_timeouts == 10
    assert worker.apply_calls == 10


# --- sanitize paths -----------------------------------------------------------


@pytest.mark.asyncio
async def test_sanitize_unserializable_arguments_use_raw_fallback(
    hygiene: ContextHygiene,
) -> None:
    context = ToolCallContext(tool_name="test_tool", arguments={"blob": {1, 2}})

    sanitized = await hygiene.sanitize(context)

    assert "raw_fallback" in sanitized.arguments
    assert "{(1" in sanitized.arguments["raw_fallback"] or "{" in sanitized.arguments["raw_fallback"]


@pytest.mark.asyncio
async def test_sanitize_preserves_existing_original_hash(
    hygiene: ContextHygiene,
) -> None:
    context = ToolCallContext(
        tool_name="test_tool",
        arguments={"ip": "192.168.1.100"},
        metadata={
            "originalHash": "BW_SYNTHETIC_PRECOMPUTED_HASH",
            "redactionLog": [],
            "redactionCount": 0,
        },
    )

    sanitized = await hygiene.sanitize(context)

    assert sanitized.metadata is not None
    assert sanitized.metadata["originalHash"] == "BW_SYNTHETIC_PRECOMPUTED_HASH"
    assert sanitized.metadata["redactionCount"] == 1

"""P2 branch coverage for :mod:`blackwall.db.eviction`.

Complements ``tests/db/test_eviction_manager.py`` by exercising the
error/fallback branches and lifecycle paths that the integration-style tests
do not reach:

* ``rowcount is None`` / missing-row fallbacks in the TTL and LFU SQL paths.
* ``EvictionManager.stop()`` timeout, cancellation and never-started paths.
* Exception recovery in the background ``_loop``.
* Persisted ``graph_eviction_stats`` rows after a real eviction pass.
* Parametrized TTL boundary and LFU batch-delete decisions against a real
  temporary SQLite database (no external services).
"""

from __future__ import annotations

import asyncio
import time
from typing import Any
from unittest.mock import AsyncMock

import pytest
import pytest_asyncio

from blackwall.db import eviction as eviction_module
from blackwall.db.eviction import (
    DEFAULT_HIGH_VALUE_THRESHOLD,
    DEFAULT_TTL_SECONDS,
    EvictionManager,
    EvictionResult,
)
from blackwall.db.repository import SQLiteThreatRepository

HV = DEFAULT_HIGH_VALUE_THRESHOLD


# ---------------------------------------------------------------------------
# Real-SQLite fixtures / helpers
# ---------------------------------------------------------------------------


def _sig(
    sig_id: str,
    match_count: int = 0,
    last_matched_at: int | None = None,
) -> dict[str, Any]:
    return {
        "signatureId": sig_id,
        "attackerIntent": f"intent_{sig_id}",
        "payloadPattern": f"pattern_{sig_id}",
        "targetTool": "tool",
        "mitigationAction": "BLOCK",
        "matchCount": match_count,
        "lastMatchedAt": last_matched_at,
    }


@pytest_asyncio.fixture
async def repo(tmp_path: Any) -> Any:
    repository = SQLiteThreatRepository(db_path=str(tmp_path / "eviction.db"))
    await repository.initialize()
    try:
        yield repository
    finally:
        await repository.close()


@pytest_asyncio.fixture
async def mgr(repo: Any) -> EvictionManager:
    manager = EvictionManager(pool=repo.pool)
    await manager._ensure_stats_schema()
    return manager


# ---------------------------------------------------------------------------
# Scripted in-memory pool stubs for the rare SQL fallback branches
# ---------------------------------------------------------------------------


class _Cursor:
    def __init__(self, rowcount: int | None = 0, rows: list[Any] | None = None) -> None:
        self.rowcount = rowcount
        self._rows = list(rows or [])

    async def fetchone(self) -> Any:
        return self._rows.pop(0) if self._rows else None

    async def fetchall(self) -> list[Any]:
        rows, self._rows = self._rows, []
        return rows


class _Conn:
    def __init__(
        self,
        responses: list[tuple[str, _Cursor]] | None = None,
        default: _Cursor | None = None,
    ) -> None:
        self._responses = responses or []
        self._default = default if default is not None else _Cursor()
        self.executed: list[tuple[str, tuple[Any, ...]]] = []

    async def execute(self, sql: str, parameters: tuple[Any, ...] = ()) -> _Cursor:
        self.executed.append((sql, tuple(parameters)))
        for needle, cursor in self._responses:
            if needle in sql:
                return cursor
        return self._default


class _Ctx:
    def __init__(self, conn: _Conn) -> None:
        self._conn = conn

    async def __aenter__(self) -> _Conn:
        return self._conn

    async def __aexit__(self, *exc: object) -> bool:
        return False


class _Pool:
    def __init__(self, conn: _Conn) -> None:
        self.conn_obj = conn

    def connection(self) -> _Ctx:
        return _Ctx(self.conn_obj)


class _AsyncioShim:
    """Delegate every attribute to real asyncio except ``wait_for``.

    Patching only the module-level reference keeps the global asyncio module
    (and pytest-asyncio's own bookkeeping) untouched.
    """

    def __init__(self, wait_for: Any) -> None:
        self._wait_for = wait_for

    def __getattr__(self, name: str) -> Any:
        return getattr(asyncio, name)

    async def wait_for(self, awaitable: Any, timeout: float) -> Any:
        return await self._wait_for(awaitable, timeout)


# ---------------------------------------------------------------------------
# SQL fallback branches (rowcount=None / missing rows)
# ---------------------------------------------------------------------------


async def test_prune_stale_rowcount_none_falls_back_to_zero() -> None:
    """A DELETE cursor with ``rowcount=None`` must be treated as 0 deletions."""
    manager = EvictionManager(pool=_Pool(_Conn(default=_Cursor(rowcount=None))))
    assert await manager.prune_stale(DEFAULT_TTL_SECONDS) == 0


async def test_evict_lfu_missing_count_row_falls_back_to_zero() -> None:
    """An empty COUNT result means total=0, so LFU is a no-op."""
    conn = _Conn(responses=[("SELECT COUNT(*)", _Cursor(rows=[]))])
    manager = EvictionManager(pool=_Pool(conn))
    assert await manager.evict_lfu(10) == 0


async def test_evict_lfu_delete_rowcount_none_falls_back_to_zero() -> None:
    """A DELETE cursor with ``rowcount=None`` must not report deletions."""
    conn = _Conn(
        responses=[
            ("SELECT COUNT(*)", _Cursor(rows=[(20,)])),
            ("DELETE FROM signatures", _Cursor(rowcount=None)),
        ]
    )
    manager = EvictionManager(pool=_Pool(conn))
    assert await manager.evict_lfu(10) == 0


async def test_run_eviction_pass_missing_count_row_reports_zero_remaining() -> None:
    """Final signature count with no row maps to ``signatures_remaining == 0``."""
    conn = _Conn(default=_Cursor(rows=[]))
    manager = EvictionManager(pool=_Pool(conn))
    manager.prune_stale = AsyncMock(return_value=0)  # type: ignore[method-assign]
    manager.evict_lfu = AsyncMock(return_value=0)  # type: ignore[method-assign]

    result = await manager.run_eviction_pass()

    assert result.signatures_remaining == 0
    assert result.total_evicted == 0
    assert any("INSERT INTO graph_eviction_stats" in sql for sql, _ in conn.executed)


# ---------------------------------------------------------------------------
# Lifecycle branches
# ---------------------------------------------------------------------------


async def test_stop_without_start_is_noop() -> None:
    manager = EvictionManager(pool=_Pool(_Conn()))
    await manager.stop()
    assert manager._task is None


async def test_stop_timeout_cancels_task(monkeypatch: pytest.MonkeyPatch) -> None:
    """When the loop task does not stop in time, ``stop()`` cancels it."""
    manager = EvictionManager(pool=_Pool(_Conn()))
    task = asyncio.create_task(asyncio.sleep(60))
    manager._task = task

    async def _raise_timeout(awaitable: Any, timeout: float) -> Any:
        raise TimeoutError()

    monkeypatch.setattr(
        eviction_module, "asyncio", _AsyncioShim(_raise_timeout)
    )
    await manager.stop()

    with pytest.raises(asyncio.CancelledError):
        await task


async def test_stop_swallows_cancelled_error(monkeypatch: pytest.MonkeyPatch) -> None:
    """A CancelledError from wait_for is treated as a clean shutdown."""
    manager = EvictionManager(pool=_Pool(_Conn()))
    task = asyncio.create_task(asyncio.sleep(0))
    manager._task = task

    async def _raise_cancelled(awaitable: Any, timeout: float) -> Any:
        raise asyncio.CancelledError()

    monkeypatch.setattr(
        eviction_module, "asyncio", _AsyncioShim(_raise_cancelled)
    )
    await manager.stop()  # must not propagate
    assert manager._task is task


async def test_loop_logs_and_retries_after_pass_error() -> None:
    """An exception in one pass is logged and the loop continues to a successful pass."""
    manager = EvictionManager(pool=_Pool(_Conn()), interval_seconds=0.01)
    calls = 0

    async def _flaky_pass() -> Any:
        nonlocal calls
        calls += 1
        if calls == 1:
            raise RuntimeError("boom")
        manager._stop_event.set()
        return object()

    manager.run_eviction_pass = _flaky_pass  # type: ignore[method-assign]
    await asyncio.wait_for(manager._loop(), timeout=1.0)
    assert calls == 2


# ---------------------------------------------------------------------------
# Real-database eviction decisions and stats persistence
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("match_count", "expected_deleted"),
    [(0, 1), (5, 1), (HV, 1), (HV + 1, 0), (50, 0)],
)
async def test_prune_stale_match_count_boundary(
    repo: Any, mgr: EvictionManager, match_count: int, expected_deleted: int
) -> None:
    """TTL evicts match_count <= HV but always preserves high-value rows."""
    stale = int(time.time()) - 2000
    await repo.writeSignature(_sig(f"boundary_{match_count}", match_count, stale))
    assert await mgr.prune_stale(DEFAULT_TTL_SECONDS) == expected_deleted


@pytest.mark.parametrize(
    ("seconds_ago", "expected_deleted"),
    [(2000, 1), (60, 0), (None, 0)],
)
async def test_prune_stale_age_and_null_timestamp(
    repo: Any,
    mgr: EvictionManager,
    seconds_ago: int | None,
    expected_deleted: int,
) -> None:
    """Only stale, non-NULL ``last_matched_at`` rows are TTL-evicted."""
    stamp = None if seconds_ago is None else int(time.time()) - seconds_ago
    await repo.writeSignature(_sig("age_case", 1, stamp))
    assert await mgr.prune_stale(DEFAULT_TTL_SECONDS) == expected_deleted


@pytest.mark.parametrize(
    ("low", "high", "max_signatures", "expected_deleted", "expected_remaining"),
    [
        (20, 0, 10, 10, 10),
        (10, 5, 8, 7, 8),
        (3, 5, 4, 3, 5),
        (0, 5, 3, 0, 5),
    ],
)
async def test_evict_lfu_batch_decisions(
    repo: Any,
    mgr: EvictionManager,
    low: int,
    high: int,
    max_signatures: int,
    expected_deleted: int,
    expected_remaining: int,
) -> None:
    """LFU deletes only low-value rows, in amount bounded by their count."""
    fresh = int(time.time())
    for i in range(low):
        await repo.writeSignature(_sig(f"low_{i}", 1, fresh))
    for i in range(high):
        await repo.writeSignature(_sig(f"high_{i}", HV + 1, fresh))

    assert await mgr.evict_lfu(max_signatures) == expected_deleted
    async with repo.pool.connection() as conn:
        cursor = await conn.execute("SELECT COUNT(*) FROM signatures")
        row = await cursor.fetchone()
    assert row is not None and row[0] == expected_remaining


async def test_run_eviction_pass_empty_graph(repo: Any, mgr: EvictionManager) -> None:
    """An empty graph produces an all-zero result and a persisted stats row."""
    result = await mgr.run_eviction_pass()

    assert isinstance(result, EvictionResult)
    assert result.ttl_evicted == 0
    assert result.lfu_evicted == 0
    assert result.total_evicted == 0
    assert result.signatures_remaining == 0
    assert result.duration_ms >= 0.0


async def test_graph_eviction_stats_persisted(repo: Any, mgr: EvictionManager) -> None:
    """A pass appends a single row carrying the result counters to the DB."""
    stale = int(time.time()) - 2000
    for i in range(3):
        await repo.writeSignature(_sig(f"persist_{i}", 1, stale))

    result = await mgr.run_eviction_pass()

    async with repo.pool.connection() as conn:
        cursor = await conn.execute(
            "SELECT run_at, ttl_evicted, lfu_evicted, total_evicted, "
            "signatures_remaining, duration_ms FROM graph_eviction_stats"
        )
        rows = await cursor.fetchall()

    assert len(rows) == 1
    run_at, ttl, lfu, total, remaining, duration = rows[0]
    assert run_at == result.timestamp
    assert (ttl, lfu, total, remaining) == (
        result.ttl_evicted,
        result.lfu_evicted,
        result.total_evicted,
        result.signatures_remaining,
    )
    assert ttl == 3
    assert duration >= 0.0


async def test_lifetime_totals_accumulate_across_passes(
    repo: Any, mgr: EvictionManager
) -> None:
    """Lifetime counters accumulate and ``_last_result`` tracks the latest pass."""
    stale = int(time.time()) - 2000
    for i in range(2):
        await repo.writeSignature(_sig(f"first_{i}", 1, stale))
    first = await mgr.run_eviction_pass()

    for i in range(3):
        await repo.writeSignature(_sig(f"second_{i}", 1, stale))
    second = await mgr.run_eviction_pass()

    assert first.ttl_evicted == 2
    assert second.ttl_evicted == 3
    assert mgr._lifetime_ttl_evicted == 5
    assert mgr._lifetime_lfu_evicted == 0
    assert mgr._last_result is second


async def test_start_creates_and_stops_background_loop(repo: Any) -> None:
    """``start()`` creates the loop task; interval timeouts trigger new passes."""
    manager = EvictionManager(pool=repo.pool, interval_seconds=0.01)
    await manager.start()
    assert manager._task is not None and not manager._task.done()

    await asyncio.sleep(0.03)  # at least one interval elapses
    await manager.stop()

    assert manager._task.done()
    assert manager._last_result is not None  # a timed pass actually completed


@pytest.mark.parametrize("max_signatures", [0, -5])
async def test_evict_lfu_rejects_non_positive_limit(
    mgr: EvictionManager, max_signatures: int
) -> None:
    with pytest.raises(ValueError, match="max_signatures must be a positive integer"):
        await mgr.evict_lfu(max_signatures)


async def test_start_twice_keeps_original_task(repo: Any) -> None:
    manager = EvictionManager(pool=repo.pool, interval_seconds=60)
    await manager.start()
    first = manager._task
    await manager.start()
    assert manager._task is first
    await manager.stop()

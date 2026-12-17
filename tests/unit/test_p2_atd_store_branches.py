"""P2 branch coverage for the Enterprise attack-graph store."""

from __future__ import annotations

import asyncio
import json
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

from blackwall.enterprise.advanced_threat_detection import store as store_module
from blackwall.enterprise.advanced_threat_detection.enums import EventSource
from blackwall.enterprise.advanced_threat_detection.models import NormalizedEvent
from blackwall.enterprise.advanced_threat_detection.store import AttackGraphStore

BASE = datetime(2026, 1, 1, tzinfo=UTC)
WINDOW = (BASE - timedelta(minutes=1), BASE + timedelta(hours=1))


def _event(
    agent: str, action: str, target: str, offset: int = 0, **metadata: Any
) -> NormalizedEvent:
    return NormalizedEvent(
        event_id=uuid.uuid4(),
        timestamp=BASE + timedelta(seconds=offset),
        source=EventSource.TOOL_CALL,
        agent_id=agent,
        action=action,
        target=target,
        metadata=metadata,
        risk_score=0.5,
    )


class _AsyncCM:
    def __init__(self, value: Any) -> None:
        self.value = value

    async def __aenter__(self) -> Any:
        return self.value

    async def __aexit__(self, *_args: object) -> bool:
        return False


class _FakeConn:
    def __init__(
        self,
        *,
        fail_times: int = 0,
        error: Exception | None = None,
        row: dict[str, Any] | None = None,
        rows: list[dict[str, Any]] | None = None,
    ) -> None:
        self.fail_times = fail_times
        self.error = error or RuntimeError("db down")
        self.row = row
        self.rows = rows or []
        self.executed: list[str] = []

    def transaction(self) -> _AsyncCM:
        return _AsyncCM(self)

    async def execute(self, sql: str, *_args: Any) -> str:
        self.executed.append(sql)
        if self.fail_times > 0:
            self.fail_times -= 1
            raise self.error
        return "DELETE 0"

    async def executemany(self, sql: str, *_args: Any) -> None:
        self.executed.append(sql)

    async def fetchrow(self, *_args: Any) -> Any:
        return self.row

    async def fetch(self, *_args: Any) -> list[Any]:
        return self.rows


def _row(event: NormalizedEvent, node_id: uuid.UUID | None = None) -> dict[str, Any]:
    return {
        "node_id": str(node_id or event.event_id),
        "event_id": str(event.event_id),
        "timestamp": event.timestamp,
        "source": event.source.value,
        "agent_id": event.agent_id,
        "action": event.action,
        "target": event.target,
        "metadata": json.dumps(event.metadata),
        "risk_score": event.risk_score,
        "incoming_edges": "[]",
        "outgoing_edges": "[]",
    }


class _FakePool:
    def __init__(self, conn: _FakeConn) -> None:
        self.conn = conn

    def acquire(self) -> _AsyncCM:
        return _AsyncCM(self.conn)


@pytest.mark.parametrize(
    ("raw", "expected_count"),
    [
        (None, 0),
        ([], 0),
        ([uuid.uuid4()], 1),
        (json.dumps([str(uuid.uuid4())]), 1),
        ({"not": "a list"}, 0),
        ([str(uuid.uuid4()), "bad", 17], 1),
    ],
)
def test_parse_edge_uuids(raw: Any, expected_count: int) -> None:
    store = AttackGraphStore(in_memory=True)
    assert len(store._parse_edge_uuids(raw)) == expected_count


async def test_parse_edge_uuids_malformed_json_raises() -> None:
    store = AttackGraphStore(in_memory=True)
    with pytest.raises(json.JSONDecodeError):
        store._parse_edge_uuids("not json")


async def test_initialize_in_memory_is_idempotent() -> None:
    store = AttackGraphStore(in_memory=True)
    await store.initialize()
    await store.initialize()
    assert store._initialized is True
    assert store._pool is None


async def test_initialize_external_pool_disables_in_memory() -> None:
    pool = _FakePool(_FakeConn())
    store = AttackGraphStore(pool=pool, in_memory=True)
    await store.initialize()
    assert store.in_memory is False
    assert store._pool is pool
    assert any("CREATE TABLE" in sql for sql in pool.conn.executed)


async def test_initialize_dsn_failure_escalates(monkeypatch: pytest.MonkeyPatch) -> None:
    async def _fail(**_kwargs: Any) -> None:
        raise OSError("cannot connect")

    monkeypatch.setattr(store_module.asyncpg, "create_pool", _fail)
    with pytest.raises(OSError, match="cannot connect"):
        await AttackGraphStore(dsn="postgres://example/db").initialize()


async def test_execute_with_retry_requires_pool() -> None:
    with pytest.raises(RuntimeError, match="not available"):
        await AttackGraphStore(in_memory=True)._execute_with_retry(lambda conn: asyncio.sleep(0))


async def test_execute_with_retry_recovers_after_transient_failure() -> None:
    conn = _FakeConn(fail_times=1)
    store = AttackGraphStore(pool=_FakePool(conn), max_retries=3, retry_backoff_base=0.001)

    async def _op(_conn: Any) -> str:
        await conn.execute("OP")
        return "ok"

    assert await store._execute_with_retry(_op) == "ok"


async def test_execute_with_retry_never_retries_validation_errors() -> None:
    conn = _FakeConn(fail_times=1, error=ValueError("bad parameter"))
    store = AttackGraphStore(pool=_FakePool(conn), max_retries=3)

    async def _op(_conn: Any) -> None:
        await conn.execute("OP")

    with pytest.raises(ValueError, match="bad parameter"):
        await store._execute_with_retry(_op)
    assert len(conn.executed) == 1  # validation errors are never retried


async def test_insert_event_in_memory_is_idempotent() -> None:
    store = AttackGraphStore(in_memory=True)
    event = _event("agent-a", "scan", "host-a")
    first = await store.insert_event(event)
    second = await store.insert_event(event)
    assert first is second
    assert len(store._agent_nodes_index["agent-a"]) == 1
    assert await store.get_node(event.event_id) is first


async def test_insert_events_batch_handles_empty_and_duplicates() -> None:
    store = AttackGraphStore(in_memory=True)
    assert await store.insert_events_batch([]) == []
    event = _event("agent-a", "scan", "host-a")
    nodes = await store.insert_events_batch([event, event])
    assert len(nodes) == 2
    assert nodes[0] is nodes[1]
    assert len(store._nodes) == 1


async def test_insert_event_db_failure_does_not_cache_node() -> None:
    conn = _FakeConn(fail_times=1, error=RuntimeError("insert failed"))
    store = AttackGraphStore(pool=_FakePool(conn), max_retries=1)
    event = _event("agent-a", "scan", "host-a")
    with pytest.raises(RuntimeError, match="insert failed"):
        await store.insert_event(event)
    assert event.event_id not in store._nodes


async def test_link_events_records_causal_edge() -> None:
    store = AttackGraphStore(in_memory=True)
    first = await store.insert_event(_event("agent-a", "scan", "host-a", 0))
    second = await store.insert_event(_event("agent-a", "exec", "host-b", 1))
    await store.link_events(first.node_id, second.node_id, "caused")
    edges = await store.get_edges()
    assert len(edges) == 1
    assert edges[0]["relationship"] == "caused"
    assert edges[0]["edge_id"] in first.outgoing_edges
    assert edges[0]["edge_id"] in second.incoming_edges
    assert len(await store.get_edges((BASE + timedelta(hours=2), BASE + timedelta(hours=3)))) == 0


@pytest.mark.parametrize("invalid", ["not-a-uuid", uuid.uuid4()])
async def test_link_events_rejects_invalid_or_missing_nodes(invalid: Any) -> None:
    store = AttackGraphStore(in_memory=True)
    existing = await store.insert_event(_event("agent-a", "scan", "host-a"))
    with pytest.raises((ValueError, TypeError)):
        await store.link_events(invalid, existing.node_id, "caused")
    with pytest.raises(ValueError, match="non-existent nodes"):
        await store.link_events(existing.node_id, uuid.uuid4(), "caused")


@pytest.mark.parametrize(
    ("limit", "offset"),
    [(0, None), (-1, None), (None, -1)],
)
async def test_query_nodes_rejects_invalid_pagination(limit: int | None, offset: int | None) -> None:
    with pytest.raises(ValueError):
        await AttackGraphStore(in_memory=True).query_nodes(None, WINDOW, limit=limit, offset=offset)


async def test_query_nodes_filters_paginates_and_cursors() -> None:
    store = AttackGraphStore(in_memory=True)
    a1 = await store.insert_event(_event("a", "scan", "h1", 0))
    await store.insert_event(_event("b", "scan", "h2", 1))
    a2 = await store.insert_event(_event("a", "exec", "h3", 2))
    a3 = await store.insert_event(_event("a", "exec", "h4", 3))

    agent_nodes = await store.query_nodes("a", WINDOW)
    assert [n.node_id for n in agent_nodes] == [a1.node_id, a2.node_id, a3.node_id]
    assert [n.node_id for n in await store.query_nodes("a", WINDOW, limit=1)] == [a1.node_id]
    assert [n.node_id for n in await store.query_nodes("a", WINDOW, offset=1, limit=1)] == [a2.node_id]
    after = (a1.event.timestamp, a1.node_id)
    assert [n.node_id for n in await store.query_nodes("a", WINDOW, after_cursor=after)] == [
        a2.node_id,
        a3.node_id,
    ]


async def test_query_nodes_timeout_returns_cached_results(monkeypatch: pytest.MonkeyPatch) -> None:
    store = AttackGraphStore(in_memory=True)
    node = await store.insert_event(_event("a", "scan", "h1"))

    async def _timeout(awaitable: Any, timeout: float) -> Any:
        awaitable.close()
        raise TimeoutError

    monkeypatch.setattr(store_module.asyncio, "wait_for", _timeout)
    assert await store.query_nodes("a", WINDOW, timeout_seconds=0.01) == [node]


async def test_query_paths_requires_min_length_and_builds_cached_paths() -> None:
    store = AttackGraphStore(in_memory=True)
    with pytest.raises(ValueError, match="at least 2"):
        await store.query_paths("a", WINDOW, min_path_length=1)

    first = await store.insert_event(_event("a", "scan", "h1", 0))
    second = await store.insert_event(_event("a", "exec", "h2", 1))
    await store.link_events(first.node_id, second.node_id, "caused")
    paths = await store.query_paths("a", WINDOW)
    assert len(paths) == 1
    assert paths[0].agent_id == "a"
    assert await store.query_paths("a", WINDOW) == paths  # cache hit


async def test_query_paths_timeout_uses_empty_cache_on_cache_miss(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A timeout on a cache miss must reach wait_for and fall back to an empty cache."""
    store = AttackGraphStore(in_memory=True)
    first = await store.insert_event(_event("a", "scan", "h1", 0))
    second = await store.insert_event(_event("a", "exec", "h2", 1))
    await store.link_events(first.node_id, second.node_id, "caused")

    wait_for_calls: list[float] = []

    async def _timeout(awaitable: Any, timeout: float) -> Any:
        wait_for_calls.append(timeout)
        awaitable.close()
        raise TimeoutError

    monkeypatch.setattr(store_module.asyncio, "wait_for", _timeout)
    assert await store.query_paths("a", WINDOW, timeout_seconds=0.01) == []
    assert wait_for_calls == [0.01]


async def test_find_correlated_agents_pairs_only_matching_agents() -> None:
    store = AttackGraphStore(in_memory=True)
    await store.insert_event(_event("a", "scan port", "h1", 0))
    await store.insert_event(_event("b", "scan port", "h2", 1))
    await store.insert_event(_event("c", "read file", "h3", 2))
    assert await store.find_correlated_agents("scan", WINDOW) == [("a", "b")]


async def test_get_all_nodes_sorted_by_timestamp() -> None:
    store = AttackGraphStore(in_memory=True)
    late = await store.insert_event(_event("a", "scan", "h1", 5))
    early = await store.insert_event(_event("b", "scan", "h2", 1))
    assert await store.get_all_nodes() == [early, late]


async def test_purge_events_before_removes_nodes_edges_and_cache() -> None:
    store = AttackGraphStore(in_memory=True)
    old = await store.insert_event(_event("a", "scan", "h1", -7200))
    kept = await store.insert_event(_event("a", "exec", "h2", 0))
    await store.link_events(old.node_id, kept.node_id, "caused")
    assert await store.query_paths("a", (BASE - timedelta(days=1), BASE + timedelta(days=1))) != []

    count = await store.purge_events_before(BASE - timedelta(minutes=1))
    assert count == 1
    assert old.node_id not in store._nodes
    assert kept.node_id in store._nodes
    assert store._agent_nodes_index["a"] == [kept.node_id]
    assert store._edges == []
    assert store._path_cache == {}


async def test_purge_events_before_with_no_old_events_is_noop() -> None:
    store = AttackGraphStore(in_memory=True)
    await store.insert_event(_event("a", "scan", "h1", 0))
    assert await store.purge_events_before(BASE - timedelta(days=1)) == 0
    assert len(store._nodes) == 1


async def test_get_node_from_db_populates_cache() -> None:
    event = _event("agent-a", "scan", "host-a")
    store = AttackGraphStore(pool=_FakePool(_FakeConn(row=_row(event))))
    node = await store.get_node(event.event_id)
    assert node is not None
    assert node.event.agent_id == "agent-a"
    assert event.event_id in store._nodes


async def test_query_nodes_from_db_returns_authoritative_rows() -> None:
    event = _event("agent-a", "scan", "host-a")
    store = AttackGraphStore(pool=_FakePool(_FakeConn(rows=[_row(event)])))
    nodes = await store.query_nodes("agent-a", WINDOW, limit=1)
    assert len(nodes) == 1
    assert nodes[0].event.action == "scan"


async def test_get_all_nodes_from_db() -> None:
    event = _event("agent-a", "scan", "host-a")
    store = AttackGraphStore(pool=_FakePool(_FakeConn(rows=[_row(event)])))
    assert [n.event.target for n in await store.get_all_nodes()] == ["host-a"]


async def test_get_edges_from_db_with_and_without_window() -> None:
    edge_id = uuid.uuid4()
    edge = {
        "edge_id": str(edge_id),
        "from_node": str(uuid.uuid4()),
        "to_node": str(uuid.uuid4()),
        "relationship": "caused",
        "created_at": BASE,
    }
    store = AttackGraphStore(pool=_FakePool(_FakeConn(rows=[edge])))
    assert [e["relationship"] for e in await store.get_edges()] == ["caused"]
    assert [e["edge_id"] for e in await store.get_edges(WINDOW)] == [str(edge_id)]


async def test_insert_events_batch_from_db_caches_authoritative_nodes() -> None:
    event = _event("agent-a", "scan", "host-a")
    store = AttackGraphStore(pool=_FakePool(_FakeConn(rows=[_row(event)])))
    nodes = await store.insert_events_batch([event])
    assert len(nodes) == 1
    assert event.event_id in store._nodes


async def test_link_events_db_failure_evicts_cached_endpoints() -> None:
    store = AttackGraphStore(in_memory=True)
    first = await store.insert_event(_event("a", "scan", "h1", 0))
    second = await store.insert_event(_event("a", "exec", "h2", 1))
    store._pool = _FakePool(_FakeConn(fail_times=1, error=RuntimeError("link failed")))
    store.max_retries = 1
    with pytest.raises(RuntimeError, match="link failed"):
        await store.link_events(first.node_id, second.node_id, "caused")
    assert first.node_id not in store._nodes
    assert second.node_id not in store._nodes


async def test_close_is_safe_for_in_memory_store() -> None:
    store = AttackGraphStore(in_memory=True)
    await store.initialize()
    await store.close()

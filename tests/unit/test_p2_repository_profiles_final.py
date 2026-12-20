"""Remaining P2 branch coverage for repository schema, profiles and swarm contexts."""

from __future__ import annotations

import json
import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock

import pytest
import pytest_asyncio

from blackwall.db.repository import SQLiteThreatRepository
from blackwall.models import AttackerProfile, SwarmContextSummary

BASE = datetime(2026, 1, 1, tzinfo=UTC)


class _ErrorConnection:
    """Yield a fake connection whose execute() fails inside the upsert try block."""

    def __init__(self, conn: Any) -> None:
        self.conn = conn

    async def __aenter__(self) -> Any:
        return self.conn

    async def __aexit__(self, *_args: object) -> bool:
        return False


def _failing_connection() -> tuple[Any, Any]:
    conn = SimpleNamespace(
        execute=AsyncMock(side_effect=RuntimeError("insert failed")),
        commit=AsyncMock(),
        rollback=AsyncMock(),
    )
    return conn, lambda: _ErrorConnection(conn)


@pytest_asyncio.fixture
async def repo(tmp_path: Any) -> AsyncIterator[SQLiteThreatRepository]:
    repository = SQLiteThreatRepository(db_path=str(tmp_path / "threats.db"))
    await repository.initialize()
    yield repository
    await repository.close()


def _profile(**overrides: Any) -> AttackerProfile:
    payload: dict[str, Any] = {
        "fingerprint": "fp-1",
        "first_seen": BASE,
        "last_seen": BASE + timedelta(seconds=5),
        "total_attacks": 1,
        "threat_score": 0.6,
        "targeted_tools": ["bash", "curl"],
        "associated_signatures": ["sig-1"],
        "risk_category": "HIGH",
        "swarm_memberships": [],
        "suspected_covert_channels": ["dns"],
        "collective_confidence": 0.4,
        "collective_name": "collective-alpha",
    }
    payload.update(overrides)
    return AttackerProfile(**payload)


def _context(**overrides: Any) -> SwarmContextSummary:
    payload: dict[str, Any] = {
        "swarm_id": uuid.uuid4(),
        "is_collective": True,
        "collective_name": "swarm-alpha",
        "collective_confidence": 0.7,
        "coordinating_agents": ["agent-1"],
        "suspected_covert_channels": ["dns"],
        "covert_channel_type": "DNS_TUNNELING",
        "deduction_rationale": "shared target",
        "first_detected": BASE,
        "last_detected": BASE + timedelta(minutes=1),
    }
    payload.update(overrides)
    return SwarmContextSummary(**payload)


async def test_initialize_is_idempotent_and_creates_schema(repo: SQLiteThreatRepository) -> None:
    assert repo._schema_initialized is True
    await repo.initialize()
    async with repo.pool.connection() as conn:
        cursor = await conn.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name IN (?, ?, ?)",
            ("signatures", "signature_fts", "signature_relationships"),
        )
        names = {row[0] for row in await cursor.fetchall()}
    assert names == {"signatures", "signature_fts", "signature_relationships"}


async def test_initialize_migrates_legacy_fts_table(tmp_path: Any) -> None:
    path = str(tmp_path / "legacy.db")
    repo = SQLiteThreatRepository(db_path=path)
    try:
        await repo.initialize()
        async with repo.pool.connection() as conn:
            await conn.execute("DROP TRIGGER IF EXISTS signatures_ai")
            await conn.execute("DROP TRIGGER IF EXISTS signatures_ad")
            await conn.execute("DROP TRIGGER IF EXISTS signatures_au")
            await conn.execute("DROP TABLE IF EXISTS signature_fts")
            await conn.execute(
                "CREATE VIRTUAL TABLE signature_fts USING fts5(signature_id UNINDEXED, payload_pattern, attacker_intent, content=signatures, content_rowid=rowid)"
            )
            await conn.commit()
    finally:
        await repo.close()

    migrated = SQLiteThreatRepository(db_path=path)
    try:
        await migrated.initialize()
        async with migrated.pool.connection() as conn:
            cursor = await conn.execute("PRAGMA table_info(signature_fts)")
            columns = [row[1] for row in await cursor.fetchall()]
        assert "target_tool" in columns
    finally:
        await migrated.close()


async def test_attacker_profile_roundtrip_and_merge(repo: SQLiteThreatRepository) -> None:
    profile = _profile()
    stored = await repo.upsert_attacker_profile(profile)
    assert stored.fingerprint == "fp-1"
    assert stored.targeted_tools == ["bash", "curl"]
    assert stored.total_attacks == 1

    merged = await repo.upsert_attacker_profile(profile)
    assert merged.total_attacks == 2
    fetched = await repo.get_attacker_profile("fp-1")
    assert fetched is not None
    assert fetched.total_attacks == 2
    assert fetched.associated_signatures == ["sig-1"]
    assert fetched.suspected_covert_channels == ["dns"]
    assert fetched.collective_name == "collective-alpha"
    assert fetched.collective_confidence == pytest.approx(0.4)


async def test_attacker_profile_missing_and_defaults(repo: SQLiteThreatRepository) -> None:
    assert await repo.get_attacker_profile("missing") is None
    fetched = await repo.upsert_attacker_profile(AttackerProfile(fingerprint="fp-default"))
    assert fetched.total_attacks == 1
    assert fetched.collective_confidence == 0.0
    assert fetched.collective_name is None


async def test_attacker_profile_upsert_rollback_on_error(repo: SQLiteThreatRepository) -> None:
    original = repo.pool.connection
    conn, connection_factory = _failing_connection()
    repo.pool.connection = connection_factory  # type: ignore[method-assign]
    try:
        with pytest.raises(RuntimeError, match="insert failed"):
            await repo.upsert_attacker_profile(_profile())
        conn.rollback.assert_awaited_once()
    finally:
        repo.pool.connection = original  # type: ignore[method-assign]
    assert await repo.get_attacker_profile("fp-1") is None


def test_row_to_swarm_context_maps_fields(repo: SQLiteThreatRepository) -> None:
    swarm_id = uuid.uuid4()
    row = (
        str(swarm_id),
        "swarm-beta",
        0.8,
        json.dumps(["agent-a"]),
        json.dumps(["http"]),
        "HTTP_BEACON",
        "shared endpoint",
        BASE.isoformat(),
        (BASE + timedelta(seconds=10)).isoformat(),
    )
    context = repo._row_to_swarm_context(row)
    assert context.swarm_id == swarm_id
    assert context.is_collective is True
    assert context.coordinating_agents == ["agent-a"]
    assert context.covert_channel_type == "HTTP_BEACON"


async def test_swarm_context_roundtrip(repo: SQLiteThreatRepository) -> None:
    context = _context()
    stored = await repo.upsert_swarm_context(context)
    assert stored.swarm_id == context.swarm_id
    fetched = await repo.get_swarm_context(context.swarm_id)
    assert fetched is not None
    assert fetched.collective_name == "swarm-alpha"
    assert fetched.coordinating_agents == ["agent-1"]
    assert fetched.deduction_rationale == "shared target"


async def test_swarm_context_missing(repo: SQLiteThreatRepository) -> None:
    assert await repo.get_swarm_context(uuid.uuid4()) is None


async def test_swarm_context_upsert_rollback_on_error(repo: SQLiteThreatRepository) -> None:
    original = repo.pool.connection
    conn, connection_factory = _failing_connection()
    context = _context()
    repo.pool.connection = connection_factory  # type: ignore[method-assign]
    try:
        with pytest.raises(RuntimeError, match="insert failed"):
            await repo.upsert_swarm_context(context)
        conn.rollback.assert_awaited_once()
    finally:
        repo.pool.connection = original  # type: ignore[method-assign]
    assert await repo.get_swarm_context(context.swarm_id) is None


async def test_find_swarm_by_agent_membership(repo: SQLiteThreatRepository) -> None:
    context = _context(coordinating_agents=["agent-1", "agent-2"])
    await repo.upsert_swarm_context(context)
    found = await repo.find_swarm_by_agent_or_fingerprint("agent-1", "")
    assert found is not None
    assert found.swarm_id == context.swarm_id


async def test_find_swarm_by_profile_fingerprint_lineage(repo: SQLiteThreatRepository) -> None:
    old = _context(last_detected=BASE + timedelta(minutes=1))
    recent = _context(last_detected=BASE + timedelta(minutes=5))
    await repo.upsert_swarm_context(old)
    await repo.upsert_swarm_context(recent)
    await repo.upsert_attacker_profile(
        _profile(swarm_memberships=[old.swarm_id, recent.swarm_id])
    )
    found = await repo.find_swarm_by_agent_or_fingerprint(None, "fp-1")
    assert found is not None
    assert found.swarm_id == recent.swarm_id


async def test_find_swarm_returns_none_when_unmatched(repo: SQLiteThreatRepository) -> None:
    assert await repo.find_swarm_by_agent_or_fingerprint(None, "") is None
    assert await repo.find_swarm_by_agent_or_fingerprint("ghost", "ghost-fp") is None


async def test_statistics_include_signatures_and_evictions(repo: SQLiteThreatRepository) -> None:
    stats = await repo.getStatistics()
    assert stats["totalSignatures"] == 0
    assert stats["evictionCount"] == 0
    assert stats["cacheHitRate"] == 0.0

    await repo.writeSignature({"payloadPattern": "curl evil", "targetTool": "execute_shell"})
    async with repo.pool.connection() as conn:
        await conn.execute(
            "CREATE TABLE IF NOT EXISTS graph_eviction_stats (run_at TEXT, ttl_evicted INTEGER, lfu_evicted INTEGER, total_evicted INTEGER, signatures_remaining INTEGER, duration_ms REAL)"
        )
        await conn.execute(
            "INSERT INTO graph_eviction_stats (ttl_evicted, lfu_evicted, total_evicted) VALUES (?, ?, ?)",
            (1, 2, 3),
        )
        await conn.commit()
    stats = await repo.getStatistics()
    assert stats["totalSignatures"] == 1
    assert stats["evictionCount"] == 3
    assert stats["avgMatchesPerSignature"] >= 0.0


async def test_blocked_executables_and_iocs_are_recorded(repo: SQLiteThreatRepository) -> None:
    await repo.addBlockedExecutable("/bin/sh")
    await repo.addBlockedIOC("198.51.100.77")
    async with repo.pool.connection() as conn:
        cursor = await conn.execute("SELECT COUNT(*) FROM blocked_executables")
        assert (await cursor.fetchone())[0] == 1
        cursor = await conn.execute("SELECT COUNT(*) FROM blocked_iocs")
        assert (await cursor.fetchone())[0] == 1

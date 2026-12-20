"""Regression tests for the FastAPI 0.168 upgrade of ``scripts/mock_app.py``.

The app is imported in a subprocess: importing it installs a process-wide
audit hook and a temporary database, so keeping it out of the pytest process
preserves audit-hook isolation for the rest of the suite.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture(autouse=True)
def _quiet_active_audit_hooks():
    """Let these tests spawn subprocesses even if an earlier test installed the
    global audit-hook bootstrap. The hook functions cannot be removed from
    ``sys.addaudithook``, but its managers can be disabled and restored.
    """
    from blackwall.audit import manager as audit_manager

    saved = [(manager, manager.enabled) for manager in audit_manager._active_managers]
    for manager, _ in saved:
        manager.enabled = False
    try:
        yield
    finally:
        for manager, enabled in saved:
            manager.enabled = enabled


def _run_in_subprocess(code: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-W", "error::DeprecationWarning", "-c", code],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )


def test_mock_app_imports_without_deprecated_on_event() -> None:
    result = _run_in_subprocess("import scripts.mock_app")

    assert result.returncode == 0, result.stderr
    assert "on_event is deprecated" not in result.stderr


def test_get_users_declares_query_with_annotated() -> None:
    result = _run_in_subprocess(
        "import inspect, scripts.mock_app as m; print(inspect.signature(m.get_users))"
    )

    assert result.returncode == 0, result.stderr
    signature = result.stdout.strip()
    assert "Annotated[str, Query(" in signature
    assert "username: str = Query(" not in signature


def test_lifespan_seeds_users_and_closes_pool_and_db() -> None:
    result = _run_in_subprocess(
        """
from pathlib import Path

from fastapi.testclient import TestClient
import scripts.mock_app as m

db_path = Path(m.demo_db_path)
assert db_path.exists(), "demo DB must exist before startup"

with TestClient(m.app) as client:
    # Startup ran: the pool is live and the seeded rows are readable.
    assert m.db_pool._initialized is True, "pool not initialized at startup"
    assert m.db_pool._pool is not None, "pool queue missing at startup"
    resp = client.get("/api/users", params={"username": "alice"})
    assert resp.status_code == 200, resp.text
    assert any(row["username"] == "alice" for row in resp.json()), resp.json()
    assert db_path.exists(), "demo DB must still exist during lifespan"

# Shutdown ran: connections released and the temp DB removed (not just atexit).
assert m.db_pool._initialized is False, "pool not marked closed on shutdown"
assert m.db_pool._pool is None, "pool connections not released on shutdown"
assert not db_path.exists(), "temporary DB not removed on shutdown"
print("LIFESPAN_OK")
"""
    )

    assert result.returncode == 0, result.stderr
    assert "LIFESPAN_OK" in result.stdout

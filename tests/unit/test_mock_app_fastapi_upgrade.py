"""Regression tests for the FastAPI 0.168 upgrade of ``scripts/mock_app.py``.

The app is imported in a subprocess: importing it installs a process-wide
audit hook and a temporary database, so keeping it out of the pytest process
preserves audit-hook isolation for the rest of the suite.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]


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

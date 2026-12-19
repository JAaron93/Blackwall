"""Branch-focused unit tests for ``blackwall.gateway.daemon``.

All process and clock interactions are replaced with in-test shims at the module
boundary. No real subprocesses, sockets, or process-group signals are ever
created, and the fake PID is only ever handed to a recording shim.
"""

from __future__ import annotations

import os
import signal
import subprocess
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import pytest

import blackwall.gateway.daemon as daemon_mod
from blackwall.gateway.daemon import (
    daemonize,
    is_blackwall_process,
    is_process_alive,
    read_pid_file,
    remove_pid_file,
    stop_daemon,
    write_pid_file,
)


class _OsShim:
    """Delegates to real ``os`` except for explicitly overridden members."""

    def __init__(self, **overrides: Any) -> None:
        self._overrides = overrides

    def __getattr__(self, name: str) -> Any:
        if name in self._overrides:
            return self._overrides[name]
        return getattr(os, name)


class _TimeShim:
    """Advances only when the test supplies a finite sequence of values."""

    def __init__(self, values: list[float] | None = None) -> None:
        self._values = iter(values) if values is not None else None
        self.sleeps: list[float] = []

    def time(self) -> float:
        if self._values is None:
            return 0.0
        return next(self._values, 999.0)

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)


class _SubprocessShim:
    SubprocessError = subprocess.SubprocessError

    def __init__(self, run: Any) -> None:
        self.run = run


class _SysShim:
    """Prevents ``sys.exit`` from terminating pytest and records stream flushes."""

    def __init__(self) -> None:
        self.stdout = MagicMock()
        self.stderr = MagicMock()
        self.stdin = MagicMock()
        self.exits: list[int] = []

    def exit(self, code: int) -> None:
        self.exits.append(code)
        raise SystemExit(code)


class _Result:
    def __init__(self, returncode: int, stdout: str) -> None:
        self.returncode = returncode
        self.stdout = stdout


def _raise_oserror(*args: Any, **kwargs: Any) -> Any:
    raise OSError("simulated fork failure")


class TestPidFileBranches:
    @pytest.mark.parametrize(
        ("pid", "expected_content"),
        [(4242, "4242\n"), (1, "1\n")],
    )
    def test_write_pid_file_with_explicit_pid(
        self, tmp_path: Path, pid: int, expected_content: str
    ) -> None:
        pid_file = tmp_path / "explicit.pid"
        write_pid_file(pid_file, pid)
        assert pid_file.read_text(encoding="utf-8") == expected_content

    def test_write_pid_file_defaults_to_shim_getpid(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(daemon_mod, "os", _OsShim(getpid=lambda: 4242))
        pid_file = tmp_path / "nested" / "implicit.pid"
        write_pid_file(pid_file)
        assert pid_file.read_text(encoding="utf-8") == "4242\n"
        assert read_pid_file(pid_file) == 4242

    @pytest.mark.parametrize(
        ("content", "expected"),
        [
            ("123\n", 123),
            ("  456  ", 456),
            ("", None),
            ("   ", None),
            ("abc", None),
            ("0", None),
            ("-7", None),
        ],
    )
    def test_read_pid_file_content_matrix(
        self, tmp_path: Path, content: str, expected: int | None
    ) -> None:
        pid_file = tmp_path / "matrix.pid"
        pid_file.write_text(content, encoding="utf-8")
        assert read_pid_file(pid_file) == expected

    def test_read_pid_file_missing_file(self, tmp_path: Path) -> None:
        assert read_pid_file(tmp_path / "absent.pid") is None

    def test_read_pid_file_oserror_is_non_fatal(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        pid_file = tmp_path / "unreadable.pid"
        pid_file.write_text("99\n", encoding="utf-8")
        monkeypatch.setattr(
            Path, "read_text", lambda self, **kwargs: (_ for _ in ()).throw(
                OSError("read denied")
            )
        )
        assert read_pid_file(pid_file) is None

    def test_remove_pid_file_absent_path_skips_unlink(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        unlink = MagicMock()
        monkeypatch.setattr(Path, "exists", lambda self: False)
        monkeypatch.setattr(Path, "unlink", unlink)

        remove_pid_file(tmp_path / "gone.pid")
        unlink.assert_not_called()

    def test_remove_pid_file_oserror_is_non_fatal(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        unlink = MagicMock(side_effect=OSError("unlink denied"))
        monkeypatch.setattr(Path, "exists", lambda self: True)
        monkeypatch.setattr(Path, "unlink", unlink)

        remove_pid_file(tmp_path / "stuck.pid")
        unlink.assert_called_once_with()


class TestProcessLivenessBranches:
    @pytest.mark.parametrize(
        ("pid", "waitpid_result", "kill_error", "expected", "expected_kills"),
        [
            (0, None, None, False, 0),
            (-5, None, None, False, 0),
            (321, (321, 0), None, False, 0),
            (321, (0, 0), None, True, 0),
            (321, (999, 0), None, True, 1),
            (321, ChildProcessError(), None, True, 1),
            (321, ChildProcessError(), PermissionError(), True, 1),
            (321, ChildProcessError(), ProcessLookupError(), False, 1),
            (321, ChildProcessError(), OSError("denied"), False, 1),
        ],
    )
    def test_is_process_alive_decision_matrix(
        self,
        monkeypatch: pytest.MonkeyPatch,
        pid: int,
        waitpid_result: Any,
        kill_error: Exception | None,
        expected: bool,
        expected_kills: int,
    ) -> None:
        kill_calls: list[tuple[int, int]] = []

        def waitpid(p: int, flags: int) -> tuple[int, int]:
            if waitpid_result is None:
                raise AssertionError("waitpid must not be called for this PID")
            if isinstance(waitpid_result, BaseException):
                raise waitpid_result
            return waitpid_result

        def kill(p: int, sig: int) -> None:
            kill_calls.append((p, sig))
            if kill_error is not None:
                raise kill_error

        monkeypatch.setattr(
            daemon_mod, "os", _OsShim(waitpid=waitpid, kill=kill)
        )
        assert is_process_alive(pid) is expected
        assert len(kill_calls) == expected_kills
        if expected_kills:
            assert kill_calls == [(321, 0)]


class TestBlackwallProcessDetection:
    @pytest.mark.parametrize(
        ("stdout", "returncode", "expected"),
        [
            ("/usr/local/bin/blackwall serve\n", 0, True),
            ("blackwall.exe --daemon\n", 0, True),
            ("python3 -m blackwall.cli serve\n", 0, True),
            ("/usr/bin/python -m blackwall\n", 0, True),
            ("poetry run blackwall serve\n", 0, True),
            ("uv run blackwall\n", 0, True),
            ("pipenv run blackwall\n", 0, True),
            ("/usr/local/bin/my-blackwall\n", 0, True),
            ("python3 script.py\n", 0, False),
            ("grep -rn blackwall /var/log\n", 0, False),
            ("vim src/blackwall/cli.py\n", 0, False),
            ("unbalanced' quote cmd\n", 0, False),
            ("", 0, False),
            ("python3 -m blackwall\n", 1, False),
        ],
    )
    def test_ps_fallback_identity_matrix(
        self,
        monkeypatch: pytest.MonkeyPatch,
        stdout: str,
        returncode: int,
        expected: bool,
    ) -> None:
        calls: list[list[str]] = []

        def run(argv: list[str], **kwargs: Any) -> _Result:
            calls.append(argv)
            return _Result(returncode, stdout)

        monkeypatch.setattr(Path, "exists", lambda self: False)
        monkeypatch.setattr(daemon_mod, "subprocess", _SubprocessShim(run))

        assert is_blackwall_process(321) is expected
        assert calls == [["ps", "-p", "321", "-o", "command="]]

    @pytest.mark.parametrize(
        "error",
        [OSError("ps missing"), subprocess.SubprocessError("ps timed out")],
    )
    def test_ps_failure_is_not_blackwall(
        self, monkeypatch: pytest.MonkeyPatch, error: Exception
    ) -> None:
        def run(argv: list[str], **kwargs: Any) -> _Result:
            raise error

        monkeypatch.setattr(Path, "exists", lambda self: False)
        monkeypatch.setattr(daemon_mod, "subprocess", _SubprocessShim(run))
        assert is_blackwall_process(321) is False

    def test_linux_proc_cmdline_is_used_without_ps(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(Path, "exists", lambda self: True)
        monkeypatch.setattr(
            Path,
            "read_bytes",
            lambda self: b"python3\x00-m\x00blackwall\x00serve\x00",
        )
        monkeypatch.setattr(
            daemon_mod,
            "subprocess",
            _SubprocessShim(lambda *a, **k: pytest.fail("ps must not run")),
        )
        assert is_blackwall_process(321) is True

    @pytest.mark.parametrize(
        ("raw", "expected", "ps_calls"),
        [
            (b"", False, 0),
            (b"\x00\x00", True, 1),
            (b"python3\x00script.py\x00", False, 0),
        ],
    )
    def test_linux_proc_cmdline_edge_cases(
        self,
        monkeypatch: pytest.MonkeyPatch,
        raw: bytes,
        expected: bool,
        ps_calls: int,
    ) -> None:
        calls: list[list[str]] = []

        def run(argv: list[str], **kwargs: Any) -> _Result:
            calls.append(argv)
            return _Result(0, "python3 -m blackwall\n")

        monkeypatch.setattr(Path, "exists", lambda self: True)
        monkeypatch.setattr(Path, "read_bytes", lambda self: raw)
        monkeypatch.setattr(daemon_mod, "subprocess", _SubprocessShim(run))
        assert is_blackwall_process(321) is expected
        assert len(calls) == ps_calls


class TestStopDaemonBranches:
    def _patch_stop_environment(
        self,
        monkeypatch: pytest.MonkeyPatch,
        kill_calls: list[tuple[int, int]],
        kill_error: Exception | None = None,
        clock: _TimeShim | None = None,
    ) -> None:
        def kill(pid: int, sig: int) -> None:
            kill_calls.append((pid, sig))
            if kill_error is not None:
                raise kill_error

        monkeypatch.setattr(daemon_mod, "os", _OsShim(kill=kill))
        monkeypatch.setattr(daemon_mod, "time", clock or _TimeShim())

    def test_missing_pid_file_is_already_stopped(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        pid_file = tmp_path / "missing.pid"
        kill_calls: list[tuple[int, int]] = []
        self._patch_stop_environment(monkeypatch, kill_calls)
        monkeypatch.setattr(
            daemon_mod,
            "is_process_alive",
            MagicMock(side_effect=AssertionError("must not probe")),
        )

        assert stop_daemon(pid_file) is True
        assert kill_calls == []

    @pytest.mark.parametrize("scenario", ["dead", "not_blackwall", "sigterm_failed"])
    def test_stop_daemon_early_return_paths(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        scenario: str,
    ) -> None:
        pid_file = tmp_path / "early.pid"
        pid_file.write_text("55555\n", encoding="utf-8")
        kill_error: Exception | None = (
            OSError("no permission") if scenario == "sigterm_failed" else None
        )
        kill_calls: list[tuple[int, int]] = []
        self._patch_stop_environment(monkeypatch, kill_calls, kill_error=kill_error)
        monkeypatch.setattr(
            daemon_mod,
            "is_process_alive",
            MagicMock(return_value=(scenario != "dead")),
        )
        monkeypatch.setattr(
            daemon_mod,
            "is_blackwall_process",
            MagicMock(return_value=(scenario != "not_blackwall")),
        )

        assert stop_daemon(pid_file) is True
        assert kill_calls == (
            [(55555, signal.SIGTERM)] if scenario == "sigterm_failed" else []
        )
        assert not pid_file.exists()

    def test_process_exits_during_grace_period(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        pid_file = tmp_path / "graceful.pid"
        pid_file.write_text("55555\n", encoding="utf-8")
        kill_calls: list[tuple[int, int]] = []
        clock = _TimeShim([0.0, 0.0])
        self._patch_stop_environment(monkeypatch, kill_calls, clock=clock)
        alive = MagicMock(side_effect=[True, False])
        monkeypatch.setattr(daemon_mod, "is_process_alive", alive)
        monkeypatch.setattr(
            daemon_mod, "is_blackwall_process", MagicMock(return_value=True)
        )

        assert stop_daemon(pid_file, timeout=1.0) is True
        assert kill_calls == [(55555, signal.SIGTERM)]
        assert alive.call_count == 2
        assert clock.sleeps == []
        assert not pid_file.exists()

    @pytest.mark.parametrize(
        ("alive_after_kill", "expected"),
        [(False, True), (True, False)],
    )
    def test_sigkill_escalation(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        alive_after_kill: bool,
        expected: bool,
    ) -> None:
        pid_file = tmp_path / "force.pid"
        pid_file.write_text("55555\n", encoding="utf-8")
        kill_calls: list[tuple[int, int]] = []
        clock = _TimeShim([0.0, 0.0, 0.2, 0.4, 0.6])
        self._patch_stop_environment(monkeypatch, kill_calls, clock=clock)
        alive = MagicMock(side_effect=[True, True, True, True, alive_after_kill])
        identity = MagicMock(return_value=True)
        monkeypatch.setattr(daemon_mod, "is_process_alive", alive)
        monkeypatch.setattr(daemon_mod, "is_blackwall_process", identity)

        assert stop_daemon(pid_file, timeout=0.5) is expected
        assert kill_calls == [
            (55555, signal.SIGTERM),
            (55555, signal.SIGKILL),
        ]
        assert clock.sleeps.count(0.1) == 3
        assert clock.sleeps.count(0.2) == 1
        assert alive.call_count == 5
        assert identity.call_count == 2
        assert not pid_file.exists()

    def test_process_lookup_error_on_sigkill_is_tolerated(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        pid_file = tmp_path / "vanished.pid"
        pid_file.write_text("55555\n", encoding="utf-8")
        kill_calls: list[tuple[int, int]] = []

        def kill(pid: int, sig: int) -> None:
            kill_calls.append((pid, sig))
            if sig == signal.SIGKILL:
                raise ProcessLookupError()

        clock = _TimeShim([0.0, 0.0, 0.2, 0.4, 0.6])
        monkeypatch.setattr(daemon_mod, "os", _OsShim(kill=kill))
        monkeypatch.setattr(daemon_mod, "time", clock)
        monkeypatch.setattr(
            daemon_mod,
            "is_process_alive",
            MagicMock(side_effect=[True, True, True, True, False]),
        )
        monkeypatch.setattr(
            daemon_mod, "is_blackwall_process", MagicMock(return_value=True)
        )

        assert stop_daemon(pid_file, timeout=0.5) is True
        assert kill_calls == [
            (55555, signal.SIGTERM),
            (55555, signal.SIGKILL),
        ]
        assert clock.sleeps.count(0.1) == 3
        assert clock.sleeps.count(0.2) == 0
        assert not pid_file.exists()

    def test_pid_reused_during_grace_period_skips_sigkill(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        pid_file = tmp_path / "reused.pid"
        pid_file.write_text("55555\n", encoding="utf-8")
        kill_calls: list[tuple[int, int]] = []
        clock = _TimeShim([0.0, 0.0, 0.2, 0.4])
        self._patch_stop_environment(monkeypatch, kill_calls, clock=clock)
        monkeypatch.setattr(
            daemon_mod, "is_process_alive", MagicMock(return_value=True)
        )
        identity = MagicMock(side_effect=[True, False])
        monkeypatch.setattr(daemon_mod, "is_blackwall_process", identity)

        assert stop_daemon(pid_file, timeout=0.5) is True
        assert kill_calls == [(55555, signal.SIGTERM)]
        assert identity.call_count == 2
        assert not pid_file.exists()


class TestDaemonizeBranches:
    def test_double_fork_success_writes_pid_and_redirects_streams(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        pid_file = tmp_path / "nested" / "daemon.pid"
        log_file = tmp_path / "logs" / "daemon.log"
        forks = iter([0, 0])
        dup2_calls: list[tuple[int, int]] = []

        def dup2(src: int, dst: int) -> None:
            dup2_calls.append((src, dst))

        shim = _OsShim(
            fork=lambda: next(forks),
            setsid=MagicMock(),
            umask=MagicMock(),
            dup2=dup2,
        )
        sys_shim = _SysShim()
        monkeypatch.setattr(daemon_mod, "os", shim)
        monkeypatch.setattr(daemon_mod, "sys", sys_shim)

        daemonize(pid_file, log_file)

        assert read_pid_file(pid_file) == os.getpid()
        assert log_file.exists()
        assert shim.setsid.call_count == 1
        shim.umask.assert_called_once_with(0o022)
        assert len(dup2_calls) == 3
        assert sys_shim.stdout.flush.call_count == 1
        assert sys_shim.stderr.flush.call_count == 1
        assert sys_shim.exits == []

    def test_first_fork_failure_raises_runtime_error(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        pid_file = tmp_path / "first.pid"
        monkeypatch.setattr(daemon_mod, "os", _OsShim(fork=_raise_oserror))

        with pytest.raises(RuntimeError, match="First fork failed"):
            daemonize(pid_file, tmp_path / "first.log")
        assert not pid_file.exists()

    def test_first_fork_parent_exits_before_setsid(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        pid_file = tmp_path / "parent1.pid"
        shim = _OsShim(fork=lambda: 4321, setsid=MagicMock())
        sys_shim = _SysShim()
        monkeypatch.setattr(daemon_mod, "os", shim)
        monkeypatch.setattr(daemon_mod, "sys", sys_shim)

        with pytest.raises(SystemExit) as exc_info:
            daemonize(pid_file, tmp_path / "parent1.log")

        assert exc_info.value.code == 0
        assert sys_shim.exits == [0]
        assert shim.setsid.call_count == 0
        assert not pid_file.exists()

    def test_second_fork_failure_raises_runtime_error(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        pid_file = tmp_path / "second.pid"
        outcomes: list[Any] = [0, OSError("second fork failed")]
        forks = iter(outcomes)

        def fork() -> int:
            result = next(forks)
            if isinstance(result, BaseException):
                raise result
            return result

        shim = _OsShim(fork=fork, setsid=MagicMock())
        monkeypatch.setattr(daemon_mod, "os", shim)

        with pytest.raises(RuntimeError, match="Second fork failed"):
            daemonize(pid_file, tmp_path / "second.log")
        assert shim.setsid.call_count == 1
        assert not pid_file.exists()

    def test_second_fork_parent_exits_before_writing_pid(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        pid_file = tmp_path / "parent2.pid"
        forks = iter([0, 9999])
        shim = _OsShim(fork=lambda: next(forks), setsid=MagicMock())
        sys_shim = _SysShim()
        monkeypatch.setattr(daemon_mod, "os", shim)
        monkeypatch.setattr(daemon_mod, "sys", sys_shim)

        with pytest.raises(SystemExit) as exc_info:
            daemonize(pid_file, tmp_path / "parent2.log")

        assert exc_info.value.code == 0
        assert sys_shim.exits == [0]
        assert shim.setsid.call_count == 1
        assert sys_shim.stdout.flush.call_count == 0
        assert not pid_file.exists()

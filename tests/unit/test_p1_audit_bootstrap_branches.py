"""Branch-focused unit tests for ``blackwall.audit.bootstrap`` (coverage task).

``sys.addaudithook`` registration is irreversible and must never pollute the
pytest process (`.agents/rules/testing_and_hygiene.md` §4). An autouse fixture
stubs ``sys.addaudithook`` and ``atexit.register`` at the module boundary and
resets module-level state so every test exercises an isolated interpreter-like
state. Only synthetic values and ``tmp_path`` fixtures are used; no source file
is modified and the function under test is never patched.
"""

from __future__ import annotations

import json
import os
import sys
from io import StringIO
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from blackwall.audit import bootstrap

S = bootstrap.BOOTSTRAP_START.encode("utf-8")
E = bootstrap.BOOTSTRAP_END.encode("utf-8")


@pytest.fixture(autouse=True)
def _isolate_bootstrap_state(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Reset module state and neutralize irreversible side effects per test."""
    monkeypatch.setattr(bootstrap, "_BOOTSTRAPPED", False)
    monkeypatch.setattr(bootstrap, "_GUARD_REGISTERED", False)
    monkeypatch.setattr(bootstrap.sys, "addaudithook", MagicMock())
    monkeypatch.setattr(bootstrap.atexit, "register", MagicMock())
    monkeypatch.setattr(Path, "home", lambda: tmp_path)


@pytest.fixture()
def site_dir(tmp_path: Path) -> Path:
    target = tmp_path / "site-packages"
    target.mkdir()
    return target


def _set_main_identity(
    monkeypatch: pytest.MonkeyPatch, file: str | None = None, package: str = ""
) -> None:
    """Emulate what the interpreter actually executes, independent of argv."""
    main_module = sys.modules["__main__"]
    monkeypatch.setattr(main_module, "__file__", file, raising=False)
    monkeypatch.setattr(main_module, "__package__", package, raising=False)


class TestDefaultDbPathAndSnippet:
    def test_default_db_path_follows_current_home(self, tmp_path: Path) -> None:
        assert bootstrap.default_db_path() == tmp_path / ".blackwall" / "audit.db"

    def test_snippet_is_marked_and_calls_bootstrap(self) -> None:
        snippet = bootstrap.generate_snippet()
        assert snippet.startswith(bootstrap.BOOTSTRAP_START)
        assert snippet.endswith(bootstrap.BOOTSTRAP_END + "\n")
        assert "from blackwall.audit.bootstrap import bootstrap_audit_hook" in snippet
        assert "bootstrap_audit_hook()" in snippet
        assert "except ImportError:" in snippet


class TestDiscoverSitePackages:
    def test_user_site_retained_and_purelib_deduped(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        user_site = tmp_path / "user-site"
        monkeypatch.setattr(
            bootstrap.site, "getusersitepackages", lambda: str(user_site)
        )
        monkeypatch.setattr(bootstrap.sys, "prefix", str(tmp_path / "venv"))
        monkeypatch.setattr(bootstrap.sys, "base_prefix", "/usr")
        monkeypatch.setattr(
            bootstrap.sysconfig, "get_paths", lambda: {"purelib": str(user_site)}
        )

        assert bootstrap.discover_site_packages() == [user_site.resolve()]

    def test_venv_purelib_included_alongside_user_site(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        user_site = tmp_path / "user-site"
        venv_site = tmp_path / "venv-site"
        monkeypatch.setattr(bootstrap.site, "getusersitepackages", lambda: str(user_site))
        monkeypatch.setattr(bootstrap.sys, "prefix", str(tmp_path / "venv"))
        monkeypatch.setattr(bootstrap.sys, "base_prefix", "/usr")
        monkeypatch.setattr(
            bootstrap.sysconfig, "get_paths", lambda: {"purelib": str(venv_site)}
        )

        assert bootstrap.discover_site_packages() == [
            user_site.resolve(),
            venv_site.resolve(),
        ]

    def test_no_venv_skips_purelib_lookup(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        user_site = tmp_path / "user-site"
        monkeypatch.setattr(bootstrap.site, "getusersitepackages", lambda: str(user_site))
        monkeypatch.setattr(bootstrap.sys, "prefix", "/usr")
        monkeypatch.setattr(bootstrap.sys, "base_prefix", "/usr")

        def _unexpected() -> dict[str, str]:
            raise AssertionError("purelib must not be consulted outside a venv")

        monkeypatch.setattr(bootstrap.sysconfig, "get_paths", _unexpected)
        assert bootstrap.discover_site_packages() == [user_site.resolve()]

    @pytest.mark.parametrize("error", [AttributeError, RuntimeError])
    def test_user_site_lookup_failure_is_tolerated(
        self, monkeypatch: pytest.MonkeyPatch, error: type[Exception]
    ) -> None:
        def _boom() -> str:
            raise error("synthetic lookup failure")

        monkeypatch.setattr(bootstrap.site, "getusersitepackages", _boom)
        monkeypatch.setattr(bootstrap.sys, "prefix", "/usr")
        monkeypatch.setattr(bootstrap.sys, "base_prefix", "/usr")
        assert bootstrap.discover_site_packages() == []

    def test_missing_purelib_key_is_skipped(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        user_site = tmp_path / "user-site"
        monkeypatch.setattr(bootstrap.site, "getusersitepackages", lambda: str(user_site))
        monkeypatch.setattr(bootstrap.sys, "prefix", str(tmp_path / "venv"))
        monkeypatch.setattr(bootstrap.sys, "base_prefix", "/usr")
        monkeypatch.setattr(bootstrap.sysconfig, "get_paths", dict)

        assert bootstrap.discover_site_packages() == [user_site.resolve()]


class TestBlockRegion:
    def test_no_start_marker_returns_none(self) -> None:
        assert bootstrap._block_region(b"nothing here") is None

    def test_start_without_end_returns_none(self) -> None:
        assert bootstrap._block_region(S + b"\nbody") is None

    def test_lf_separator_and_preceding_newline(self) -> None:
        data = b"prefix line\n" + S + b"\n" + E + b"\ntrailing"
        region = bootstrap._block_region(data)
        assert region is not None
        start, end = region
        assert data[:start] == b"prefix line\n"
        assert data[end:] == b"trailing"

    def test_cr_separator_and_cr_line_start(self) -> None:
        data = b"before\r" + S + b"\r" + E + b"\r" + b"after"
        region = bootstrap._block_region(data)
        assert region is not None
        start, end = region
        assert data[:start] == b"before\r"
        assert data[end:] == b"after"

    def test_mixed_separators_use_first_occurrence(self) -> None:
        data = S + b"\n" + E + b"\rPATCHED\nTAIL"
        region = bootstrap._block_region(data)
        assert region is not None
        start, end = region
        assert start == 0
        assert data[end:] == b"PATCHED\nTAIL"

    def test_region_at_eof_consumes_to_end(self) -> None:
        data = b"lead\n" + S + b"\n" + E
        assert bootstrap._block_region(data) == (5, len(data))


class TestManifest:
    def test_read_missing_file_returns_defaults(self, site_dir: Path) -> None:
        assert bootstrap._read_manifest(site_dir) == {
            "created": False,
            "inserted_separator": False,
        }

    @pytest.mark.parametrize("raw", ["{not json", ""])
    def test_read_invalid_json_returns_defaults(
        self, site_dir: Path, raw: str
    ) -> None:
        (site_dir / bootstrap.MANIFEST_NAME).write_text(raw, encoding="utf-8")
        assert bootstrap._read_manifest(site_dir) == {
            "created": False,
            "inserted_separator": False,
        }

    def test_read_oserror_returns_defaults(
        self, site_dir: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        (site_dir / bootstrap.MANIFEST_NAME).write_text("{}", encoding="utf-8")

        def _boom(*args: object, **kwargs: object) -> str:
            raise OSError("synthetic unreadable manifest")

        monkeypatch.setattr(Path, "read_text", _boom)
        assert bootstrap._read_manifest(site_dir) == {
            "created": False,
            "inserted_separator": False,
        }

    def test_read_valid_flags(self, site_dir: Path) -> None:
        payload = {"created": True, "inserted_separator": True}
        (site_dir / bootstrap.MANIFEST_NAME).write_text(
            json.dumps(payload), encoding="utf-8"
        )
        assert bootstrap._read_manifest(site_dir) == payload

    def test_read_missing_keys_default_to_false(self, site_dir: Path) -> None:
        (site_dir / bootstrap.MANIFEST_NAME).write_text("{}", encoding="utf-8")
        assert bootstrap._read_manifest(site_dir) == {
            "created": False,
            "inserted_separator": False,
        }

    def test_read_coerces_truthy_values(self, site_dir: Path) -> None:
        (site_dir / bootstrap.MANIFEST_NAME).write_text(
            json.dumps({"created": 1, "inserted_separator": "yes"}), encoding="utf-8"
        )
        assert bootstrap._read_manifest(site_dir) == {
            "created": True,
            "inserted_separator": True,
        }

    def test_write_manifest_content_and_mode(self, site_dir: Path) -> None:
        bootstrap._write_manifest(site_dir, True, False)
        path = site_dir / bootstrap.MANIFEST_NAME
        assert json.loads(path.read_text(encoding="utf-8")) == {
            "created": True,
            "inserted_separator": False,
        }
        assert path.stat().st_mode & 0o777 == 0o600


class TestInstallUninstallExtraBranches:
    def test_install_inserts_separator_when_existing_lacks_newline(
        self, site_dir: Path
    ) -> None:
        sitecustomize = site_dir / "sitecustomize.py"
        sitecustomize.write_bytes(b"VALUE=1")

        bootstrap.install_hook([site_dir])

        assert sitecustomize.read_bytes().startswith(b"VALUE=1\n" + S)
        assert bootstrap._read_manifest(site_dir) == {
            "created": False,
            "inserted_separator": True,
        }

    def test_uninstall_removes_inserted_separator(
        self, site_dir: Path
    ) -> None:
        sitecustomize = site_dir / "sitecustomize.py"
        sitecustomize.write_bytes(b"VALUE=1")

        bootstrap.install_hook([site_dir])
        bootstrap.uninstall_hook([site_dir])

        assert sitecustomize.read_bytes() == b"VALUE=1"

    def test_install_uses_discovery_when_targets_omitted(
        self, site_dir: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(bootstrap, "discover_site_packages", lambda: [site_dir])
        assert bootstrap.install_hook() == [site_dir]
        assert (site_dir / "sitecustomize.py").is_file()

    def test_uninstall_without_marker_is_noop(self, site_dir: Path) -> None:
        sitecustomize = site_dir / "sitecustomize.py"
        original = b"VALUE = 1\n"
        sitecustomize.write_bytes(original)

        assert bootstrap.uninstall_hook([site_dir]) == [site_dir]
        assert sitecustomize.read_bytes() == original

    def test_uninstall_missing_file_is_noop(self, site_dir: Path) -> None:
        assert bootstrap.uninstall_hook([site_dir]) == [site_dir]
        assert not (site_dir / "sitecustomize.py").exists()


class TestTrustedEntrypoints:
    def test_contains_expected_environment_entrypoints(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        scripts = tmp_path / "scripts"
        monkeypatch.setattr(
            bootstrap.sysconfig, "get_paths", lambda: {"scripts": str(scripts)}
        )

        entries = bootstrap._trusted_entrypoints()
        version = f"{sys.version_info.major}.{sys.version_info.minor}"
        for name in ("pip", "pip3", f"pip{version}", "blackwall"):
            assert os.path.realpath(str(scripts / name)) in entries
        assert os.path.realpath(str(Path(sys.prefix) / "bin" / "pip")) in entries

    def test_scripts_lookup_failure_still_returns_prefix_dirs(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def _boom() -> dict[str, str]:
            raise KeyError("scripts")

        monkeypatch.setattr(bootstrap.sysconfig, "get_paths", _boom)
        entries = bootstrap._trusted_entrypoints()
        assert entries
        assert os.path.realpath(str(Path(sys.prefix) / "bin" / "pip")) in entries

    def test_matches_trusted_and_untrusted_paths(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        scripts = tmp_path / "scripts"
        monkeypatch.setattr(
            bootstrap.sysconfig, "get_paths", lambda: {"scripts": str(scripts)}
        )
        assert bootstrap._matches_trusted_entrypoint(str(scripts / "pip")) is True
        assert bootstrap._matches_trusted_entrypoint(str(tmp_path / "payload.py")) is False


class TestIsExemptProcess:
    def test_trusted_main_file_is_exempt(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        scripts = tmp_path / "scripts"
        monkeypatch.setattr(
            bootstrap.sysconfig, "get_paths", lambda: {"scripts": str(scripts)}
        )
        _set_main_identity(monkeypatch, str(scripts / "pip"))
        assert bootstrap._is_exempt_process() is True

    @pytest.mark.parametrize(
        "package", ["pip", "build", "blackwall", "blackwall.cli", "pip.tools"]
    )
    def test_trusted_package_is_exempt(
        self, monkeypatch: pytest.MonkeyPatch, package: str
    ) -> None:
        _set_main_identity(monkeypatch, None, package)
        assert bootstrap._is_exempt_process() is True

    def test_untrusted_process_is_not_exempt(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        monkeypatch.setattr(
            bootstrap.sysconfig,
            "get_paths",
            lambda: {"scripts": str(tmp_path / "empty-scripts")},
        )
        _set_main_identity(monkeypatch, str(tmp_path / "payload.py"), "")
        assert bootstrap._is_exempt_process() is False


class TestRegisterCriticalGuard:
    def test_first_call_registers_guard(self) -> None:
        hook = bootstrap.sys.addaudithook
        assert bootstrap._GUARD_REGISTERED is False

        bootstrap._register_critical_guard()

        hook.assert_called_once_with(bootstrap._critical_bootstrap_guard)
        assert bootstrap._GUARD_REGISTERED is True

    def test_second_call_is_noop(self) -> None:
        hook = bootstrap.sys.addaudithook

        bootstrap._register_critical_guard()
        bootstrap._register_critical_guard()

        hook.assert_called_once_with(bootstrap._critical_bootstrap_guard)

    def test_pre_registered_guard_skips_registration(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        hook = bootstrap.sys.addaudithook
        monkeypatch.setattr(bootstrap, "_GUARD_REGISTERED", True)

        bootstrap._register_critical_guard()

        hook.assert_not_called()


class TestIsProtectedPath:
    @pytest.fixture(autouse=True)
    def _fixed_trusted(self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> str:
        trusted = os.path.realpath(str(tmp_path / "trusted" / "pip"))
        monkeypatch.setattr(bootstrap, "_trusted_entrypoints", lambda: {trusted})
        return trusted

    @pytest.mark.parametrize(
        ("raw", "expected"),
        [
            (123, False),
            (None, False),
            (b"/home/u/.blackwall/sitecustomize.py", True),
            ("/home/u/.zshrc", True),
            ("/home/u/.bash_profile", True),
            ("/home/u/.blackwall/blackwall_hook_bootstrap_manifest.json", True),
            ("/Users/u/Library/LaunchAgents/com.foo.plist", True),
            ("/tmp/com.foo.plist", False),
            ("/home/u/.blackwall/policy.yaml", True),
            ("/home/u/policy.yaml", False),
            ("/tmp/random.txt", False),
        ],
    )
    def test_protected_path_cases(self, raw: object, expected: bool) -> None:
        assert bootstrap._is_protected_path(raw) is expected

    def test_trusted_entrypoint_is_protected(self, _fixed_trusted: str) -> None:
        assert bootstrap._is_protected_path(_fixed_trusted) is True


class TestCriticalBootstrapGuard:
    @pytest.fixture()
    def paths(self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> tuple[str, str]:
        monkeypatch.setattr(bootstrap, "_trusted_entrypoints", lambda: set())
        return str(tmp_path / "sitecustomize.py"), str(tmp_path / "random.txt")

    @pytest.mark.parametrize("event", sorted(bootstrap._RAW_EXEC_EVENTS))
    def test_raw_exec_events_blocked(self, event: str) -> None:
        with pytest.raises(PermissionError, match="Raw process execution blocked"):
            bootstrap._critical_bootstrap_guard(event, ())

    @pytest.mark.parametrize("event", sorted(bootstrap._PATH_EVENTS))
    def test_path_event_with_protected_arg_blocked(
        self, event: str, paths: tuple[str, str]
    ) -> None:
        protected, _ = paths
        with pytest.raises(
            PermissionError, match="Protected bootstrap/persistence path change"
        ):
            bootstrap._critical_bootstrap_guard(event, (protected,))

    def test_path_event_without_protected_arg_allowed(
        self, paths: tuple[str, str]
    ) -> None:
        _, other = paths
        bootstrap._critical_bootstrap_guard("os.remove", (other,))

    def test_non_open_event_ignored(self) -> None:
        bootstrap._critical_bootstrap_guard("close", (1,))

    def test_open_without_args_ignored(self) -> None:
        bootstrap._critical_bootstrap_guard("open", ())

    def test_open_file_descriptor_ignored(self, paths: tuple[str, str]) -> None:
        bootstrap._critical_bootstrap_guard("open", (3, "w"))

    @pytest.mark.parametrize("mode", ["w", "a", "x", "+", "wb", "r+"])
    def test_write_modes_on_protected_path_blocked(
        self, paths: tuple[str, str], mode: str
    ) -> None:
        protected, _ = paths
        with pytest.raises(
            PermissionError, match="Protected bootstrap/persistence file write"
        ):
            bootstrap._critical_bootstrap_guard("open", (protected, mode))

    def test_bytes_write_mode_on_protected_path_blocked(
        self, paths: tuple[str, str]
    ) -> None:
        protected, _ = paths
        with pytest.raises(
            PermissionError, match="Protected bootstrap/persistence file write"
        ):
            bootstrap._critical_bootstrap_guard("open", (protected, b"w"))

    @pytest.mark.parametrize("mode", ["r", "rb", ""])
    def test_read_modes_on_protected_path_allowed(
        self, paths: tuple[str, str], mode: str
    ) -> None:
        protected, _ = paths
        bootstrap._critical_bootstrap_guard("open", (protected, mode))

    @pytest.mark.parametrize("flags", [os.O_WRONLY, os.O_RDWR])
    def test_write_flags_on_protected_path_blocked(
        self, paths: tuple[str, str], flags: int
    ) -> None:
        protected, _ = paths
        with pytest.raises(
            PermissionError, match="Protected bootstrap/persistence file write"
        ):
            bootstrap._critical_bootstrap_guard("open", (protected, None, flags))

    @pytest.mark.parametrize("flags", [os.O_RDONLY, os.O_CREAT])
    def test_non_write_flags_on_protected_path_allowed(
        self, paths: tuple[str, str], flags: int
    ) -> None:
        protected, _ = paths
        bootstrap._critical_bootstrap_guard("open", (protected, None, flags))

    def test_non_numeric_flags_allowed(self, paths: tuple[str, str]) -> None:
        protected, _ = paths
        bootstrap._critical_bootstrap_guard("open", (protected, None, None))

    def test_write_mode_on_unprotected_path_allowed(
        self, paths: tuple[str, str]
    ) -> None:
        _, other = paths
        bootstrap._critical_bootstrap_guard("open", (other, "w"))


class TestFailClosed:
    def test_writes_message_and_exits(self, monkeypatch: pytest.MonkeyPatch) -> None:
        buffer = StringIO()
        monkeypatch.setattr(bootstrap.sys, "stderr", buffer)
        with (
            patch.object(
                bootstrap.os, "_exit", side_effect=SystemExit(1)
            ) as exit_mock,
            pytest.raises(SystemExit),
        ):
            bootstrap._fail_closed("synthetic failure")
        exit_mock.assert_called_once_with(1)
        assert (
            "Blackwall audit hook failed to initialize: synthetic failure"
            in buffer.getvalue()
        )


class TestStopManager:
    def test_stop_is_called(self) -> None:
        manager = MagicMock()
        bootstrap._stop_manager(manager)
        manager.stop.assert_called_once_with()

    def test_stop_exception_is_swallowed(self) -> None:
        manager = MagicMock()
        manager.stop.side_effect = RuntimeError("synthetic shutdown failure")
        bootstrap._stop_manager(manager)


class TestBootstrapAuditHookExtraBranches:
    def test_already_bootstrapped_is_noop(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(bootstrap, "_BOOTSTRAPPED", True)
        with patch("blackwall.audit.manager.AuditHookManager") as manager_cls:
            bootstrap.bootstrap_audit_hook()
        manager_cls.assert_not_called()

    def test_active_manager_short_circuits(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from blackwall.audit import manager as manager_module

        active = MagicMock()
        active.enabled = True
        monkeypatch.setattr(manager_module, "_hook_registered", True)
        monkeypatch.setattr(manager_module, "_active_managers", [active])

        with patch("blackwall.audit.manager.AuditHookManager") as manager_cls:
            bootstrap.bootstrap_audit_hook()
        manager_cls.assert_not_called()
        assert bootstrap._BOOTSTRAPPED is True

    def test_dormant_manager_does_not_short_circuit(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from blackwall.audit import manager as manager_module

        dormant = MagicMock()
        dormant.enabled = False
        monkeypatch.setattr(manager_module, "_hook_registered", True)
        monkeypatch.setattr(manager_module, "_active_managers", [dormant])

        with patch("blackwall.audit.manager.AuditHookManager") as manager_cls:
            bootstrap.bootstrap_audit_hook()
        manager_cls.assert_called_once()


class TestHookStatus:
    def test_reports_installed_and_active(
        self, site_dir: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from blackwall.audit import manager as manager_module

        bootstrap.install_hook([site_dir])
        monkeypatch.setattr(bootstrap, "discover_site_packages", lambda: [site_dir])
        active = MagicMock()
        active.enabled = True
        monkeypatch.setattr(manager_module, "_hook_registered", True)
        monkeypatch.setattr(manager_module, "_active_managers", [active])

        status = bootstrap.hook_status()
        assert status == {
            "installed": True,
            "paths": [str(site_dir / "sitecustomize.py")],
            "active": True,
        }

    def test_reports_not_installed_and_inactive(
        self, site_dir: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from blackwall.audit import manager as manager_module

        (site_dir / "sitecustomize.py").write_bytes(b"VALUE = 1\n")
        monkeypatch.setattr(bootstrap, "discover_site_packages", lambda: [site_dir])
        monkeypatch.setattr(manager_module, "_hook_registered", False)

        status = bootstrap.hook_status()
        assert status == {"installed": False, "paths": [], "active": False}

    def test_missing_sitecustomize_excluded(
        self, site_dir: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(bootstrap, "discover_site_packages", lambda: [site_dir])
        status = bootstrap.hook_status()
        assert status["installed"] is False
        assert status["paths"] == []

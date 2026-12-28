"""Unit tests for TASK-F04 macOS release packaging and GitHub Actions workflow."""

from __future__ import annotations

import plistlib
import re
import stat
import subprocess
import sys
from pathlib import Path
from unittest.mock import patch

import pytest
import yaml

from scripts.packaging.package_macos import (
    ReleaseVersion,
    assemble_app_bundle,
    build_info_plist,
    build_jev_smoke_script,
    dmg_name_for_arch,
    normalize_release_version,
    verify_dependency_closure,
)
from scripts.packaging.release_notes import extract_release_notes

REPO_ROOT = Path(__file__).resolve().parents[3]
WORKFLOW_PATH = REPO_ROOT / ".github" / "workflows" / "release_packages.yml"
CHANGELOG_PATH = REPO_ROOT / "CHANGELOG.md"


class TestReleaseVersionNormalization:
    def test_rc_tag_normalizes_for_pep440_semver_and_macos_bundle(self) -> None:
        info = normalize_release_version("v3.0.0-rc.1", run_number=42)
        assert isinstance(info, ReleaseVersion)
        assert info.raw_tag == "v3.0.0-rc.1"
        assert info.pep440_version == "3.0.0rc1"
        assert info.semver_version == "3.0.0-rc.1"
        assert info.bundle_short_version == "3.0.0"
        assert info.bundle_version == "3.0.0.42"
        assert info.is_prerelease is True
        assert "v3.0.0-rc.1" in info.release_title

    def test_pep440_rc_version_normalizes_cleanly(self) -> None:
        info = normalize_release_version("3.0.0rc1")
        assert info.pep440_version == "3.0.0rc1"
        assert info.semver_version == "3.0.0-rc.1"
        assert info.bundle_short_version == "3.0.0"
        assert info.is_prerelease is True

    def test_stable_tag_normalizes_with_stable_title(self) -> None:
        info = normalize_release_version("v3.0.0")
        assert info.pep440_version == "3.0.0"
        assert info.semver_version == "3.0.0"
        assert info.bundle_short_version == "3.0.0"
        assert info.bundle_version == "3.0.0"
        assert info.is_prerelease is False
        assert info.release_title == "Blackwall v3.0.0 (Stable)"

    @pytest.mark.parametrize("bad", ["", "   ", "v3-stable", "3.1-stable", "latest"])
    def test_invalid_tags_raise_value_error(self, bad: str) -> None:
        with pytest.raises(ValueError):
            normalize_release_version(bad)


class TestArchAndBundleAssembly:
    def test_arch_to_dmg_name_mapping(self) -> None:
        assert dmg_name_for_arch("x86_64") == "Blackwall-Intel.dmg"
        assert dmg_name_for_arch("arm64") == "Blackwall-AppleSilicon.dmg"

    @pytest.mark.parametrize("bad_arch", ["win32", "windows", "x86", "amd64"])
    def test_unsupported_or_windows_arch_rejected(self, bad_arch: str) -> None:
        with pytest.raises(ValueError):
            dmg_name_for_arch(bad_arch)

    def test_info_plist_contains_required_macos_keys(self) -> None:
        info = normalize_release_version("v3.0.0-rc.1", run_number=7)
        plist_bytes = build_info_plist(info)
        parsed = plistlib.loads(plist_bytes)
        assert parsed["CFBundleIdentifier"] == "com.blackwall.app"
        assert parsed["CFBundleExecutable"] == "BlackwallApp"
        assert parsed["CFBundleShortVersionString"] == "3.0.0"
        assert parsed["CFBundleVersion"] == "3.0.0.7"
        assert parsed["LSUIElement"] is True
        assert parsed["LSMinimumSystemVersion"] == "13.0"
        assert "CFBundleIconFile" not in parsed

        with_icon = plistlib.loads(build_info_plist(info, icon_name="Blackwall"))
        assert with_icon["CFBundleIconFile"] == "Blackwall"

    def test_assemble_app_bundle_embeds_icns_icon(self, tmp_path: Path) -> None:
        icon_file = REPO_ROOT / "macos" / "BlackwallApp" / "Resources" / "Blackwall.icns"
        assert icon_file.is_file()
        assert icon_file.read_bytes()[:4] == b"icns"

        swift_bin = tmp_path / "BlackwallApp"
        swift_bin.write_bytes(b"#!/bin/sh\nexit 0\n")
        py_runtime = tmp_path / "python_dist"
        (py_runtime / "bin").mkdir(parents=True)
        (py_runtime / "bin" / "python3").write_bytes(b"\xcf\xfa\xed\xfe\x00\x00\x00\x00")

        app_path = tmp_path / "Blackwall.app"
        assemble_app_bundle(
            swift_bin,
            py_runtime,
            app_path,
            normalize_release_version("v3.0.0-rc.1"),
            icon_path=icon_file,
        )
        bundled_icon = app_path / "Contents" / "Resources" / "Blackwall.icns"
        assert bundled_icon.is_file()
        assert bundled_icon.read_bytes()[:4] == b"icns"
        plist = plistlib.loads((app_path / "Contents" / "Info.plist").read_bytes())
        assert plist["CFBundleIconFile"] == "Blackwall"

    def test_assemble_app_bundle_embeds_menu_bar_template_icon(
        self, tmp_path: Path
    ) -> None:
        menu_bar_icon = (
            REPO_ROOT / "macos" / "BlackwallApp" / "Resources" / "MenuBarIconTemplate.png"
        )
        assert menu_bar_icon.is_file()
        assert menu_bar_icon.read_bytes()[:8] == b"\x89PNG\r\n\x1a\n"

        swift_bin = tmp_path / "BlackwallApp"
        swift_bin.write_bytes(b"#!/bin/sh\nexit 0\n")
        py_runtime = tmp_path / "python_dist"
        (py_runtime / "bin").mkdir(parents=True)
        (py_runtime / "bin" / "python3").write_bytes(b"\xcf\xfa\xed\xfe\x00\x00\x00\x00")

        app_path = tmp_path / "Blackwall.app"
        assemble_app_bundle(
            swift_bin,
            py_runtime,
            app_path,
            normalize_release_version("v3.0.0-rc.1"),
            menu_bar_icon_path=menu_bar_icon,
        )
        bundled_icon = app_path / "Contents" / "Resources" / "MenuBarIconTemplate.png"
        assert bundled_icon.is_file()
        assert bundled_icon.read_bytes() == menu_bar_icon.read_bytes()
        plist = plistlib.loads((app_path / "Contents" / "Info.plist").read_bytes())
        assert "CFBundleIconFile" not in plist

    def test_assemble_app_bundle_embeds_notification_badge_resources(
        self, tmp_path: Path
    ) -> None:
        resources = REPO_ROOT / "macos" / "BlackwallApp" / "Resources"
        blocked = resources / "NotifyBlocked.png"
        quarantine = resources / "NotifyQuarantine.png"
        assert blocked.is_file()
        assert blocked.read_bytes()[:8] == b"\x89PNG\r\n\x1a\n"
        assert quarantine.is_file()
        assert quarantine.read_bytes()[:8] == b"\x89PNG\r\n\x1a\n"

        swift_bin = tmp_path / "BlackwallApp"
        swift_bin.write_bytes(b"#!/bin/sh\nexit 0\n")
        py_runtime = tmp_path / "python_dist"
        (py_runtime / "bin").mkdir(parents=True)
        (py_runtime / "bin" / "python3").write_bytes(b"\xcf\xfa\xed\xfe\x00\x00\x00\x00")

        app_path = tmp_path / "Blackwall.app"
        assemble_app_bundle(
            swift_bin,
            py_runtime,
            app_path,
            normalize_release_version("v3.0.0-rc.1"),
            extra_resources=(blocked, quarantine),
        )
        assert (app_path / "Contents" / "Resources" / "NotifyBlocked.png").read_bytes() == blocked.read_bytes()
        assert (app_path / "Contents" / "Resources" / "NotifyQuarantine.png").read_bytes() == quarantine.read_bytes()
        plist = plistlib.loads((app_path / "Contents" / "Info.plist").read_bytes())
        assert "CFBundleIconFile" not in plist

        missing = tmp_path / "missing-badge.png"
        with pytest.raises(FileNotFoundError, match="Resource file not found"):
            assemble_app_bundle(
                swift_bin,
                py_runtime,
                app_path,
                normalize_release_version("v3.0.0-rc.1"),
                extra_resources=(missing,),
            )

    def test_dmg_branding_assets_exist_and_create_dmg_stages_them(
        self, tmp_path: Path
    ) -> None:
        from scripts.packaging import package_macos

        resources = REPO_ROOT / "macos" / "BlackwallApp" / "Resources"
        bg_path = resources / "dmg-background.png"
        vol_icon_path = resources / "VolumeIcon.icns"
        vol_src_path = resources / "VolumeIcon-1024.png"

        assert bg_path.is_file()
        assert bg_path.read_bytes()[:8] == b"\x89PNG\r\n\x1a\n"
        assert vol_src_path.is_file()
        assert vol_src_path.read_bytes()[:8] == b"\x89PNG\r\n\x1a\n"
        assert vol_icon_path.is_file()
        assert vol_icon_path.read_bytes()[:4] == b"icns"

        app_path = tmp_path / "Blackwall.app"
        app_path.mkdir()
        (app_path / "placeholder").write_text("ok", encoding="utf-8")
        dmg_path = tmp_path / "Blackwall-Intel.dmg"

        recorded: list[list[str]] = []
        staged_files: dict[str, bool] = {}

        def _fake_run(cmd: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
            recorded.append(cmd)
            if cmd[:2] == ["hdiutil", "create"]:
                src_idx = cmd.index("-srcfolder") + 1
                staging = Path(cmd[src_idx])
                staged_files["bg"] = (staging / ".background" / bg_path.name).is_file()
                staged_files["vol_icon"] = (staging / ".VolumeIcon.icns").is_file()
                staged_files["apps"] = (staging / "Applications").is_symlink()
                out_path = Path(cmd[-1])
                out_path.write_bytes(b"fake-rw-dmg")
            elif cmd[:2] == ["hdiutil", "convert"]:
                out_idx = cmd.index("-o") + 1
                Path(cmd[out_idx]).write_bytes(b"fake-udzo-dmg")
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        with (
            patch.object(package_macos.subprocess, "run", side_effect=_fake_run),
            patch.object(package_macos, "_apply_dmg_volume_branding") as mock_brand,
        ):
            built_dmg, sha_path = package_macos.create_dmg(
                app_path,
                dmg_path,
                background_path=bg_path,
                volume_icon_path=vol_icon_path,
            )

        assert built_dmg == dmg_path
        assert dmg_path.is_file()
        assert sha_path.is_file()
        assert staged_files == {"bg": True, "vol_icon": True, "apps": True}
        assert any(cmd[:2] == ["hdiutil", "create"] and "UDRW" in cmd for cmd in recorded)
        assert any(cmd[:2] == ["hdiutil", "attach"] for cmd in recorded)
        assert any(cmd[:2] == ["hdiutil", "detach"] for cmd in recorded)
        assert any(cmd[:2] == ["hdiutil", "convert"] and "UDZO" in cmd for cmd in recorded)
        mock_brand.assert_called_once()

    def test_create_dmg_fails_fast_on_missing_branding_assets(
        self, tmp_path: Path
    ) -> None:
        from scripts.packaging import package_macos

        app_path = tmp_path / "Blackwall.app"
        app_path.mkdir()
        dmg_path = tmp_path / "Blackwall.dmg"
        missing = tmp_path / "missing.png"

        with pytest.raises(FileNotFoundError, match="background"):
            package_macos.create_dmg(app_path, dmg_path, background_path=missing)
        with pytest.raises(FileNotFoundError, match="Volume icon"):
            package_macos.create_dmg(app_path, dmg_path, volume_icon_path=missing)

    def test_dmg_branding_detaches_even_when_branding_step_fails(
        self, tmp_path: Path
    ) -> None:
        from scripts.packaging import package_macos

        bg_path = REPO_ROOT / "macos" / "BlackwallApp" / "Resources" / "dmg-background.png"
        app_path = tmp_path / "Blackwall.app"
        app_path.mkdir()
        dmg_path = tmp_path / "Blackwall-AppleSilicon.dmg"
        detached = False

        def _fake_run(cmd: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
            nonlocal detached
            if cmd[:2] == ["hdiutil", "create"]:
                Path(cmd[-1]).write_bytes(b"rw")
            elif cmd[:2] == ["hdiutil", "detach"]:
                detached = True
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        with (
            patch.object(package_macos.subprocess, "run", side_effect=_fake_run),
            patch.object(
                package_macos,
                "_apply_dmg_volume_branding",
                side_effect=RuntimeError("boom"),
            ),
            pytest.raises(RuntimeError, match="boom"),
        ):
            package_macos.create_dmg(app_path, dmg_path, background_path=bg_path)

        assert detached is True

    def test_apply_dmg_volume_branding_uses_argv_and_graceful_finder_fallback(
        self, tmp_path: Path
    ) -> None:
        from scripts.packaging import package_macos

        mnt = tmp_path / "mnt"
        mnt.mkdir()
        (mnt / ".VolumeIcon.icns").write_bytes(b"icns")
        (mnt / ".background").mkdir()
        (mnt / ".background" / "dmg-background.png").write_bytes(b"\x89PNG\r\n\x1a\n")

        calls: list[list[str]] = []

        def _fake_run(cmd: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
            calls.append(cmd)
            if cmd[0] == "osascript":
                raise subprocess.TimeoutExpired(cmd, timeout=30)
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        with (
            patch.object(package_macos.shutil, "which", return_value="/usr/bin/SetFile"),
            patch.object(package_macos.subprocess, "run", side_effect=_fake_run),
        ):
            package_macos._apply_dmg_volume_branding(
                mnt,
                app_name="Blackwall.app",
                background_name="dmg-background.png",
                has_volume_icon=True,
            )

        assert any(
            Path(cmd[0]).name == "SetFile" and "-a" in cmd and "C" in cmd for cmd in calls
        )
        osa_calls = [cmd for cmd in calls if cmd[0] == "osascript"]
        assert len(osa_calls) == 1
        osa_cmd = osa_calls[0]
        assert str(mnt) in osa_cmd[-3:]
        assert "Blackwall.app" in osa_cmd[-3:]
        assert "dmg-background.png" in osa_cmd[-3:]

        # Custom volume icon attribute must be applied *after* Finder layout.
        osa_idx = next(i for i, cmd in enumerate(calls) if cmd[0] == "osascript")
        vol_attr_idx = next(
            i
            for i, cmd in enumerate(calls)
            if Path(cmd[0]).name == "SetFile" and "-a" in cmd and "C" in cmd
        )
        assert vol_attr_idx > osa_idx

    def test_assemble_app_bundle_and_verify_clean_closure(self, tmp_path: Path) -> None:
        swift_bin = tmp_path / "BlackwallApp"
        swift_bin.write_bytes(b"#!/bin/sh\nexit 0\n")

        py_runtime = tmp_path / "python_dist"
        (py_runtime / "bin").mkdir(parents=True)
        (py_runtime / "lib" / "python3.14" / "site-packages" / "blackwall").mkdir(
            parents=True
        )
        (py_runtime / "bin" / "python3").write_bytes(b"#!/bin/sh\nexit 0\n")
        (py_runtime / "bin" / "python3").chmod(0o755)
        (
            py_runtime
            / "lib"
            / "python3.14"
            / "site-packages"
            / "blackwall"
            / "__init__.py"
        ).write_text('__version__ = "3.0.0rc1"\n', encoding="utf-8")

        app_path = tmp_path / "dist" / "Blackwall.app"
        version = normalize_release_version("v3.0.0-rc.1")
        built = assemble_app_bundle(swift_bin, py_runtime, app_path, version)

        assert built == app_path
        assert (app_path / "Contents" / "Info.plist").is_file()
        assert (app_path / "Contents" / "MacOS" / "BlackwallApp").is_file()
        cli_wrapper = app_path / "Contents" / "MacOS" / "blackwall"
        assert cli_wrapper.is_file()
        assert stat.S_IMODE(cli_wrapper.stat().st_mode) & stat.S_IXUSR
        assert "python3" in cli_wrapper.read_text(encoding="utf-8")
        assert "PYTHONDONTWRITEBYTECODE=1" in cli_wrapper.read_text(encoding="utf-8")

        verified = verify_dependency_closure(app_path)
        assert any("Info.plist" in item for item in verified)

    def test_assemble_prunes_cpython_windows_stubs_automatically(
        self, tmp_path: Path
    ) -> None:
        swift_bin = tmp_path / "BlackwallApp"
        swift_bin.write_bytes(b"#!/bin/sh\nexit 0\n")

        py_runtime = tmp_path / "python_dist"
        (py_runtime / "bin").mkdir(parents=True)
        (py_runtime / "bin" / "python3").write_bytes(b"\xcf\xfa\xed\xfe\x00\x00\x00\x00")
        macholib = py_runtime / "lib" / "python3.14" / "ctypes" / "macholib"
        macholib.mkdir(parents=True)
        (macholib / "fetch_macholib.bat").write_text("@echo off\n", encoding="utf-8")
        distlib = py_runtime / "lib" / "python3.14" / "site-packages" / "pip" / "_vendor" / "distlib"
        distlib.mkdir(parents=True)
        (distlib / "w64.exe").write_bytes(b"MZ")

        app_path = tmp_path / "Blackwall.app"
        assemble_app_bundle(
            swift_bin, py_runtime, app_path, normalize_release_version("v3.0.0-rc.1")
        )
        verified = verify_dependency_closure(app_path)
        assert not any(item.endswith((".bat", ".exe")) for item in verified)

    @pytest.mark.parametrize(
        "forbidden_relpath",
        [
            "Contents/Resources/node",
            "Contents/Resources/python/lib/node_modules/pkg/index.js",
            "Contents/Resources/python/bin/npm",
            "Contents/Resources/Blackwall.exe",
            "Contents/Resources/installer.msi",
        ],
    )
    def test_verify_dependency_closure_rejects_non_python_and_windows_artifacts(
        self, tmp_path: Path, forbidden_relpath: str
    ) -> None:
        swift_bin = tmp_path / "BlackwallApp"
        swift_bin.write_bytes(b"#!/bin/sh\nexit 0\n")
        py_runtime = tmp_path / "python_dist"
        (py_runtime / "bin").mkdir(parents=True)
        (py_runtime / "bin" / "python3").write_bytes(b"\xcf\xfa\xed\xfe\x00\x00\x00\x00")

        app_path = tmp_path / "Blackwall.app"
        assemble_app_bundle(
            swift_bin, py_runtime, app_path, normalize_release_version("v3.0.0-rc.1")
        )
        bad_file = app_path / forbidden_relpath
        bad_file.parent.mkdir(parents=True, exist_ok=True)
        bad_file.write_text("forbidden", encoding="utf-8")

        with pytest.raises(RuntimeError):
            verify_dependency_closure(app_path)


class TestJevSmokeScriptAndReleaseNotes:
    def test_jev_smoke_script_avoids_removed_env_var_and_runs_in_process(
        self,
    ) -> None:
        script = build_jev_smoke_script()
        assert "BW_SEMANTIC_BACKEND" not in script
        assert "JevTriageBackend" in script
        assert "SyncResolver" in script
        assert "MockTransport" in script

        # Execute the generated smoke script in a clean subprocess
        proc = subprocess.run(
            [sys.executable, "-c", script],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, proc.stderr or proc.stdout
        assert "PACKAGED_JEV_SMOKE_OK" in proc.stdout

    def test_extract_release_notes_matches_rc_and_stable_sections(self) -> None:
        assert CHANGELOG_PATH.is_file()
        text = CHANGELOG_PATH.read_text(encoding="utf-8")
        notes = extract_release_notes(text, "v3.0.0-rc.1", signing_mode="ad-hoc")
        assert "MCP Gateway" in notes
        assert "Jev" in notes
        assert "Breaking Changes" in notes
        assert "Open Anyway" in notes
        assert "shasum -a 256" in notes


class TestGitHubReleaseWorkflowContract:
    def test_workflow_targets_macos_intel_and_arm64_without_windows(self) -> None:
        assert WORKFLOW_PATH.is_file()
        raw = WORKFLOW_PATH.read_text(encoding="utf-8")
        workflow = yaml.safe_load(raw)

        # PyYAML parses unquoted 'on:' as boolean True
        triggers = workflow.get("on") or workflow.get(True)
        assert isinstance(triggers, dict)
        assert "push" in triggers
        assert "v*" in triggers["push"]["tags"]
        assert "workflow_dispatch" in triggers

        jobs = workflow["jobs"]
        build_job = jobs["build"]
        matrix_entries = build_job["strategy"]["matrix"]["include"]
        runners = {entry["runs_on"] for entry in matrix_entries}
        artifacts = {entry["artifact"] for entry in matrix_entries}

        assert runners == {"macos-15-intel", "macos-15"}
        assert artifacts == {"Blackwall-Intel.dmg", "Blackwall-AppleSilicon.dmg"}

        lowered = raw.lower()
        assert "windows-latest" not in lowered
        assert ".exe" not in lowered
        assert ".msi" not in lowered

        release_job = jobs["release"]
        assert "needs" in release_job
        assert "build" in release_job["needs"]
        steps_text = "\n".join(str(step) for step in release_job["steps"])
        assert "prerelease" in steps_text
        assert "release_notes.py" in steps_text
        assert "MACOS_SIGNING_CERT_P12" in raw
        assert "APPLE_NOTARY_KEY_P8" in raw

    def test_workflow_pins_actions_to_full_shas_and_avoids_run_interpolation(
        self,
    ) -> None:
        raw = WORKFLOW_PATH.read_text(encoding="utf-8")
        workflow = yaml.safe_load(raw)
        sha_ref = re.compile(r"^[a-zA-Z0-9_.-]+/[a-zA-Z0-9_.-]+@[0-9a-f]{40}$")

        for job in workflow["jobs"].values():
            for step in job["steps"]:
                if "uses" in step:
                    assert sha_ref.match(step["uses"]), (
                        f"Action must be pinned to 40-char commit SHA: {step['uses']}"
                    )
                if "run" in step:
                    assert "${{" not in step["run"], (
                        f"Do not interpolate GitHub expressions in run script: {step.get('name')}"
                    )

        # Checksum must be refreshed after stapler staple modifies DMG bytes
        staple_idx = raw.index("xcrun stapler staple")
        refresh_idx = raw.index("shasum -a 256", staple_idx)
        assert refresh_idx > staple_idx

        # Least-privilege permissions: read at top-level/build, write only on release
        assert workflow["permissions"] == {"contents": "read"}
        assert workflow["jobs"]["release"]["permissions"] == {"contents": "write"}

        # RAW_TAG must be exported for Python subprocess validation
        assert "export RAW_TAG" in raw

        # Tagged releases default to free ad-hoc signing when Developer ID secrets
        # are unset, fail closed on partial Developer ID config, disclose signing mode
        # in release notes, and only publish on push tag events.
        assert "signing_mode=ad-hoc" in raw
        assert "--signing-mode" in raw
        assert "--icon macos/BlackwallApp/Resources/Blackwall.icns" in raw
        assert (
            "--menu-bar-icon macos/BlackwallApp/Resources/MenuBarIconTemplate.png" in raw
        )
        assert "--resource macos/BlackwallApp/Resources/NotifyBlocked.png" in raw
        assert "--resource macos/BlackwallApp/Resources/NotifyQuarantine.png" in raw
        assert (
            "--dmg-background macos/BlackwallApp/Resources/dmg-background.png" in raw
        )
        assert "--volume-icon macos/BlackwallApp/Resources/VolumeIcon.icns" in raw
        assert "--require-hashes" in raw
        assert "--no-hashes" not in raw
        assert "Developer ID signing secrets are required for tagged releases" not in raw
        assert (
            workflow["jobs"]["release"]["if"]
            == "github.event_name == 'push' && startsWith(github.ref, 'refs/tags/v')"
        )

    def test_entitlements_and_signing_order_preserve_hardened_runtime(
        self, tmp_path: Path
    ) -> None:
        from scripts.packaging import package_macos

        entitlements = plistlib.loads(
            (REPO_ROOT / "scripts" / "packaging" / "entitlements.plist").read_bytes()
        )
        assert "com.apple.security.cs.disable-library-validation" not in entitlements
        assert (
            "com.apple.security.cs.allow-unsigned-executable-memory"
            not in entitlements
        )

        swift_bin = tmp_path / "BlackwallApp"
        swift_bin.write_bytes(b"#!/bin/sh\nexit 0\n")
        py_runtime = tmp_path / "python_dist"
        (py_runtime / "bin").mkdir(parents=True)
        (py_runtime / "bin" / "python3").write_bytes(b"\xcf\xfa\xed\xfe\x00\x00\x00\x00")

        app_path = tmp_path / "Blackwall.app"
        package_macos.assemble_app_bundle(
            swift_bin,
            py_runtime,
            app_path,
            normalize_release_version("v3.0.0-rc.1"),
        )

        calls: list[tuple[str, object]] = []
        ent_path = REPO_ROOT / "scripts" / "packaging" / "entitlements.plist"

        def _fake_codesign(target: Path, identity: str, **kwargs: object) -> None:
            calls.append((target.name, kwargs.get("entitlements")))

        with patch.object(package_macos, "_codesign_target", side_effect=_fake_codesign):
            package_macos.sign_macos_bundle(
                app_path, identity="Developer ID Application: Test", entitlements=ent_path
            )

        by_name = dict(calls)
        assert by_name["BlackwallApp"] is None
        assert by_name["Blackwall.app"] is None
        assert by_name["python3"] == ent_path

        events: list[str] = []
        out_dir = tmp_path / "out"
        with (
            patch.object(package_macos.sys, "platform", "darwin"),
            patch.object(package_macos, "assemble_app_bundle", return_value=app_path),
            patch.object(package_macos, "verify_dependency_closure", return_value=[]),
            patch.object(
                package_macos,
                "run_packaged_jev_smoke_test",
                side_effect=lambda _p: events.append("smoke"),
            ),
            patch.object(
                package_macos,
                "sign_macos_bundle",
                side_effect=lambda *_a, **_kw: events.append("sign"),
            ),
            patch.object(
                package_macos,
                "create_dmg",
                return_value=(out_dir / "Blackwall-Intel.dmg", out_dir / "Blackwall-Intel.dmg.sha256"),
            ),
        ):
            rc = package_macos.main(
                [
                    "--arch",
                    "x86_64",
                    "--tag",
                    "v3.0.0-rc.1",
                    "--swift-binary",
                    str(swift_bin),
                    "--python-runtime",
                    str(py_runtime),
                    "--output-dir",
                    str(out_dir),
                ]
            )
            assert rc == 0
        assert events == ["smoke", "sign"]

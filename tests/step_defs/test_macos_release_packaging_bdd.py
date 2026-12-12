"""BDD step definitions for tests/features/macos_release_packaging.feature (TASK-F04)."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
import yaml
from pytest_bdd import given, parsers, scenarios, then, when

from scripts.packaging.package_macos import (
    ReleaseVersion,
    assemble_app_bundle,
    build_jev_smoke_script,
    dmg_name_for_arch,
    normalize_release_version,
    verify_dependency_closure,
)

scenarios("../features/macos_release_packaging.feature")

REPO_ROOT = Path(__file__).resolve().parents[2]
WORKFLOW_PATH = REPO_ROOT / ".github" / "workflows" / "release_packages.yml"


class PackagingBDDState:
    def __init__(self) -> None:
        self.tag: str = ""
        self.version: ReleaseVersion | None = None
        self.arch: str = ""
        self.app_path: Path | None = None
        self.verified_files: list[str] = []
        self.error: BaseException | None = None
        self.workflow_raw: str = ""
        self.workflow_data: dict[str, Any] = {}


@pytest.fixture()
def state() -> PackagingBDDState:
    return PackagingBDDState()


@given(parsers.parse('release tag "{tag}"'))
def given_release_tag(tag: str, state: PackagingBDDState) -> None:
    state.tag = tag


@given(parsers.parse('a staged macOS Blackwall app bundle for "{arch}"'))
def given_staged_bundle(
    arch: str, tmp_path: Path, state: PackagingBDDState
) -> None:
    state.arch = arch
    swift_bin = tmp_path / "BlackwallApp"
    swift_bin.write_bytes(b"#!/bin/sh\nexit 0\n")

    py_runtime = tmp_path / "python_runtime"
    (py_runtime / "bin").mkdir(parents=True)
    (py_runtime / "bin" / "python3").write_bytes(b"#!/bin/sh\nexit 0\n")

    app_path = tmp_path / "Blackwall.app"
    version = normalize_release_version("v3.0.0-rc.1")
    assemble_app_bundle(swift_bin, py_runtime, app_path, version)
    state.app_path = app_path


@given("the GitHub Actions release workflow file")
def given_workflow_file(state: PackagingBDDState) -> None:
    assert WORKFLOW_PATH.is_file()
    state.workflow_raw = WORKFLOW_PATH.read_text(encoding="utf-8")


@when("release metadata is normalized")
def when_normalize_release(state: PackagingBDDState) -> None:
    state.version = normalize_release_version(state.tag)


@when("the dependency closure and packaged Jev smoke test run")
def when_verify_closure_and_smoke(state: PackagingBDDState) -> None:
    assert state.app_path is not None
    state.verified_files = verify_dependency_closure(state.app_path)
    script = build_jev_smoke_script()
    assert "BW_SEMANTIC_BACKEND" not in script
    proc = subprocess.run(
        [sys.executable, "-c", script],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr or proc.stdout
    assert "PACKAGED_JEV_SMOKE_OK" in proc.stdout


@when(parsers.parse('a forbidden "{binary_name}" binary is added to the bundle'))
def when_forbidden_binary_added(binary_name: str, state: PackagingBDDState) -> None:
    assert state.app_path is not None
    bad = state.app_path / "Contents" / "Resources" / binary_name
    bad.parent.mkdir(parents=True, exist_ok=True)
    bad.write_text("forbidden", encoding="utf-8")
    try:
        verify_dependency_closure(state.app_path)
    except RuntimeError as exc:
        state.error = exc


@when("the workflow configuration is inspected")
def when_inspect_workflow(state: PackagingBDDState) -> None:
    state.workflow_data = yaml.safe_load(state.workflow_raw)


@then(parsers.parse('the PEP 440 version is "{expected}"'))
def then_pep440_version(expected: str, state: PackagingBDDState) -> None:
    assert state.version is not None
    assert state.version.pep440_version == expected


@then(parsers.parse('the macOS bundle short version is "{expected}"'))
def then_bundle_short_version(expected: str, state: PackagingBDDState) -> None:
    assert state.version is not None
    assert state.version.bundle_short_version == expected


@then("the release is marked as a prerelease")
def then_is_prerelease(state: PackagingBDDState) -> None:
    assert state.version is not None
    assert state.version.is_prerelease is True


@then(parsers.parse('the bundle DMG artifact name is "{expected}"'))
def then_dmg_artifact_name(expected: str, state: PackagingBDDState) -> None:
    assert dmg_name_for_arch(state.arch) == expected


@then("the closure check passes without non-Python runtimes")
def then_closure_clean(state: PackagingBDDState) -> None:
    assert state.verified_files
    assert not any("node" in item.lower() for item in state.verified_files)


@then("the packaged Jev smoke check succeeds without BW_SEMANTIC_BACKEND")
def then_jev_smoke_clean() -> None:
    script = build_jev_smoke_script()
    assert "BW_SEMANTIC_BACKEND" not in script


@then("the closure check fails closed with a packaging error")
def then_closure_fails(state: PackagingBDDState) -> None:
    assert isinstance(state.error, RuntimeError)


@then(parsers.parse('it defines matrix targets for "{r1}" and "{r2}"'))
def then_matrix_targets(r1: str, r2: str, state: PackagingBDDState) -> None:
    matrix = state.workflow_data["jobs"]["build"]["strategy"]["matrix"]["include"]
    runners = {item["runs_on"] for item in matrix}
    assert {r1, r2}.issubset(runners)


@then("it excludes Windows runners and installers")
def then_excludes_windows(state: PackagingBDDState) -> None:
    lowered = state.workflow_raw.lower()
    assert "windows-latest" not in lowered
    assert ".exe" not in lowered
    assert ".msi" not in lowered

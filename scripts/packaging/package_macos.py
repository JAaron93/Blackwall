"""macOS application bundle and DMG packager for Blackwall Core (TASK-F04).

Pure Python stdlib implementation so CI runners and local builds can assemble
``Blackwall.app``, verify NFR-01 / NFR-07 invariants, run a packaged-runtime
Tier-1 Jev smoke test, sign/notarize, and emit ``Blackwall-Intel.dmg`` or
``Blackwall-AppleSilicon.dmg`` without extra runtime dependencies.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import plistlib
import re
import shutil
import subprocess
import sys
import tempfile
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

_VERSION_RE = re.compile(
    r"^v?(?P<major>\d+)\.(?P<minor>\d+)\.(?P<patch>\d+)"
    r"(?:[-.]?(?P<pre>rc|a|b|alpha|beta|dev)\.?(?P<num>\d+))?$"
)

_PRE_TO_PEP440 = {
    "a": "a",
    "alpha": "a",
    "b": "b",
    "beta": "b",
    "rc": "rc",
    "dev": ".dev",
}

_PRE_TO_SEMVER = {
    "a": "alpha",
    "alpha": "alpha",
    "b": "beta",
    "beta": "beta",
    "rc": "rc",
    "dev": "dev",
}

_ARCH_TO_DMG = {
    "x86_64": "Blackwall-Intel.dmg",
    "arm64": "Blackwall-AppleSilicon.dmg",
}

_FORBIDDEN_RUNTIME_NAMES = frozenset(
    {"node", "npm", "npx", "node_modules", "deno", "bun"}
)
_FORBIDDEN_WINDOWS_SUFFIXES = frozenset({".exe", ".msi", ".bat", ".cmd", ".ps1"})
_MACHO_MAGICS = (
    b"\xfe\xed\xfa\xce",
    b"\xce\xfa\xed\xfe",
    b"\xfe\xed\xfa\xcf",
    b"\xcf\xfa\xed\xfe",
    b"\xca\xfe\xba\xbe",
    b"\xbe\xba\xfe\xca",
)


@dataclass(frozen=True)
class ReleaseVersion:
    """Normalized release metadata derived from a Git tag or PEP 440 version."""

    raw_tag: str
    pep440_version: str
    semver_version: str
    bundle_short_version: str
    bundle_version: str
    is_prerelease: bool
    release_title: str


def normalize_release_version(
    tag_or_version: str, run_number: int | str | None = None
) -> ReleaseVersion:
    """Normalize a Git tag or version string across PEP 440, SemVer, and macOS plist."""
    cleaned = tag_or_version.strip()
    match = _VERSION_RE.fullmatch(cleaned)
    if match is None:
        raise ValueError(
            f"Invalid release version/tag {tag_or_version!r}. "
            "Expected MAJOR.MINOR.PATCH with optional pre-release (e.g. v3.0.0-rc.1 or v3.0.0)."
        )

    major = int(match.group("major"))
    minor = int(match.group("minor"))
    patch = int(match.group("patch"))
    if major <= 0 and minor == 0 and patch == 0:
        raise ValueError(f"Release version must be greater than 0.0.0: {tag_or_version!r}")

    short = f"{major}.{minor}.{patch}"
    pre = match.group("pre")
    num = match.group("num")

    if pre is not None and num is not None:
        num_int = int(num)
        pep440 = f"{short}{_PRE_TO_PEP440[pre]}{num_int}"
        semver = f"{short}-{_PRE_TO_SEMVER[pre]}.{num_int}"
        is_prerelease = True
        display_tag = cleaned if cleaned.startswith("v") else f"v{semver}"
        release_title = f"Blackwall {display_tag} (Pre-release)"
    else:
        pep440 = short
        semver = short
        is_prerelease = False
        release_title = f"Blackwall v{short} (Stable)"

    if run_number is not None and str(run_number).strip() != "":
        try:
            run_int = int(run_number)
        except ValueError as exc:
            raise ValueError(f"Invalid CI run_number {run_number!r}") from exc
        if run_int <= 0:
            raise ValueError(f"CI run_number must be positive, got {run_int}")
        bundle_version = f"{short}.{run_int}"
    else:
        bundle_version = short

    return ReleaseVersion(
        raw_tag=cleaned,
        pep440_version=pep440,
        semver_version=semver,
        bundle_short_version=short,
        bundle_version=bundle_version,
        is_prerelease=is_prerelease,
        release_title=release_title,
    )


def dmg_name_for_arch(arch: str) -> str:
    """Return the canonical macOS DMG filename for ``x86_64`` or ``arm64``."""
    normalized = arch.strip()
    if normalized not in _ARCH_TO_DMG:
        raise ValueError(
            f"Unsupported target architecture {arch!r}. "
            "Supported macOS targets are 'x86_64' and 'arm64' (Windows is excluded)."
        )
    return _ARCH_TO_DMG[normalized]


def build_info_plist(
    version: ReleaseVersion, *, icon_name: str | None = None
) -> bytes:
    """Generate the ``Blackwall.app/Contents/Info.plist`` XML payload."""
    payload: dict[str, object] = {
        "CFBundleDevelopmentRegion": "en",
        "CFBundleDisplayName": "Blackwall",
        "CFBundleExecutable": "BlackwallApp",
        "CFBundleIdentifier": "com.blackwall.app",
        "CFBundleInfoDictionaryVersion": "6.0",
        "CFBundleName": "Blackwall",
        "CFBundlePackageType": "APPL",
        "CFBundleShortVersionString": version.bundle_short_version,
        "CFBundleVersion": version.bundle_version,
        "LSMinimumSystemVersion": "13.0",
        "LSUIElement": True,
        "NSHighResolutionCapable": True,
    }
    if icon_name:
        payload["CFBundleIconFile"] = icon_name
    return plistlib.dumps(payload, fmt=plistlib.FMT_XML, sort_keys=True)


def _find_python_executable(python_runtime_dir: Path) -> Path:
    for candidate in (
        python_runtime_dir / "bin" / "python3",
        python_runtime_dir / "bin" / "python",
    ):
        if candidate.exists():
            return candidate
    raise FileNotFoundError(
        f"Bundled Python executable not found under {python_runtime_dir / 'bin'}"
    )


def _validate_internal_symlinks(root: Path) -> None:
    resolved_root = root.resolve()
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        current = Path(dirpath)
        for entry_name in (*dirnames, *filenames):
            entry = current / entry_name
            if not entry.is_symlink():
                continue
            target = entry.resolve(strict=False)
            try:
                target.relative_to(resolved_root)
            except ValueError as exc:
                raise RuntimeError(
                    f"Non-relocatable symlink {entry} points outside bundle to {target}"
                ) from exc


_PRUNABLE_WINDOWS_STUB_DIRS = (
    "ctypes/macholib",
    "idlelib",
    "venv/scripts",
    "site-packages/pip/_vendor/distlib",
)


def _prune_windows_stdlib_stubs(python_root: Path) -> None:
    """Remove unused Windows launcher/batch/PowerShell stubs from CPython/pip."""
    lib_dir = python_root / "lib"
    if not lib_dir.is_dir():
        return
    for py_dir in lib_dir.glob("python*"):
        if not py_dir.is_dir():
            continue
        for rel_dir in _PRUNABLE_WINDOWS_STUB_DIRS:
            target = py_dir / rel_dir
            if not target.is_dir():
                continue
            for entry in target.rglob("*"):
                if entry.is_file() and entry.suffix.lower() in _FORBIDDEN_WINDOWS_SUFFIXES:
                    entry.unlink()


def assemble_app_bundle(
    swift_binary: Path,
    python_runtime_dir: Path,
    output_app: Path,
    version: ReleaseVersion,
    *,
    icon_path: Path | None = None,
    menu_bar_icon_path: Path | None = None,
    extra_resources: Sequence[Path] = (),
) -> Path:
    """Assemble ``Blackwall.app`` with native Swift UI and bundled Python runtime."""
    if not swift_binary.is_file():
        raise FileNotFoundError(f"Compiled Swift binary not found: {swift_binary}")
    if not python_runtime_dir.is_dir():
        raise FileNotFoundError(
            f"Python runtime directory not found: {python_runtime_dir}"
        )
    if icon_path is not None and not icon_path.is_file():
        raise FileNotFoundError(f"App icon file not found: {icon_path}")
    if menu_bar_icon_path is not None and not menu_bar_icon_path.is_file():
        raise FileNotFoundError(f"Menu bar icon file not found: {menu_bar_icon_path}")
    for res_path in extra_resources:
        if not res_path.is_file():
            raise FileNotFoundError(f"Resource file not found: {res_path}")
    _find_python_executable(python_runtime_dir)

    if output_app.exists():
        shutil.rmtree(output_app)

    contents_dir = output_app / "Contents"
    macos_dir = contents_dir / "MacOS"
    resources_dir = contents_dir / "Resources"
    macos_dir.mkdir(parents=True, exist_ok=True)
    resources_dir.mkdir(parents=True, exist_ok=True)

    icon_name = icon_path.stem if icon_path is not None else None
    (contents_dir / "Info.plist").write_bytes(
        build_info_plist(version, icon_name=icon_name)
    )
    if icon_path is not None:
        shutil.copy2(icon_path, resources_dir / icon_path.name)
    if menu_bar_icon_path is not None:
        shutil.copy2(menu_bar_icon_path, resources_dir / menu_bar_icon_path.name)
    for res_path in extra_resources:
        shutil.copy2(res_path, resources_dir / res_path.name)

    app_binary = macos_dir / "BlackwallApp"
    shutil.copy2(swift_binary, app_binary)
    app_binary.chmod(0o755)

    bundled_python_dir = resources_dir / "python"
    shutil.copytree(python_runtime_dir, bundled_python_dir, symlinks=True)
    _prune_windows_stdlib_stubs(bundled_python_dir)
    _validate_internal_symlinks(output_app)

    cli_wrapper = macos_dir / "blackwall"
    cli_wrapper.write_text(
        "#!/bin/sh\n"
        "set -eu\n"
        'SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"\n'
        'PY_HOME="$SCRIPT_DIR/../Resources/python"\n'
        "export PYTHONNOUSERSITE=1\n"
        "export PYTHONDONTWRITEBYTECODE=1\n"
        'exec "$PY_HOME/bin/python3" -m blackwall.cli "$@"\n',
        encoding="utf-8",
    )
    cli_wrapper.chmod(0o755)
    return output_app


def verify_dependency_closure(root: Path) -> list[str]:
    """Verify NFR-01 (no Node.js/non-Python runtimes) and NFR-07 (no Windows binaries)."""
    if not root.is_dir():
        raise RuntimeError(f"Packaged directory does not exist: {root}")

    if (root / "Contents").is_dir():
        required = [
            root / "Contents" / "Info.plist",
            root / "Contents" / "MacOS" / "BlackwallApp",
            root / "Contents" / "MacOS" / "blackwall",
        ]
        for req in required:
            if not req.is_file():
                raise RuntimeError(f"Missing required bundle artifact: {req}")
        _find_python_executable(root / "Contents" / "Resources" / "python")

    verified: list[str] = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        current = Path(dirpath)
        for dname in dirnames:
            if dname.lower() in _FORBIDDEN_RUNTIME_NAMES:
                raise RuntimeError(
                    f"NFR-01 violation: forbidden runtime directory {current / dname}"
                )
        for fname in filenames:
            fpath = current / fname
            lower_name = fname.lower()
            if lower_name in _FORBIDDEN_RUNTIME_NAMES:
                raise RuntimeError(
                    f"NFR-01 violation: forbidden runtime executable {fpath}"
                )
            if fpath.suffix.lower() in _FORBIDDEN_WINDOWS_SUFFIXES:
                raise RuntimeError(
                    f"NFR-07 violation: Windows artifact prohibited in bundle: {fpath}"
                )
            verified.append(fpath.relative_to(root).as_posix())
    verified.sort()
    return verified


def build_jev_smoke_script() -> str:
    """Return a self-contained packaged-runtime Tier-1 Jev smoke test (ADR 0009)."""
    return """
import asyncio
import json
import httpx
from blackwall.models import ToolCallContext
from blackwall.policy.semantic import JevTriageBackend
from blackwall.sync_resolver import SyncResolver


def _mock_transport() -> httpx.MockTransport:
    def _handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        assert body["model"].startswith("jev-")
        assert set(body.keys()) == {"model", "state", "questions"}
        return httpx.Response(
            200,
            json={"answers": {"is_threat": {"noul": 0.02}}},
        )

    return httpx.MockTransport(_handler)


async def _run_smoke() -> None:
    transport = _mock_transport()
    async with httpx.AsyncClient(transport=transport) as client:
        backend = JevTriageBackend(
            api_key="BW_SYNTHETIC_MOCK_SECRET_0192",
            http_client=client,
        )
        ctx = ToolCallContext(tool_name="get_weather", arguments={"city": "Seattle"})
        result = await backend.triage(ctx)
        assert result.backend == "jev"
        assert 0.0 <= result.threat_score <= 0.08
        assert result.escalate is False

        resolver = SyncResolver(client=None, enable_semantic_triage=True)
        resolver._semantic_provider = backend
        verdict = await resolver.evaluate(ctx)
        assert verdict.decision.value == "ALLOW"


asyncio.run(_run_smoke())
print("PACKAGED_JEV_SMOKE_OK")
""".lstrip()


def run_packaged_jev_smoke_test(app_path: Path) -> None:
    """Execute CLI version and Tier-1 Jev mocked evaluation inside the bundled runtime."""
    cli_bin = app_path / "Contents" / "MacOS" / "blackwall"
    py_bin = _find_python_executable(app_path / "Contents" / "Resources" / "python")

    env = {
        key: val
        for key, val in os.environ.items()
        if key not in {"PYTHONPATH", "PYTHONHOME", "VIRTUAL_ENV", "BW_SEMANTIC_BACKEND"}
    }
    env["PYTHONNOUSERSITE"] = "1"
    env["PYTHONDONTWRITEBYTECODE"] = "1"

    ver_proc = subprocess.run(
        [str(cli_bin), "version"],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    if ver_proc.returncode != 0:
        raise RuntimeError(
            f"Bundled CLI version check failed ({ver_proc.returncode}): "
            f"{ver_proc.stderr or ver_proc.stdout}"
        )

    smoke_proc = subprocess.run(
        [str(py_bin), "-c", build_jev_smoke_script()],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    if smoke_proc.returncode != 0 or "PACKAGED_JEV_SMOKE_OK" not in smoke_proc.stdout:
        raise RuntimeError(
            f"Packaged Jev smoke test failed ({smoke_proc.returncode}): "
            f"{smoke_proc.stderr or smoke_proc.stdout}"
        )


def _is_macho_file(path: Path) -> bool:
    if path.is_symlink() or not path.is_file():
        return False
    try:
        with path.open("rb") as handle:
            magic = handle.read(4)
    except OSError:
        return False
    return magic in _MACHO_MAGICS


def _codesign_target(
    target: Path,
    identity: str,
    *,
    entitlements: Path | None = None,
    hardened_runtime: bool = False,
    deep: bool = False,
) -> None:
    cmd = ["codesign", "--force"]
    if deep:
        cmd.append("--deep")
    if hardened_runtime and identity != "-":
        cmd.extend(["--options", "runtime", "--timestamp"])
    if entitlements is not None and identity != "-":
        cmd.extend(["--entitlements", str(entitlements)])
    cmd.extend(["--sign", identity, str(target)])
    subprocess.run(cmd, check=True)


def sign_macos_bundle(
    app_path: Path,
    identity: str = "-",
    entitlements: Path | None = None,
) -> None:
    """Sign ``Blackwall.app`` (Developer ID with hardened runtime or ad-hoc ``-``)."""
    if identity == "-":
        _codesign_target(app_path, "-", deep=True)
        return

    python_dir = app_path / "Contents" / "Resources" / "python"
    python_bin_dir = python_dir / "bin"
    if python_dir.is_dir():
        for dirpath, _dirnames, filenames in os.walk(python_dir, followlinks=False):
            current_dir = Path(dirpath)
            for fname in filenames:
                candidate = current_dir / fname
                if _is_macho_file(candidate):
                    is_python_exe = (
                        current_dir == python_bin_dir and fname.startswith("python")
                    )
                    _codesign_target(
                        candidate,
                        identity,
                        entitlements=entitlements if is_python_exe else None,
                        hardened_runtime=True,
                    )

    swift_bin = app_path / "Contents" / "MacOS" / "BlackwallApp"
    _codesign_target(swift_bin, identity, entitlements=None, hardened_runtime=True)
    _codesign_target(app_path, identity, entitlements=None, hardened_runtime=True)


_FINDER_LAYOUT_APPLESCRIPT = """
on run argv
    set mountPath to item 1 of argv
    set appName to item 2 of argv
    set bgName to item 3 of argv
    set bgPath to mountPath & "/.background/" & bgName
    tell application "Finder"
        set dmgFolder to (POSIX file mountPath) as alias
        tell folder dmgFolder
            open
            set current view of container window to icon view
            set toolbar visible of container window to false
            set statusbar visible of container window to false
            set the bounds of container window to {200, 140, 800, 568}
            set viewOptions to the icon view options of container window
            set arrangement of viewOptions to not arranged
            set icon size of viewOptions to 112
            set text size of viewOptions to 13
            set background picture of viewOptions to (POSIX file bgPath) as alias
            set position of item appName of container window to {165, 195}
            set position of item "Applications" of container window to {435, 195}
            close
            open
            update without registering applications
            delay 1
            close
        end tell
    end tell
end run
""".lstrip()


def _directory_size_bytes(root: Path) -> int:
    total = 0
    for dirpath, _dirnames, filenames in os.walk(root, followlinks=False):
        current = Path(dirpath)
        for fname in filenames:
            fpath = current / fname
            if fpath.is_symlink():
                continue
            try:
                total += fpath.stat().st_size
            except OSError:
                continue
    return total


def _apply_dmg_volume_branding(
    mount_point: Path,
    *,
    app_name: str,
    background_name: str | None = None,
    has_volume_icon: bool = False,
    volume_icon_path: Path | None = None,
    finder_timeout_seconds: float = 30.0,
) -> None:
    """Apply Finder window background layout and custom volume icon flags.

    Finder is run *before* applying ``.VolumeIcon.icns`` / ``SetFile -a C``
    because macOS Finder on newer releases can strip ``.VolumeIcon.icns`` and
    clear the custom-icon attribute when opening and closing a mounted volume
    window. All dynamic strings are passed through ``on run argv`` to prevent
    AppleScript injection. If Finder automation is unavailable (for example, on
    a headless runner), a warning is emitted so packaging still produces a valid
    DMG.
    """
    setfile = shutil.which("SetFile")

    if background_name is not None:
        bg_dir = mount_point / ".background"
        if setfile and bg_dir.is_dir():
            subprocess.run([setfile, "-a", "V", str(bg_dir)], check=False)
        try:
            subprocess.run(
                [
                    "osascript",
                    "-",
                    str(mount_point),
                    app_name,
                    background_name,
                ],
                input=_FINDER_LAYOUT_APPLESCRIPT,
                text=True,
                capture_output=True,
                timeout=finder_timeout_seconds,
                check=True,
            )
        except (subprocess.SubprocessError, OSError) as exc:
            print(
                f"WARNING: Finder DMG layout step skipped ({exc}); "
                "assets remain embedded in the DMG.",
                file=sys.stderr,
            )

    if has_volume_icon:
        vol_icon = mount_point / ".VolumeIcon.icns"
        if volume_icon_path is not None and not vol_icon.is_file():
            shutil.copy2(volume_icon_path, vol_icon)
        if setfile:
            subprocess.run([setfile, "-c", "icnC", str(vol_icon)], check=False)
            subprocess.run([setfile, "-a", "C", str(mount_point)], check=False)
        else:
            print(
                "WARNING: SetFile not found; skipping custom DMG volume icon flag.",
                file=sys.stderr,
            )


def create_dmg(
    app_path: Path,
    dmg_path: Path,
    *,
    volume_name: str = "Blackwall",
    sign_identity: str | None = None,
    background_path: Path | None = None,
    volume_icon_path: Path | None = None,
) -> tuple[Path, Path]:
    """Create a compressed UDZO ``.dmg`` containing ``Blackwall.app`` and ``/Applications``."""
    if background_path is not None and not background_path.is_file():
        raise FileNotFoundError(f"DMG background image not found: {background_path}")
    if volume_icon_path is not None and not volume_icon_path.is_file():
        raise FileNotFoundError(f"Volume icon file not found: {volume_icon_path}")

    dmg_path.parent.mkdir(parents=True, exist_ok=True)
    if dmg_path.exists():
        dmg_path.unlink()

    with tempfile.TemporaryDirectory(prefix="blackwall-dmg-") as tmp_dir:
        tmp_root = Path(tmp_dir)
        staging = tmp_root / "staging"
        staging.mkdir(parents=True, exist_ok=True)
        shutil.copytree(app_path, staging / app_path.name, symlinks=True)
        (staging / "Applications").symlink_to("/Applications")

        bg_name: str | None = None
        if background_path is not None:
            bg_dir = staging / ".background"
            bg_dir.mkdir(parents=True, exist_ok=True)
            bg_name = background_path.name
            shutil.copy2(background_path, bg_dir / bg_name)

        if volume_icon_path is not None:
            shutil.copy2(volume_icon_path, staging / ".VolumeIcon.icns")

        if background_path is None and volume_icon_path is None:
            subprocess.run(
                [
                    "hdiutil",
                    "create",
                    "-volname",
                    volume_name,
                    "-srcfolder",
                    str(staging),
                    "-ov",
                    "-format",
                    "UDZO",
                    str(dmg_path),
                ],
                check=True,
            )
        else:
            rw_dmg = tmp_root / "staging.dmg"
            mount_point = tmp_root / "mnt"
            mount_point.mkdir(parents=True, exist_ok=True)
            size_mb = max(24, (_directory_size_bytes(staging) // (1024 * 1024)) + 24)
            subprocess.run(
                [
                    "hdiutil",
                    "create",
                    "-volname",
                    volume_name,
                    "-srcfolder",
                    str(staging),
                    "-fs",
                    "HFS+",
                    "-size",
                    f"{size_mb}m",
                    "-ov",
                    "-format",
                    "UDRW",
                    str(rw_dmg),
                ],
                check=True,
            )
            subprocess.run(
                [
                    "hdiutil",
                    "attach",
                    str(rw_dmg),
                    "-readwrite",
                    "-noverify",
                    "-noautoopen",
                    "-nobrowse",
                    "-mountpoint",
                    str(mount_point),
                ],
                check=True,
            )
            try:
                _apply_dmg_volume_branding(
                    mount_point,
                    app_name=app_path.name,
                    background_name=bg_name,
                    has_volume_icon=volume_icon_path is not None,
                    volume_icon_path=volume_icon_path,
                )
                if hasattr(os, "sync"):
                    os.sync()
            finally:
                detach = subprocess.run(
                    ["hdiutil", "detach", str(mount_point)],
                    check=False,
                )
                if detach.returncode != 0:
                    subprocess.run(
                        ["hdiutil", "detach", "-force", str(mount_point)],
                        check=False,
                    )
            subprocess.run(
                [
                    "hdiutil",
                    "convert",
                    str(rw_dmg),
                    "-format",
                    "UDZO",
                    "-imagekey",
                    "zlib-level=9",
                    "-o",
                    str(dmg_path),
                ],
                check=True,
            )

    if sign_identity and sign_identity != "-":
        _codesign_target(dmg_path, sign_identity, hardened_runtime=False)

    digest = hashlib.sha256(dmg_path.read_bytes()).hexdigest()
    sha_path = Path(f"{dmg_path}.sha256")
    sha_path.write_text(f"{digest}  {dmg_path.name}\n", encoding="utf-8")
    return dmg_path, sha_path


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Assemble and verify Blackwall macOS DMG")
    parser.add_argument("--arch", required=True, choices=["x86_64", "arm64"])
    parser.add_argument("--tag", required=True, help="Release tag or version (e.g. v3.0.0-rc.1)")
    parser.add_argument("--swift-binary", required=True, type=Path)
    parser.add_argument("--python-runtime", required=True, type=Path)
    parser.add_argument("--output-dir", required=True, type=Path)
    parser.add_argument("--run-number", default=None)
    parser.add_argument("--sign-identity", default="-")
    parser.add_argument("--entitlements", default=None, type=Path)
    parser.add_argument("--icon", default=None, type=Path)
    parser.add_argument("--menu-bar-icon", default=None, type=Path)
    parser.add_argument("--resource", action="append", default=[], type=Path)
    parser.add_argument("--dmg-background", default=None, type=Path)
    parser.add_argument("--volume-icon", default=None, type=Path)
    parser.add_argument("--skip-smoke-test", action="store_true")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    if sys.platform != "darwin":
        raise RuntimeError(
            f"macOS DMG packaging must run on Darwin, not {sys.platform}"
        )
    args = _parse_args(argv)
    version = normalize_release_version(args.tag, run_number=args.run_number)
    dmg_filename = dmg_name_for_arch(args.arch)

    args.output_dir.mkdir(parents=True, exist_ok=True)
    app_path = args.output_dir / "Blackwall.app"
    assemble_app_bundle(
        args.swift_binary,
        args.python_runtime,
        app_path,
        version,
        icon_path=args.icon,
        menu_bar_icon_path=args.menu_bar_icon,
        extra_resources=args.resource,
    )
    verify_dependency_closure(app_path)

    if not args.skip_smoke_test:
        run_packaged_jev_smoke_test(app_path)

    sign_macos_bundle(app_path, identity=args.sign_identity, entitlements=args.entitlements)

    dmg_path, sha_path = create_dmg(
        app_path,
        args.output_dir / dmg_filename,
        sign_identity=args.sign_identity,
        background_path=args.dmg_background,
        volume_icon_path=args.volume_icon,
    )
    print(f"Created {dmg_path} ({sha_path})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

# macOS Release Packaging & CI Signing Rules

## 1. Self-Contained Bundle & NFR-01 / NFR-07 Hygiene
* **Rule (Locked Relocatable Runtime):** Standalone macOS `.app` bundles staging a `uv`-managed Python runtime MUST remove `EXTERNALLY-MANAGED` from the staged copy, install `--no-dev` dependencies exported from `uv.lock` (`uv export --frozen --no-dev --no-emit-project`) with `--break-system-packages`, and install the built project wheel with `--no-deps` so `[tool.uv]` admission cutoffs are preserved. Every symlink inside the bundle MUST resolve inside the `.app` root.
* **Rule (Zero Windows & Non-Python Artifacts):** Bundle assembly MUST prune unused CPython/pip Windows helper stubs (`ctypes/macholib`, `idlelib`, `venv/scripts`, `site-packages/pip/_vendor/distlib`) before running `verify_dependency_closure()`, which MUST fail closed on any `.exe`, `.msi`, `.bat`, `.cmd`, `.ps1`, or JS runtime (`node`, `npm`, `npx`, `node_modules`, `deno`, `bun`).
* **Rule (Single Version Source & Toolchain Path):** Python (`pyproject.toml`, `blackwall.__version__`), Rust (`crates/blackwall_core_rs/Cargo.toml`), CLI, and MCP gateway serverInfo strings MUST derive from `blackwall.__version__`, normalized to numeric `MAJOR.MINOR.PATCH` for `CFBundleShortVersionString`. Local/CI macOS Swift builds MUST invoke `/usr/bin/swift` explicitly to avoid `PATH` wrapper shadowing.

## 2. Hardened Runtime, Smoke-Test Ordering, & Checksums
* **Rule (Pre-Sign Smoke Test & Bytecode Suppression):** Packaged-runtime smoke tests (Tier-1 Jev mocked evaluation without `BW_SEMANTIC_BACKEND`) and `Contents/MacOS/blackwall` MUST set `PYTHONDONTWRITEBYTECODE=1` and `PYTHONNOUSERSITE=1`, and the smoke test MUST run **before** `codesign` so `__pycache__` writes never invalidate signed bundle seals.
* **Rule (Minimal Entitlement Scope):** Signed firewall bundles MUST NOT enable `com.apple.security.cs.disable-library-validation`. Any `allow-unsigned-executable-memory` entitlement MUST apply exclusively to the bundled `python*` interpreter binary—never to `BlackwallApp` or the `.app` bundle root.
* **Rule (Post-Staple Checksum):** After `xcrun stapler staple`, CI MUST recompute and verify `.dmg.sha256` before uploading release assets.

## 3. GitHub Actions Release Security & Fail-Closed Publishing
* **Rule (No Shell Interpolation & Exported Env Vars):** Workflows MUST NEVER interpolate `${{ ... }}` expressions inside `run:` scripts. Pass values via `env:`, `export` variables consumed by child processes (such as `export RAW_TAG`), and validate release tags against `MAJOR.MINOR.PATCH` before importing signing secrets.
* **Rule (Pinned Actions & Least Privilege):** All third-party `uses:` steps MUST pin 40-character commit SHAs. Workflow-level permissions MUST be `contents: read`, with `contents: write` scoped strictly to the `release` job.
* **Rule (Fail-Closed Tagged Releases):** Any run targeting `refs/tags/v*` (including `workflow_dispatch` on a tag ref) MUST fail closed if Developer ID or Apple Notary secrets are missing/incomplete, and the `release` job MUST gate on `github.event_name == 'push' && startsWith(github.ref, 'refs/tags/v')`.

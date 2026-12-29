# Changelog

All notable user-facing changes, new features, and breaking changes for Blackwall Core are documented here.

## [Unreleased]

## [3.0.0-rc.2] — Pre-release Candidate (Since v3.0.0-rc.1)

> [!NOTE]
> `v3.0.0-rc.2` (`3.0.0rc2` on Python) adds the complete Cyber Y2K / Gen X Soft Club (`Flared Variant 1`) macOS visual suite, non-blocking tray registration, security dependency updates, and expanded test coverage prior to `Blackwall v3.0.0 (Stable)`.

### Visual Branding & macOS App Experience
- **First-Launch Onboarding Window (`Blackwall.app`):** Added a frosted Light/Dark `OnboardingView` window shown automatically once on first launch (`hasCompletedOnboarding` in `UserDefaults.standard`) with live gateway daemon status, copyable CLI setup command, 2×2 AI tool Quick Connect grid, and a menu bar tip; closing manually or via CTAs persists completion, and it can be re-opened anytime from **About → Setup** (PR #286).
- **Per-Verdict macOS Notification Badges (`Blackwall.app`):** Added Flared Variant 1 verdict thumbnail badges (`NotifyBlocked.png` and `NotifyQuarantine.png`, `256×256`) attached via `UNNotificationAttachment` from temporary copies so `Contents/Resources/` stays intact and code-signature valid; bundled via repeatable `--resource` in `scripts/packaging/package_macos.py` and `.github/workflows/release_packages.yml` (PR #285).
- **Custom `About Blackwall` Window (`Blackwall.app`):** Added a frosted Light/Dark `AboutView` window displaying the Flared Variant 1 app icon, `CFBundleShortVersionString` / `CFBundleVersion` badge, Apache-2.0 license metadata, and links to GitHub, Releases, and Changelog, accessible from the popover's `About` footer button (PR #283).
- **Branded macOS Menu Bar Popover UI (`Blackwall.app`):** Upgraded `MenuBarExtra` from a plain system menu to a frosted Light/Dark adaptive SwiftUI popover (`.menuBarExtraStyle(.window)`) featuring the `"BW"` header mark, version pill, color-coded protection status card, signature/alert stat tiles, recent incident rows, and a 2×2 Quick Connect grid (PR #282).
- **Custom macOS DMG Background & Volume Icon:** Added the Flared Variant 1 installer backdrop (`macos/BlackwallApp/Resources/dmg-background.png`, `1200×800 @ 144 DPI`) and custom brushed-silver volume icon (`VolumeIcon-1024.png` / `VolumeIcon.icns`), applied via `--dmg-background` and `--volume-icon` in `scripts/packaging/package_macos.py` and `.github/workflows/release_packages.yml` (with Finder layout applied before `SetFile -a C` so `.VolumeIcon.icns` stays intact) (PR #280).
- **Custom macOS Menu Bar Template Icon (`Blackwall.app`):** Added the Outline `"BW"` monochrome template icon (`macos/BlackwallApp/Resources/MenuBarIconTemplate.png`), bundled via `--menu-bar-icon` in `scripts/packaging/package_macos.py` and `.github/workflows/release_packages.yml`, with live protection state (`Protected` / `Quarantine` / `Threat Blocked` / `Stopped`) kept inside the popover/dropdown (PR #278).
- **Custom macOS App Icon (`Blackwall.app`):** Added the Cyber Y2K / Gen X Soft Club `"BW"` icon (`macos/BlackwallApp/Resources/AppIcon-1024.png` and `Blackwall.icns`), embedded via `CFBundleIconFile` and `--icon` in `scripts/packaging/package_macos.py` (PR #268; docs PR #277).

### Bug Fixes & Security
- **Non-Blocking macOS Tray CLI Registration:** Moved `blackwall tray register` subprocess execution off the SwiftUI `MainActor` so polling, menu rendering, and popover interaction stay responsive while registering MCP clients (PR #284).
- **Security Dependency Updates (Dependabot #83/#84/#85):** Updated `uv.lock` (`litellm` `1.96.2` → `1.109.5`, `docutils` `0.23` → `0.23.2`, `google-cloud-aiplatform` `2.1.0` → `2.13.0`, plus transitive `boto3` / `botocore` / `s3transfer` / `h2`) (PR #281).
- **FastAPI Stack Upgrade:** Upgraded `fastapi` `0.141.1` → `0.168.3`, `starlette` `1.6.0` → `1.11.2`, `uvicorn` `0.52.4` → `0.58.0`, `pydantic` `2.14.0b2` → `2.14.4`, and `httpx` `0.28.1` → `0.29.0` (added `httpx2` `2.18.1`); modernized `scripts/mock_app.py` to use a `lifespan` context manager and `Annotated` `Query` (PR #269).

### Performance, Refactoring & Cleanup
- **Enterprise Swarm Detection Speedup:** Batched native domain extraction and single-pass shared-pattern counting in `src/blackwall/enterprise/advanced_threat_detection/swarm.py` (PR #257).
- **DRY Helper Consolidation:** Consolidated timestamp and text-normalization call sites across `cli.py`, `threat_intel/orchestrator.py`, and `tray/bridge.py` (PR #255).
- **Dead Code Removal:** Removed uncalled `update_background_task_status` and `get_total_eviction_count_from_db` from `src/blackwall/db/` (PR #256).

### Reliability & Regression Coverage
- **Expanded Branch & Mutation-Sensitive Coverage:** Added unit, property, and BDD coverage across resolver, semantic gating, context hygiene, audit bootstrap, Vault, CLI, gateway server/daemon, MCP routing, threat-intel providers, SQLite repository/eviction, ATD orchestrator/store, Enterprise mesh, webhooks, GCP trace exporter, report generator, and eval metrics, with ambient host isolation (PRs #258–#267, #270–#274).
- **Structural Coverage Triage Baseline:** Added `scripts/compare_structural_triage.py` and baseline AST triage docs (PR #275).

## [3.0.0-rc.1] — Pre-release Candidate (Since v2.0.0-MVP)

> [!NOTE]
> `v3.0.0-rc.1` (`3.0.0rc1` on Python) is a pre-release candidate for macOS validation prior to `Blackwall v3.0.0 (Stable)`.

### New Features
- **Standalone Blackwall MCP Gateway:** Agent-agnostic `stdio` and Streamable HTTP (`127.0.0.1:9229`) security proxy intercepting `tools/call` payloads through `SyncResolver` with JSON-RPC error synthesis (`-32603` BLOCK, `-32001` QUARANTINE) and `blackwall` CLI (`init`, `serve`, `stop`, `status`, `version`).
- **macOS `launchd` Service Manager (`blackwall service`):** Installs and supervises `~/Library/LaunchAgents/com.blackwall.gateway.plist` in foreground HTTP mode with absolute path resolution, `RunAtLoad`, crash throttling, and `0600` `~/.blackwall/gateway.env` secret storage.
- **Native macOS Menu Bar Tray & Installers (`Blackwall.app`):** Lightweight SwiftUI `MenuBarExtra` app with live shield status, sanitized native notifications, one-click tool registration (Claude Desktop, Cursor, Warp Terminal, Google Antigravity), and standalone `.dmg` installers (`Blackwall-AppleSilicon.dmg`, `Blackwall-Intel.dmg`).
- **Python Runtime Audit Hook Bootstrap (`blackwall hook`):** Non-destructive `sitecustomize.py` injection attaching `sys.addaudithook` before user code executes, with byte-for-byte uninstall restoration.
- **Tier-1 Jev Semantic Triage & Tier-2 Gemini Escalation:** Low-latency TypeSafe Jev classification (`P(threat)` with `0.08–0.40` ambiguity band and clear-high `QUARANTINE` floor) backed by `gemini-3.5-flash-lite` Tier-2 escalation and async threat-signature synthesis.
- **AlienVault OTX Threat Intelligence Engine:** High-capacity in-process OTX client (10,000 queries/hour) with SQLite `threat_intel_cache` (<1ms reads) and `HarpoonBridge` companion support.
- **MCP Gateway Demo Suite:** Five reproducible local scenarios (*The Honeypot*, *The Heist*, *The Quarantine*, *The Poisoned Package*, *The Bouncer*) with synthetic credential isolation.

### Breaking Changes
- **GCP Vertex AI ADC Required:** Google AI Studio API Key mode has been permanently removed. `GCP_PROJECT` / `GOOGLE_CLOUD_PROJECT` and Application Default Credentials (ADC) are mandatory for Tier-2 escalation, forensics, and evaluation.
- **TypeSafe API Key for Tier-1 Jev:** `TYPESAFE_API_KEY` is required for live Tier-1 Jev semantic triage (`~/.blackwall/gateway.env` in `0600` mode for `launchd`). The legacy `BW_SEMANTIC_BACKEND` environment variable has been removed (ADR 0009).
- **VirusTotal GTI Removed:** Replaced by `AlienVaultOTXProvider` (and optional `BW_THREAT_INTEL_PRIMARY=harpoon|harpoon-otx`).
- **Non-Loopback Bearer Auth Enforced:** Binding `blackwall serve --host` to a non-loopback address now fails fast unless `--auth-token` or `BLACKWALL_AUTH_TOKEN` is configured.
- **macOS-Exclusive Desktop Packaging:** Phase 5 `.dmg` packaging targets macOS (`arm64` and `x86_64`) exclusively; Windows installers are unsupported.

## [3.0.0] — Stable Baseline

_Promotes the validated `v3.0.0-rc.2` release candidate to `Blackwall v3.0.0 (Stable)`._

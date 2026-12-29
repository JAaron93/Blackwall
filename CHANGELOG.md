# Changelog

All notable user-facing changes, new features, and breaking changes for Blackwall Core are documented here.

## [Unreleased]

### Added
- **First-Launch Onboarding Window (`Blackwall.app`):** Added a frosted Light/Dark `OnboardingView` window shown automatically once on first launch (`hasCompletedOnboarding` in `UserDefaults.standard`) with live gateway daemon status, copyable CLI setup command, 2×2 AI tool Quick Connect grid, and a menu bar tip; re-openable anytime from **About → Setup**.
- **Per-Verdict macOS Notification Badges (`Blackwall.app`):** Added Flared Variant 1 verdict thumbnail badges (`NotifyBlocked.png` and `NotifyQuarantine.png`, `256×256`) attached via `UNNotificationAttachment` from temporary copies so `Contents/Resources/` stays intact and code-signature valid; bundled via repeatable `--resource` in `scripts/packaging/package_macos.py`.
- **Custom `About Blackwall` Window (`Blackwall.app`):** Added a frosted Light/Dark `AboutView` window displaying the Flared Variant 1 app icon, `CFBundleShortVersionString` / `CFBundleVersion` badge, Apache-2.0 license metadata, and links to GitHub, Releases, and Changelog, accessible from the popover's `About` footer button.
- **Branded macOS Menu Bar Popover UI (`Blackwall.app`):** Upgraded `MenuBarExtra` from a plain system menu to a frosted Light/Dark adaptive SwiftUI popover (`.menuBarExtraStyle(.window)`) featuring the `"BW"` header mark, version pill, color-coded protection status card, signature/alert stat tiles, recent incident rows, and a 2×2 Quick Connect grid.
- **Custom macOS DMG Background & Volume Icon:** Added the Flared Variant 1 installer backdrop (`macos/BlackwallApp/Resources/dmg-background.png`, `1200×800 @ 144 DPI`) and custom brushed-silver volume icon (`VolumeIcon-1024.png` / `VolumeIcon.icns`), applied via `--dmg-background` and `--volume-icon` in `scripts/packaging/package_macos.py` and `.github/workflows/release_packages.yml` (with Finder layout applied before `SetFile -a C` so `.VolumeIcon.icns` stays intact).
- **Custom macOS Menu Bar Template Icon (`Blackwall.app`):** Added the Outline `"BW"` monochrome template icon (`macos/BlackwallApp/Resources/MenuBarIconTemplate.png`), bundled via `--menu-bar-icon` in `scripts/packaging/package_macos.py` and `.github/workflows/release_packages.yml`, with live protection state (`Protected` / `Quarantine` / `Threat Blocked` / `Stopped`) displayed inside the dropdown menu.
- **Custom macOS App Icon (`Blackwall.app`):** Added the Cyber Y2K / Gen X Soft Club `"BW"` icon (`macos/BlackwallApp/Resources/AppIcon-1024.png` and `Blackwall.icns`), embedded via `CFBundleIconFile` and `--icon` in `scripts/packaging/package_macos.py` (PR #268; follows `v3.0.0-rc.1`).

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

_Promotes the validated `v3.0.0-rc.1` release candidate to `Blackwall v3.0.0 (Stable)`._

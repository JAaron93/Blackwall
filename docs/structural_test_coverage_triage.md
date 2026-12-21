# Structural Test-Coverage Triage (Zero-Direct-Test-Caller Symbols)

Date: 2026-12-21 · Graph snapshot: `Users-pretermodernist-Developer-Personal-Blackwall`, indexed 2026-12-21T01:55:54Z (watch scan 2026-12-21T04:34:52Z).

## 1. Purpose

Line/branch coverage answers "did this line run?" but not "is this symbol reachable from the test suite?". This document records a one-time triage of every production function/method in `src/blackwall/**` that has **zero inbound `CALLS` edges from files under `tests/`**, so the result is reproducible instead of an unverifiable prose claim. The full symbol sets are committed as [`docs/structural_test_coverage_triage_baseline.json`](structural_test_coverage_triage_baseline.json); the counts in this document are only a human-readable summary of those sets.

**Key caveat:** zero direct test callers does **not** mean untested. Click commands are invoked through `CliRunner`, Pydantic validators through model construction, watcher callbacks through file-system events, and BDD steps through pytest-bdd fixtures — none of which appear as direct `CALLS` from a `tests/` file. The full unit suite at this snapshot is **88.89% combined coverage** (lines 90.91%, branches 82.74%), so this triage is a reachability audit, not a coverage-gap list.

## 2. Method (reproducible)

Three read-only `query_graph` calls (project = `Users-pretermodernist-Developer-Personal-Blackwall`):

```cypher
MATCH (f:Function) WHERE f.file_path STARTS WITH 'src/blackwall/'
RETURN f.name, f.qualified_name, f.file_path, f.is_entry_point, f.decorator_tags;

MATCH (m:Method) WHERE m.file_path STARTS WITH 'src/blackwall/'
RETURN m.name, m.qualified_name, m.file_path, m.is_entry_point, m.decorator_tags;

MATCH (caller)-[:CALLS]->(callee) WHERE caller.file_path STARTS WITH 'tests/'
RETURN DISTINCT callee.qualified_name;
```

A fourth query replaces `tests/` with `src/` to distinguish symbols called only from production code from symbols with no callers at all. Set difference on `qualified_name` produces the zero-direct-test-caller set.

## 3. Results

| Measure | Count |
|---|---:|
| Production functions + methods in `src/blackwall/**` | 1,143 |
| Distinct callees directly called from `tests/**` | 1,367 |
| Production symbols with zero direct test callers | **590** |
| …of which have inbound calls from other `src/` symbols | 261 |
| …of which have no inbound callers at all | 329 |

### Exclusive classification of the 590 (applied in this order)

| Bucket | Count | Why it is not a test gap |
|---|---:|---|
| Dunder / protocol methods (`__init__`, `__aenter__`, …) | 121 | Invoked by Python runtime / context managers |
| Pydantic validators (`validate_*`, `field_validator`) | 55 | Invoked during model construction |
| `@property` accessors | 49 | Invoked via attribute access, not `CALLS` |
| Entry points (`main`, `*_command`, `is_entry_point`) | 23 | Invoked via `click.testing.CliRunner` / console script |
| Callback / listener / worker / `on_*` hooks | 18 | Invoked by event loops, watchdogs, alert buses |
| Other private helpers (`_`-prefixed) | 163 | Called within their own module; covered by module-level tests |
| Remaining public symbols | 161 | Needs the second-axis triage below |

### Second axis: the 329 with no inbound callers

After removing dunders, validators, properties and entry points, **105 symbols** remain. Of those, **27 are CLI commands/group functions** in `src/blackwall/cli.py`, directly exercised by `tests/unit/test_p2_cli_branches.py` (97 cases) via `CliRunner` — a deliberate invisibility of the graph, not a gap.

The remaining **78** symbols cluster as follows. Only the first three rows have per-symbol evidence in the test suite; all other rows are explicitly **unverified** and must not be read as proven coverage.

### Assessed with evidence

| File | Symbols | Evidence |
|---|---:|---|
| `enterprise/advanced_threat_detection/evaluation.py` | 21 | `tests/evaluation/` scenarios construct `EvaluationEnvironmentManager` and exercise store operations |
| `enterprise/advanced_threat_detection/alert_bus.py` | 8 | `tests/property/test_prompt_injection_properties.py`, `tests/step_defs/test_inbound_protocol_filter_bdd.py`, `tests/integration/test_orchestrator_breach_defenses.py` construct `AlertBus()` and call `publish`/`get_alerts` |
| `enterprise/advanced_threat_detection/orchestrator.py` | 4 | `tests/integration/test_orchestrator_breach_defenses.py` and mocked orchestrator unit suites exercise lifecycle methods |

### Unverified / unresolved (45 symbols)

| File | Symbols | Status |
|---|---:|---|
| `enterprise/mcp/falco_mcp.py` | 4 | Unverified — adapter abstraction |
| `threat_intel/circuit_breaker.py` | 3 | Unverified |
| `enterprise/kernel/probe.py` | 3 | Unverified |
| `enterprise/advanced_threat_detection/k8s.py` | 3 | Unverified |
| `threat_intel/harpoon.py` | 3 | Unverified |
| `policy/watcher.py` (`on_created`, `on_moved`) | 2 | **Unverified** — the available watcher tests call only `on_modified` (e.g. `tests/unit/test_policy_watcher_debounced.py`); no test evidence reaches `on_created` or `on_moved` |
| `policy/server.py` | 2 | Unverified |
| `policy/semantic.py` | 2 | Unverified (`triage` implementations) |
| `enterprise/identity/sidecar.py` | 2 | Unverified |
| `mcp/codebase_memory.py` | 2 | Unverified |
| `threat_intel/otx.py`, `attribution/provider.py`, `threat_intel/models.py`, `eval/aggregator.py`, `enterprise/pipeline/wrapper.py`, `threat_intel/orchestrator.py`, `resolver.py`, `enterprise/mcp/vault_mcp.py`, `api/webhook_listener.py`, `benchmarks/runner.py`, `eval/regression_tracker.py`, `security/vault.py`, `enterprise/mcp/sandbox_mcp.py`, `gateway/upstream.py`, `sync_resolver.py`, `enterprise/advanced_threat_detection/quota_enforcer.py`, `middleware/context_hygiene.py`, `enterprise/advanced_threat_detection/bridge.py`, `interception.py` | 1 each | Unverified — single symbol per module; spot-check before claiming coverage |

## 4. Conclusion and follow-up policy

- **No mandatory new tests result from this triage.** The 85% combined-coverage target is met at 88.89%, and the framework buckets (dunders, validators, properties, entry points, callbacks, private helpers) are explained by dynamic invocation or module-level tests. However, **45 of the 78 remaining public symbols are explicitly unverified** — notably `policy/watcher.py::on_created` / `on_moved`, which have no test evidence — so the triage is complete as an inventory but not as proof that every symbol is exercised.
- Treat "zero direct test callers" as a **triage signal only**. Do not open PRs to add direct tests for Click commands, Pydantic validators, dunders, or `@property` accessors — that would add chatty tests without increasing behavioral confidence.
- If a future change lowers branch coverage in one of the clustered modules, add a direct unit test for the specific branch rather than sweeping the whole bucket.

## 5. Reproducing / refreshing

1. Ensure the project is indexed: `index_status(project="Users-pretermodernist-Developer-Personal-Blackwall")`; re-index with `index_repository(mode="fast")` if stale.
2. Run the four Cypher queries above with `query_graph` and export the two `qualified_name` sets: the zero-direct-test-caller symbols and the distinct callees from `tests/**`.
3. Write a current snapshot in the baseline schema — `{"zero_direct_test_callers": [{"qualified_name", "name", "file_path", "bucket", "internally_called"}, ...], "tested_qualified_names": [...]}`.
4. Diff the **sets**, not just counts, against the committed baseline artifact:

   ```bash
   python scripts/compare_structural_triage.py /path/to/current-snapshot.json --fail-on-new
   ```

   This prints `new_zero_callers`, `resolved_zero_callers`, `new_zero_caller_files`, `new_tested` and `no_longer_tested`. Investigate **every** addition — including a single new untested function in an already-covered module. That case raises the zero-caller count without lowering the tested count or introducing a new file, so neither a count-only nor a file-only check would surface it; only the `qualified_name` set diff does.

5. Compare the current counts with the baseline artifact's `counts` object. When the graph legitimately changes, update this document's tables **and** the baseline artifact in the same commit so the set diff remains meaningful.
6. The baseline artifact's integrity is enforced by `tests/unit/test_structural_triage_baseline.py`: it checks that stored counts match the stored sets, that bucket counts sum to 590, that the tested and zero-caller sets are disjoint, and it includes two mutation scenarios proving the diff detects (a) a new untested symbol in an existing module and (b) a symbol swap that leaves both counts and the file set unchanged.

BDD health at this snapshot: 68 `.feature` files, 315/316 BDD tests collected, 0 undefined steps.

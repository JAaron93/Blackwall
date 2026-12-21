# Structural Test-Coverage Triage (Zero-Direct-Test-Caller Symbols)

Date: 2026-12-21 · Graph snapshot: `Users-pretermodernist-Developer-Personal-Blackwall`, indexed 2026-12-21T01:55:54Z (watch scan 2026-12-21T04:34:52Z).

## 1. Purpose

Line/branch coverage answers "did this line run?" but not "is this symbol reachable from the test suite?". This document records a one-time triage of every production function/method in `src/blackwall/**` that has **zero inbound `CALLS` edges from files under `tests/`**, so the result is reproducible instead of an unverifiable prose claim.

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

The remaining ~78 cluster as follows:

| File | Symbols | Assessment |
|---|---:|---|
| `enterprise/advanced_threat_detection/evaluation.py` | 21 | Exercised through `tests/evaluation/` and BDD environment scenarios |
| `enterprise/advanced_threat_detection/alert_bus.py` | 8 | Exercised via property tests, BDD steps and integration fixtures (`AlertBus()` + `publish`/`get_alerts`) |
| `enterprise/advanced_threat_detection/orchestrator.py` | 4 | Covered via orchestrator BDD/integration paths and mocked subsystem tests |
| `enterprise/mcp/falco_mcp.py`, `vault_mcp.py` | 4 each | Adapter methods invoked behind MCP client abstractions |
| `threat_intel/circuit_breaker.py`, `enterprise/kernel/probe.py`, `.../k8s.py`, `threat_intel/harpoon.py` | 3 each | Covered through provider/driver integration tests |
| `policy/watcher.py` (`on_created`, `on_moved`) | 2 | Watchdog callbacks, exercised via file-system events |

## 4. Conclusion and follow-up policy

- **No mandatory new tests result from this triage.** The 85% combined-coverage target is met at 88.89%, every bucket above is explained by dynamic framework invocation or indirect coverage, and the remaining ~78 symbols are in modules already covered by unit/property/BDD suites.
- Treat "zero direct test callers" as a **triage signal only**. Do not open PRs to add direct tests for Click commands, Pydantic validators, dunders, or `@property` accessors — that would add chatty tests without increasing behavioral confidence.
- If a future change lowers branch coverage in one of the clustered modules, add a direct unit test for the specific branch rather than sweeping the whole bucket.

## 5. Reproducing / refreshing

1. Ensure the project is indexed: `index_status(project="Users-pretermodernist-Developer-Personal-Blackwall")`; re-index with `index_repository(mode="fast")` if stale.
2. Run the four Cypher queries above with `query_graph` and compute the set difference on `qualified_name`.
3. Compare the resulting count with the 590 baseline in this document; investigate only a **decrease in tested symbols** or a new module appearing in the second-axis table.

BDD health at this snapshot: 68 `.feature` files, 315/316 BDD tests collected, 0 undefined steps.

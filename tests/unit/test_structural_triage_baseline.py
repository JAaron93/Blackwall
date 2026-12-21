"""Integrity checks and a mutation check for the structural-triage baseline.

The baseline artifact exists so the refresh procedure can diff *symbol sets*,
not just counts. These tests prove the artifact is internally consistent and
that the set diff catches the case a count cannot: a new untested symbol in an
existing module, with no change to the tested count or the set of files.
"""

from __future__ import annotations

import copy
import json

from scripts.compare_structural_triage import (
    BASELINE_PATH,
    diff_snapshot,
    load_baseline,
)

BASELINE = load_baseline()


def test_baseline_counts_match_stored_sets() -> None:
    counts = BASELINE["counts"]
    zero = BASELINE["zero_direct_test_callers"]
    names = [entry["qualified_name"] for entry in zero]

    assert len(names) == len(set(names)) == counts["zero_direct_test_callers"] == 590
    assert len(BASELINE["tested_qualified_names"]) == counts["distinct_test_callees"] == 1367
    assert len(set(BASELINE["tested_qualified_names"])) == counts["distinct_test_callees"]
    assert counts["production_symbols"] == 1143
    assert counts["internally_called_of_zero"] == sum(
        entry["internally_called"] for entry in zero
    )
    assert counts["no_inbound_callers"] == sum(
        not entry["internally_called"] for entry in zero
    )
    # Tested and zero-caller sets must be disjoint.
    assert set(names).isdisjoint(BASELINE["tested_qualified_names"])


def test_baseline_bucket_counts_match_doc() -> None:
    buckets = BASELINE["counts"]["buckets"]
    assert buckets == {
        "dunder": 121,
        "validator": 55,
        "property": 49,
        "entry_point": 23,
        "callback": 18,
        "private_helper": 163,
        "public_other": 161,
    }
    assert sum(buckets.values()) == BASELINE["counts"]["zero_direct_test_callers"]


def test_baseline_second_axis_counts_match_doc() -> None:
    axis = BASELINE["counts"]["second_axis"]
    assert axis == {
        "remainder": 105,
        "cli_via_runner": 27,
        "other": 78,
        "other_assessed_with_evidence": 33,
        "other_unverified": 45,
    }
    assert axis["cli_via_runner"] + axis["other"] == axis["remainder"]
    assert axis["other_assessed_with_evidence"] + axis["other_unverified"] == axis["other"]


def _current_from_baseline() -> dict[str, object]:
    return {
        "zero_direct_test_callers": copy.deepcopy(BASELINE["zero_direct_test_callers"]),
        "tested_qualified_names": list(BASELINE["tested_qualified_names"]),
    }


def test_set_diff_detects_new_untested_symbol_in_existing_module() -> None:
    """A count can rise without any new module; the set diff still catches it."""
    current = _current_from_baseline()
    existing_file = BASELINE["zero_direct_test_callers"][0]["file_path"]
    added = "Users-pretermodernist-Developer-Personal-Blackwall.src.blackwall.new_helper"
    current["zero_direct_test_callers"].append(  # type: ignore[union-attr]
        {"qualified_name": added, "name": "new_helper", "file_path": existing_file}
    )

    diff = diff_snapshot(BASELINE, current)  # type: ignore[arg-type]

    assert diff["new_zero_callers"] == [added]
    assert diff["new_zero_caller_files"] == []  # no new module appeared
    assert diff["new_tested"] == []
    assert diff["resolved_zero_callers"] == []


def test_set_diff_detects_swap_with_unchanged_counts() -> None:
    """No count and no file change: only a set comparison finds the swap."""
    current = _current_from_baseline()
    entries = current["zero_direct_test_callers"]  # type: ignore[index]
    removed = entries.pop(0)
    existing_file = entries[0]["file_path"]
    added = "Users-pretermodernist-Developer-Personal-Blackwall.src.blackwall.swapped_helper"
    entries.append(
        {"qualified_name": added, "name": "swapped_helper", "file_path": existing_file}
    )
    # Keep the tested-set size unchanged while the resolved symbol becomes tested.
    current["tested_qualified_names"].remove(BASELINE["tested_qualified_names"][0])  # type: ignore[union-attr]
    current["tested_qualified_names"].append(removed["qualified_name"])  # type: ignore[union-attr]

    diff = diff_snapshot(BASELINE, current)  # type: ignore[arg-type]

    assert len(diff["new_zero_callers"]) == len(diff["resolved_zero_callers"]) == 1
    assert diff["new_zero_callers"] == [added]
    assert diff["resolved_zero_callers"] == [removed["qualified_name"]]
    assert diff["new_zero_caller_files"] == []
    assert len(diff["new_tested"]) == len(diff["no_longer_tested"]) == 1


def test_baseline_artifact_is_committed_under_docs() -> None:
    assert BASELINE_PATH.is_file()
    assert json.loads(BASELINE_PATH.read_text(encoding="utf-8")) == BASELINE

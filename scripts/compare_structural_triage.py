#!/usr/bin/env python3
"""Diff a structural-triage snapshot against the committed baseline set.

The triage document records only counts; a count alone cannot detect a new
untested function added to an existing module (the zero-caller count rises
while the tested count and file set stay the same). This helper compares the
actual ``qualified_name`` sets so such additions are surfaced for review.

A "current" snapshot must use the same shape as the baseline artifact:
``{"zero_direct_test_callers": [{"qualified_name": ..., "file_path": ...}, ...],
   "tested_qualified_names": [...]}``. See the triage doc for how to export
those sets from ``codebase-memory-mcp``.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

BASELINE_PATH = (
    Path(__file__).resolve().parents[1]
    / "docs"
    / "structural_test_coverage_triage_baseline.json"
)


def load_baseline(path: Path = BASELINE_PATH) -> dict[str, Any]:
    """Load the committed baseline artifact."""
    return json.loads(path.read_text(encoding="utf-8"))


def diff_snapshot(
    baseline: dict[str, Any], current: dict[str, Any]
) -> dict[str, list[str]]:
    """Compare a current snapshot's symbol sets with the baseline's.

    Returns sorted lists of additions/removals on both axes plus the set of
    files that newly contain a zero-direct-test-caller symbol.
    """
    base_zero = {
        entry["qualified_name"] for entry in baseline["zero_direct_test_callers"]
    }
    current_zero_entries = current["zero_direct_test_callers"]
    current_zero = {entry["qualified_name"] for entry in current_zero_entries}
    base_tested = set(baseline["tested_qualified_names"])
    current_tested = set(current["tested_qualified_names"])

    added_zero = current_zero - base_zero
    base_files = {
        entry["file_path"] for entry in baseline["zero_direct_test_callers"]
    }
    current_files = {
        entry["file_path"]
        for entry in current_zero_entries
        if entry["qualified_name"] in added_zero
    }

    return {
        "new_zero_callers": sorted(added_zero),
        "resolved_zero_callers": sorted(base_zero - current_zero),
        "new_zero_caller_files": sorted(current_files - base_files),
        "new_tested": sorted(current_tested - base_tested),
        "no_longer_tested": sorted(base_tested - current_tested),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("current", type=Path, help="current snapshot JSON file")
    parser.add_argument(
        "--baseline", type=Path, default=BASELINE_PATH, help="baseline JSON file"
    )
    parser.add_argument(
        "--fail-on-new",
        action="store_true",
        help="exit 1 when any new zero-direct-test-caller symbol appears",
    )
    args = parser.parse_args()

    diff = diff_snapshot(load_baseline(args.baseline), json.loads(args.current.read_text(encoding="utf-8")))
    for label, values in diff.items():
        print(f"{label} ({len(values)}):")
        for value in values:
            print(f"  {value}")
    if args.fail_on_new and diff["new_zero_callers"]:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

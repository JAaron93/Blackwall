"""Extract curated release notes from CHANGELOG.md for GitHub Releases."""

from __future__ import annotations

import argparse
import re
from pathlib import Path

_HEADING_RE = re.compile(r"^##\s+\[(?P<label>[^\]]+)\].*$")

_AD_HOC_NOTICE = """## macOS Installation & Signing Notice (Ad-hoc Signed)

These `.dmg` installers are **ad-hoc signed** (`codesign -s -`) and are not notarized through the paid Apple Developer Program:

1. **Verify download integrity** before opening:
   ```bash
   shasum -a 256 -c Blackwall-*.dmg.sha256
   ```
2. Open the `.dmg` and drag `Blackwall.app` into `/Applications`.
3. On first launch, allow the app once in **System Settings → Privacy & Security → Open Anyway** (or run `xattr -dr com.apple.quarantine /Applications/Blackwall.app`)."""

_NOTARIZED_NOTICE = """## macOS Verification (Developer ID & Notarized)

These `.dmg` installers are Developer ID signed and Apple notarized. Verify checksum integrity before installing:
```bash
shasum -a 256 -c Blackwall-*.dmg.sha256
```"""

_SIGNING_NOTICES = {
    "ad-hoc": _AD_HOC_NOTICE,
    "developer-id-notarized": _NOTARIZED_NOTICE,
}


def _candidate_labels(tag_or_version: str) -> list[str]:
    cleaned = tag_or_version.strip()
    no_v = cleaned.removeprefix("v")
    candidates = [cleaned, no_v]
    rc_match = re.fullmatch(r"(\d+\.\d+\.\d+)rc(\d+)", no_v)
    if rc_match:
        hyphenated = f"{rc_match.group(1)}-rc.{rc_match.group(2)}"
        candidates.extend([hyphenated, f"v{hyphenated}"])
    return candidates


def extract_release_notes(
    changelog_text: str,
    tag_or_version: str,
    *,
    signing_mode: str | None = None,
) -> str:
    """Return the markdown body for ``tag_or_version`` from ``CHANGELOG.md``."""
    if not changelog_text.strip():
        raise ValueError("CHANGELOG text cannot be empty")
    if not tag_or_version.strip():
        raise ValueError("tag_or_version cannot be empty")
    if signing_mode is not None and signing_mode not in _SIGNING_NOTICES:
        raise ValueError(
            f"Unsupported signing_mode {signing_mode!r}; expected one of {sorted(_SIGNING_NOTICES)}"
        )

    sections: dict[str, list[str]] = {}
    current_label: str | None = None
    for line in changelog_text.splitlines():
        match = _HEADING_RE.match(line.strip())
        if match:
            current_label = match.group("label").strip()
            sections[current_label] = []
            continue
        if current_label is not None:
            sections[current_label].append(line)

    matched_body: str | None = None
    for candidate in _candidate_labels(tag_or_version):
        if candidate in sections:
            body = "\n".join(sections[candidate]).strip()
            if body:
                matched_body = body
                break

    if matched_body is None and "Unreleased" in sections:
        body = "\n".join(sections["Unreleased"]).strip()
        if body:
            matched_body = body

    if matched_body is None:
        raise ValueError(
            f"No matching section for {tag_or_version!r} (or [Unreleased]) found in CHANGELOG"
        )

    if signing_mode is not None:
        return f"{matched_body}\n\n{_SIGNING_NOTICES[signing_mode]}"
    return matched_body


def write_release_notes(
    changelog_path: Path,
    tag_or_version: str,
    output_path: Path,
    *,
    signing_mode: str | None = None,
) -> Path:
    """Extract release notes from ``changelog_path`` and write to ``output_path``."""
    notes = extract_release_notes(
        changelog_path.read_text(encoding="utf-8"),
        tag_or_version,
        signing_mode=signing_mode,
    )
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(notes + "\n", encoding="utf-8")
    return output_path


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Extract release notes from CHANGELOG.md")
    parser.add_argument("--changelog", required=True, type=Path)
    parser.add_argument("--tag", required=True)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument(
        "--signing-mode",
        choices=sorted(_SIGNING_NOTICES),
        default=None,
    )
    args = parser.parse_args(argv)
    write_release_notes(
        args.changelog,
        args.tag,
        args.output,
        signing_mode=args.signing_mode,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

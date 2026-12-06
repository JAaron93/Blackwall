"""Hypothesis property tests for TASK-F04 release version & artifact contracts."""

from __future__ import annotations

import re

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from scripts.packaging.package_macos import dmg_name_for_arch, normalize_release_version

_NUMERIC_BUNDLE_RE = re.compile(r"^\d+\.\d+\.\d+$")


@given(
    major=st.integers(min_value=1, max_value=99),
    minor=st.integers(min_value=0, max_value=99),
    patch=st.integers(min_value=0, max_value=99),
    rc=st.one_of(st.none(), st.integers(min_value=1, max_value=50)),
)
@settings(max_examples=100)
def test_property_valid_release_tag_acceptance(
    major: int, minor: int, patch: int, rc: int | None
) -> None:
    tag = f"v{major}.{minor}.{patch}"
    if rc is not None:
        tag = f"{tag}-rc.{rc}"

    parsed = normalize_release_version(tag)
    assert _NUMERIC_BUNDLE_RE.match(parsed.bundle_short_version)
    assert parsed.is_prerelease is (rc is not None)
    if rc is None:
        assert parsed.pep440_version == f"{major}.{minor}.{patch}"
        assert parsed.semver_version == f"{major}.{minor}.{patch}"
    else:
        assert parsed.pep440_version == f"{major}.{minor}.{patch}rc{rc}"
        assert parsed.semver_version == f"{major}.{minor}.{patch}-rc.{rc}"


@given(
    bad_tag=st.one_of(
        st.text(max_size=12).filter(
            lambda s: not re.match(r"^v?\d+\.\d+\.\d+([-.]?(?:rc|a|b|alpha|beta|dev)\.?\d+)?$", s.strip())
        ),
        st.sampled_from(["v3-stable", "v3.1-stable", "windows-x64", ""]),
    )
)
@settings(max_examples=100)
def test_property_invalid_release_tag_rejection(bad_tag: str) -> None:
    with pytest.raises(ValueError):
        normalize_release_version(bad_tag)


@given(
    bad_arch=st.text(min_size=1, max_size=20).filter(
        lambda s: s.strip().lower() not in {"arm64", "x86_64"}
    )
)
@settings(max_examples=100)
def test_property_non_macos_arch_rejection(bad_arch: str) -> None:
    with pytest.raises(ValueError):
        dmg_name_for_arch(bad_arch)

"""Remaining branch coverage for :mod:`blackwall.cli` (P2 coverage task).

Exercises CLI error paths, output formats, and command branches that the
existing unit/BDD suites do not reach. Every dependency is patched at the
``blackwall.cli.*`` module boundary: no real daemon, child process, signal,
network call, or live GCP/TypeSafe credential is ever used.
"""

from __future__ import annotations

import asyncio
import json
import signal
import subprocess
import sys
from enum import Enum
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import click
import pytest
from click.testing import CliRunner, Result
from google.auth.exceptions import DefaultCredentialsError

import blackwall.cli as cli_module
from blackwall.cli import (
    _get_db_status,
    _run_gateway,
    _safe_close_repo,
    cli,
    compute_verdict,
    detect_indicator_type,
    validate_gcp_credentials,
)
from blackwall.threat_intel.models import ThreatIndicatorType, ThreatIntelResponse


def _response(
    *,
    risk: float = 0.0,
    malicious: bool = False,
    categories: list[str] | None = None,
    families: list[str] | None = None,
    refs: list[str] | None = None,
) -> ThreatIntelResponse:
    """Build a synthetic response; all values are invented for this test file."""
    return ThreatIntelResponse(
        indicator="synthetic.invalid",
        indicator_type=ThreatIndicatorType.DOMAIN,
        is_malicious=malicious,
        risk_score=risk,
        pulse_count=2,
        threat_categories=categories or [],
        malware_families=families or [],
        references=refs or [],
        provider_name="synthetic-provider",
    )


@pytest.fixture
def orchestrator() -> MagicMock:
    """A dependency stand-in that never touches a database or a provider."""
    orch = MagicMock()
    orch.lookup = AsyncMock(return_value=_response())
    orch.get_pulse = AsyncMock(return_value={"id": "synthetic-pulse"})
    orch.get_cache_stats = AsyncMock(return_value={})
    orch.clear_cache = AsyncMock(return_value=0)
    orch.get_providers = MagicMock(return_value=[])
    orch.repository = MagicMock()
    return orch


def _invoke_with_orch(orch: MagicMock, args: list[str], **kwargs: Any) -> Result:
    with patch("blackwall.cli.get_orchestrator", return_value=orch):
        return CliRunner().invoke(cli, args, **kwargs)


# --- pure helpers -------------------------------------------------------------


def test_detect_indicator_type_rejects_blank_input() -> None:
    with pytest.raises(ValueError, match="Indicator cannot be empty"):
        detect_indicator_type("   ")


@pytest.mark.parametrize(
    ("risk", "malicious", "expected"),
    [
        (0.90, False, "BLOCK"),
        (0.30, True, "BLOCK"),
        (0.25, True, "BLOCK"),
        (0.30, False, "WARN"),
        (0.10, True, "WARN"),
        (0.0, False, "ALLOW"),
    ],
)
def test_compute_verdict_threshold_bands(
    risk: float, malicious: bool, expected: str
) -> None:
    assert compute_verdict(_response(risk=risk, malicious=malicious)) == expected


async def test_safe_close_repo_swallows_flush_metrics_failure() -> None:
    orch = MagicMock()
    orch.flush_metrics = MagicMock(side_effect=RuntimeError("metrics offline"))
    repo = MagicMock()
    repo.close = MagicMock()

    await _safe_close_repo(repo, orchestrator=orch)

    repo.close.assert_called_once_with()


async def test_safe_close_repo_tolerates_none_repo_and_sync_flush() -> None:
    orch = MagicMock()
    orch.flush_metrics = MagicMock(return_value="flushed")

    await _safe_close_repo(None, orchestrator=orch)

    orch.flush_metrics.assert_called_once_with()


async def test_safe_close_repo_skips_non_callable_close() -> None:
    await _safe_close_repo(SimpleNamespace(close=None))


async def test_safe_close_repo_awaits_async_close() -> None:
    closed = AsyncMock()

    await _safe_close_repo(SimpleNamespace(close=closed))

    closed.assert_awaited_once_with()


async def test_get_db_status_reports_query_error_and_closes_repo() -> None:
    repo = MagicMock()
    repo.initialize = AsyncMock(side_effect=RuntimeError("db unavailable"))
    repo.close = MagicMock()

    with patch("blackwall.cli.SQLiteThreatRepository", return_value=repo):
        stats, incidents, error = await _get_db_status("/synthetic/threats.db")

    assert (stats, incidents) == (None, None)
    assert error == "db unavailable"
    repo.close.assert_called_once_with()


# --- ``check`` command --------------------------------------------------------


@pytest.mark.parametrize(
    ("type_arg", "expected"),
    [
        ("hash", ThreatIndicatorType.FILE_HASH),
        ("ipv6", ThreatIndicatorType.IPV6),
    ],
)
def test_check_type_override_alias_and_value(
    orchestrator: MagicMock, type_arg: str, expected: ThreatIndicatorType
) -> None:
    result = _invoke_with_orch(
        orchestrator, ["check", "::1", "--type", type_arg]
    )

    assert result.exit_code == 0
    assert orchestrator.lookup.call_args.kwargs["indicator_type"] is expected


def test_check_type_name_lookup_when_name_differs_from_value(
    orchestrator: MagicMock, monkeypatch: pytest.MonkeyPatch
) -> None:
    class SyntheticType(Enum):
        IPV4 = "synthetic-value"

    monkeypatch.setattr(cli_module, "ThreatIndicatorType", SyntheticType)

    result = _invoke_with_orch(
        orchestrator, ["check", "::1", "--type", "ipv4"]
    )

    assert result.exit_code == 0
    assert (
        orchestrator.lookup.call_args.kwargs["indicator_type"]
        is SyntheticType.IPV4
    )


def test_check_rejects_unknown_type_override(orchestrator: MagicMock) -> None:
    result = _invoke_with_orch(
        orchestrator, ["check", "8.8.8.8", "--type", "bogus"]
    )

    assert result.exit_code != 0
    assert "Invalid indicator type: bogus" in result.output
    orchestrator.lookup.assert_not_called()


def test_check_wraps_lookup_failure(orchestrator: MagicMock) -> None:
    orchestrator.lookup = AsyncMock(side_effect=RuntimeError("provider offline"))

    result = _invoke_with_orch(orchestrator, ["check", "8.8.8.8"])

    assert result.exit_code != 0
    assert "Threat intelligence lookup failed: provider offline" in result.output


def test_check_table_renders_warn_and_empty_families(
    orchestrator: MagicMock,
) -> None:
    orchestrator.lookup = AsyncMock(return_value=_response(risk=0.30))

    result = _invoke_with_orch(orchestrator, ["check", "synthetic.invalid"])

    assert result.exit_code == 0
    assert "WARN" in result.output
    assert "None" in result.output


# --- ``threat-intel lookup`` command ------------------------------------------


def test_lookup_rejects_unknown_type_override(orchestrator: MagicMock) -> None:
    result = _invoke_with_orch(
        orchestrator, ["threat-intel", "lookup", "8.8.8.8", "--type", "bogus"]
    )

    assert result.exit_code != 0
    assert "Invalid indicator type: bogus" in result.output
    orchestrator.lookup.assert_not_called()


def test_lookup_rejects_undetectable_indicator(orchestrator: MagicMock) -> None:
    result = _invoke_with_orch(
        orchestrator, ["threat-intel", "lookup", "??synthetic??"]
    )

    assert result.exit_code != 0
    assert "Could not automatically detect indicator type" in result.output


def test_lookup_wraps_lookup_failure(orchestrator: MagicMock) -> None:
    orchestrator.lookup = AsyncMock(side_effect=RuntimeError("lookup offline"))

    result = _invoke_with_orch(
        orchestrator, ["threat-intel", "lookup", "8.8.8.8"]
    )

    assert result.exit_code != 0
    assert "Threat intelligence lookup failed: lookup offline" in result.output


def test_lookup_json_format_emits_structured_payload(
    orchestrator: MagicMock,
) -> None:
    orchestrator.lookup = AsyncMock(return_value=_response(risk=0.55))

    result = _invoke_with_orch(
        orchestrator,
        ["threat-intel", "lookup", "synthetic.invalid", "--format", "json"],
    )

    assert result.exit_code == 0
    payload = json.loads(result.output)
    assert payload["verdict"] == "BLOCK"
    assert payload["indicator"] == "synthetic.invalid"
    assert payload["is_malicious"] is False


def test_lookup_verbose_table_prints_optional_sections(
    orchestrator: MagicMock,
) -> None:
    orchestrator.lookup = AsyncMock(
        return_value=_response(
            refs=["https://synthetic.invalid/ref"],
            categories=["synthetic-cat"],
            families=["SyntheticFamily"],
        )
    )

    result = _invoke_with_orch(
        orchestrator,
        ["threat-intel", "lookup", "synthetic.invalid", "--verbose"],
    )

    assert result.exit_code == 0
    for fragment in (
        "External References",
        "https://synthetic.invalid/ref",
        "Threat Categories",
        "synthetic-cat",
        "Malware Families",
        "SyntheticFamily",
    ):
        assert fragment in result.output


def test_lookup_verbose_table_omits_empty_sections(
    orchestrator: MagicMock,
) -> None:
    result = _invoke_with_orch(
        orchestrator,
        ["threat-intel", "lookup", "synthetic.invalid", "-v"],
    )

    assert result.exit_code == 0
    assert "External References" not in result.output
    assert "Threat Categories" not in result.output
    assert "Malware Families" not in result.output


def test_lookup_type_alias_hash_maps_to_file_hash(
    orchestrator: MagicMock,
) -> None:
    result = _invoke_with_orch(
        orchestrator,
        ["threat-intel", "lookup", "synthetic.invalid", "--type", "hash"],
    )

    assert result.exit_code == 0
    assert (
        orchestrator.lookup.call_args.kwargs["indicator_type"]
        is ThreatIndicatorType.FILE_HASH
    )


# --- ``pulse`` / cache / providers -------------------------------------------


def test_pulse_wraps_fetch_failure(orchestrator: MagicMock) -> None:
    orchestrator.get_pulse = AsyncMock(side_effect=RuntimeError("otx offline"))

    result = _invoke_with_orch(
        orchestrator, ["threat-intel", "pulse", "synthetic-pulse"]
    )

    assert result.exit_code != 0
    assert "Failed fetching pulse synthetic-pulse: otx offline" in result.output


def test_pulse_table_handles_non_list_fields_and_ioc_fallback(
    orchestrator: MagicMock,
) -> None:
    orchestrator.get_pulse = AsyncMock(
        return_value={
            "name": "Synthetic Pulse",
            "description": "x" * 200,
            "tags": "not-a-list",
            "malware_families": "not-a-list-either",
            "references": "not-a-list",
            "indicators": ["ioc-a", "ioc-b"],
        }
    )

    result = _invoke_with_orch(
        orchestrator, ["threat-intel", "pulse", "synthetic-pulse"]
    )

    assert result.exit_code == 0
    assert "Synthetic Pulse" in result.output
    assert "not-a-list" in result.output
    assert "not-a-list-either" in result.output
    assert "None" in result.output
    assert "2" in result.output


@pytest.mark.parametrize("expired_only", [True, False])
def test_cache_clear_reports_requested_scope(
    orchestrator: MagicMock, expired_only: bool
) -> None:
    orchestrator.clear_cache = AsyncMock(return_value=3)
    args = ["threat-intel", "cache", "clear"]
    if expired_only:
        args.append("--expired-only")

    result = _invoke_with_orch(orchestrator, args)

    assert result.exit_code == 0
    orchestrator.clear_cache.assert_awaited_once_with(expired_only=expired_only)
    scope = "expired" if expired_only else "all"
    assert f"3 {scope} cache records" in result.output


def test_cache_clear_wraps_failure(orchestrator: MagicMock) -> None:
    orchestrator.clear_cache = AsyncMock(side_effect=RuntimeError("evict failed"))

    result = _invoke_with_orch(orchestrator, ["threat-intel", "cache", "clear"])

    assert result.exit_code != 0
    assert "Failed clearing cache: evict failed" in result.output


def test_cache_status_json_and_zero_hit_rate(orchestrator: MagicMock) -> None:
    orchestrator.get_cache_stats = AsyncMock(
        return_value={
            "total_entries": 1,
            "active_entries": 0,
            "expired_entries": 1,
            "size_bytes": 1024,
            "hits": 0,
            "misses": 0,
        }
    )

    result = _invoke_with_orch(
        orchestrator, ["threat-intel", "cache", "status", "-f", "json"]
    )

    assert result.exit_code == 0
    assert json.loads(result.output)["misses"] == 0

    table = _invoke_with_orch(orchestrator, ["threat-intel", "cache", "status"])
    assert table.exit_code == 0
    assert "0.0%" in table.output


def test_cache_status_wraps_query_failure(orchestrator: MagicMock) -> None:
    orchestrator.get_cache_stats = AsyncMock(side_effect=RuntimeError("cache down"))

    result = _invoke_with_orch(orchestrator, ["threat-intel", "cache", "status"])

    assert result.exit_code != 0
    assert "Failed querying cache status: cache down" in result.output


def _degraded_providers() -> list[SimpleNamespace]:
    class Circuit(Enum):
        OPEN = "OPEN"

    return [
        SimpleNamespace(
            name="degraded",
            is_healthy=AsyncMock(side_effect=RuntimeError("health down")),
            get_remaining_budget=MagicMock(side_effect=RuntimeError("budget down")),
            circuit_state=Circuit.OPEN,
            supported_indicators=[ThreatIndicatorType.DOMAIN],
        ),
        SimpleNamespace(
            name="explicit",
            state="CLOSED",
            is_healthy=AsyncMock(return_value=False),
            get_remaining_budget=MagicMock(return_value=0),
            supported_indicators=[],
            provider=SimpleNamespace(auth_key=None),
        ),
    ]


def test_providers_json_format(orchestrator: MagicMock) -> None:
    orchestrator.get_providers = MagicMock(
        return_value=[
            SimpleNamespace(
                name="synthetic",
                is_healthy=AsyncMock(return_value=True),
                get_remaining_budget=MagicMock(return_value=17),
                circuit_state="CLOSED",
                supported_indicators=[ThreatIndicatorType.IPV4],
                api_key="synthetic-secret",
            )
        ]
    )

    result = _invoke_with_orch(
        orchestrator, ["threat-intel", "providers", "--format", "JSON"]
    )

    assert result.exit_code == 0
    data = json.loads(result.output)
    assert data[0]["health"] == "Healthy"
    assert "synthetic-secret" not in result.output


def test_providers_reports_down_health_and_budget_fallback(
    orchestrator: MagicMock,
) -> None:
    orchestrator.get_providers = MagicMock(return_value=_degraded_providers())

    result = _invoke_with_orch(
        orchestrator, ["threat-intel", "providers", "-f", "json"]
    )

    assert result.exit_code == 0
    data = json.loads(result.output)
    assert data[0] == {
        "name": "degraded",
        "health": "Down",
        "circuit_state": "OPEN",
        "remaining_budget": 0,
        "supported_indicators": ["DOMAIN"],
        "auth_status": "Unauthenticated / Public",
    }
    assert data[1]["circuit_state"] == "CLOSED"


def test_providers_table_marks_degraded_and_open(orchestrator: MagicMock) -> None:
    orchestrator.get_providers = MagicMock(return_value=_degraded_providers())

    result = _invoke_with_orch(orchestrator, ["threat-intel", "providers"])

    assert result.exit_code == 0
    for fragment in ("degraded", "OPEN", "DOMAIN", "explicit", "Degraded"):
        assert fragment in result.output


def test_providers_wraps_inspection_failure(orchestrator: MagicMock) -> None:
    orchestrator.get_providers = MagicMock(side_effect=RuntimeError("orchestrator down"))

    result = _invoke_with_orch(orchestrator, ["threat-intel", "providers"])

    assert result.exit_code != 0
    assert "Failed inspecting providers: orchestrator down" in result.output


# --- GCP credential validation ------------------------------------------------


@pytest.mark.parametrize("flag", ["1", "true", "TRUE", "yes"])
def test_validate_gcp_credentials_skip_variants(
    flag: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("BW_SKIP_GCP_CHECK", flag)
    monkeypatch.delenv("GCP_PROJECT", raising=False)
    monkeypatch.delenv("GOOGLE_CLOUD_PROJECT", raising=False)

    assert validate_gcp_credentials() == (True, "")


def test_validate_gcp_credentials_accepts_google_cloud_project_fallback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    creds = tmp_path / "adc.json"
    creds.write_text("{}", encoding="utf-8")
    monkeypatch.setenv("BW_SKIP_GCP_CHECK", "")
    monkeypatch.delenv("GCP_PROJECT", raising=False)
    monkeypatch.setenv("GOOGLE_CLOUD_PROJECT", "synthetic-project")
    monkeypatch.setenv("GOOGLE_APPLICATION_CREDENTIALS", str(creds))

    assert validate_gcp_credentials() == (True, "")


def test_validate_gcp_credentials_accepts_default_adc_location(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = tmp_path / "home"
    adc = home / ".config" / "gcloud" / "application_default_credentials.json"
    adc.parent.mkdir(parents=True)
    adc.write_text("{}", encoding="utf-8")
    monkeypatch.setattr(Path, "home", lambda: home)
    monkeypatch.setenv("BW_SKIP_GCP_CHECK", "")
    monkeypatch.setenv("GCP_PROJECT", "synthetic-project")
    monkeypatch.delenv("GOOGLE_APPLICATION_CREDENTIALS", raising=False)

    assert validate_gcp_credentials() == (True, "")


def test_validate_gcp_credentials_handles_ambient_adc_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(Path, "home", lambda: tmp_path / "no-adc-home")
    monkeypatch.setenv("BW_SKIP_GCP_CHECK", "")
    monkeypatch.setenv("GCP_PROJECT", "synthetic-project")
    monkeypatch.delenv("GOOGLE_APPLICATION_CREDENTIALS", raising=False)

    with patch(
        "blackwall.cli.google.auth.default",
        side_effect=DefaultCredentialsError("no ambient credentials"),
    ):
        valid, err = validate_gcp_credentials()

    assert valid is False
    assert "Application Default Credentials (ADC) not found" in err


def test_validate_gcp_credentials_rejects_missing_ambient_credentials(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(Path, "home", lambda: tmp_path / "no-adc-home")
    monkeypatch.setenv("BW_SKIP_GCP_CHECK", "")
    monkeypatch.setenv("GCP_PROJECT", "synthetic-project")
    monkeypatch.delenv("GOOGLE_APPLICATION_CREDENTIALS", raising=False)

    with patch("blackwall.cli.google.auth.default", return_value=(None, "project")):
        valid, err = validate_gcp_credentials()

    assert valid is False
    assert "Application Default Credentials (ADC) not found" in err


def test_validate_gcp_credentials_without_google_auth_module(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(Path, "home", lambda: tmp_path / "no-adc-home")
    monkeypatch.setattr(cli_module, "google", SimpleNamespace(auth=None))
    monkeypatch.setenv("BW_SKIP_GCP_CHECK", "")
    monkeypatch.setenv("GCP_PROJECT", "synthetic-project")
    monkeypatch.delenv("GOOGLE_APPLICATION_CREDENTIALS", raising=False)

    valid, err = validate_gcp_credentials()

    assert valid is False
    assert "Application Default Credentials (ADC) not found" in err


# --- ``init`` / ``stop`` / ``status`` ----------------------------------------


def test_init_does_not_overwrite_existing_configuration(tmp_path: Path) -> None:
    target = tmp_path / "home"
    target.mkdir()
    policy = target / "policy.yaml"
    gateway = target / "gateway.yaml"
    database = target / "threat_signatures.db"
    policy.write_text("synthetic-policy", encoding="utf-8")
    gateway.write_text("synthetic-gateway", encoding="utf-8")
    database.write_bytes(b"synthetic-db")

    result = CliRunner().invoke(cli, ["init", "--dir", str(target)])

    assert result.exit_code == 0
    assert policy.read_text(encoding="utf-8") == "synthetic-policy"
    assert gateway.read_text(encoding="utf-8") == "synthetic-gateway"
    assert database.read_bytes() == b"synthetic-db"


def test_init_defaults_to_home_blackwall_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setattr(Path, "home", lambda: home)

    result = CliRunner().invoke(cli, ["init"])

    assert result.exit_code == 0
    assert (home / ".blackwall" / "policy.yaml").is_file()
    assert "Initialized Blackwall configuration" in result.output


def test_init_awaits_awaitable_repository_close(tmp_path: Path) -> None:
    closed = AsyncMock()
    repo = SimpleNamespace(close=closed)
    target = tmp_path / "home"

    with patch("blackwall.cli.SQLiteThreatRepository", return_value=repo):
        result = CliRunner().invoke(cli, ["init", "--dir", str(target)])

    assert result.exit_code == 0
    closed.assert_awaited_once_with()


@pytest.mark.parametrize(
    ("repo", "expect_close"),
    [
        (SimpleNamespace(), False),
        (SimpleNamespace(close=None), False),
        (SimpleNamespace(close=MagicMock()), True),
    ],
)
def test_init_tolerates_repository_close_shapes(
    tmp_path: Path, repo: SimpleNamespace, expect_close: bool
) -> None:
    with patch("blackwall.cli.SQLiteThreatRepository", return_value=repo):
        result = CliRunner().invoke(cli, ["init", "--dir", str(tmp_path / "home")])

    assert result.exit_code == 0
    if expect_close:
        repo.close.assert_called_once_with()


@pytest.mark.parametrize("stopped", [True, False])
def test_stop_command_uses_patched_daemon_helpers(
    tmp_path: Path, stopped: bool
) -> None:
    pid_file = tmp_path / "blackwall.pid"

    with (
        patch("blackwall.cli.read_pid_file", return_value=4242),
        patch("blackwall.cli.is_process_alive", return_value=True),
        patch("blackwall.cli.is_blackwall_process", return_value=True),
        patch("blackwall.cli.stop_daemon", return_value=stopped) as stop,
        patch("blackwall.cli.remove_pid_file") as remove,
    ):
        result = CliRunner().invoke(cli, ["stop", "--pidfile", str(pid_file)])

    stop.assert_called_once_with(pid_file)
    if stopped:
        assert result.exit_code == 0
        assert "stopped successfully" in result.output
    else:
        assert result.exit_code != 0
        assert "Failed to stop Blackwall daemon" in result.output
        remove.assert_not_called()


def test_stop_uses_default_pidfile_location(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = tmp_path / "home"
    monkeypatch.setattr(Path, "home", lambda: home)

    with patch("blackwall.cli.read_pid_file", return_value=None) as read:
        result = CliRunner().invoke(cli, ["stop"])

    assert result.exit_code == 0
    read.assert_called_once_with(home / ".blackwall" / "blackwall.pid")


def test_status_falls_back_to_cwd_database(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cwd = tmp_path / "cwd"
    cwd.mkdir()
    monkeypatch.chdir(cwd)
    (cwd / "blackwall.db").write_bytes(b"synthetic")

    with (
        patch("blackwall.cli.Path.home", return_value=tmp_path / "home"),
        patch(
            "blackwall.cli._get_db_status",
            new_callable=AsyncMock,
            return_value=(None, None, "synthetic db error"),
        ),
    ):
        result = CliRunner().invoke(
            cli, ["status", "--db-path", str(tmp_path / "missing.db")]
        )

    assert result.exit_code == 0
    assert "./blackwall.db" in result.output
    assert "Inaccessible/Corrupted (synthetic db error)" in result.output


def test_status_with_empty_stats_and_no_incidents(tmp_path: Path) -> None:
    database = tmp_path / "threats.db"
    database.write_bytes(b"synthetic")

    with patch(
        "blackwall.cli._get_db_status",
        new_callable=AsyncMock,
        return_value=(None, None, None),
    ):
        result = CliRunner().invoke(cli, ["status", "--db-path", str(database)])

    assert result.exit_code == 0
    assert "DB Accessible" in result.output
    assert "Total Signatures" not in result.output
    assert "Recent Verdicts" not in result.output


def test_status_wraps_asyncio_failure(tmp_path: Path) -> None:
    database = tmp_path / "threats.db"
    database.write_bytes(b"synthetic")

    with (
        patch(
            "blackwall.cli._get_db_status",
            new_callable=MagicMock,
            return_value=MagicMock(),
        ),
        patch("blackwall.cli.asyncio.run", side_effect=RuntimeError("loop boom")),
    ):
        result = CliRunner().invoke(cli, ["status", "--db-path", str(database)])

    assert result.exit_code == 0
    assert "Inaccessible/Corrupted (loop boom)" in result.output


# --- ``_run_gateway`` coroutine ----------------------------------------------


@pytest.fixture
def gateway_stubs(tmp_path: Path) -> Any:
    home = tmp_path / "home"
    home.mkdir()
    repo = MagicMock()
    repo.close = MagicMock(return_value=None)
    server = MagicMock()
    server.start_http = AsyncMock()
    server.stop = AsyncMock()
    server.handle_stdio_stream = AsyncMock()
    with (
        patch("blackwall.cli.Path.home", return_value=home),
        patch("blackwall.cli.SQLiteThreatRepository", return_value=repo),
        patch("blackwall.cli.MCPGatewayServer", return_value=server) as server_cls,
        patch("google.genai.Client", return_value=MagicMock()),
        patch("blackwall.sync_resolver.SyncResolver", return_value=MagicMock()),
    ):
        yield SimpleNamespace(repo=repo, server=server, server_cls=server_cls)


def _signal_handler_shim() -> Any:
    """Make SIGINT fire immediately and SIGTERM hit the NotImplemented path."""

    def add_handler(sig: int, handler: Any) -> None:
        if sig == signal.SIGINT:
            handler()
        else:
            raise NotImplementedError

    return add_handler


async def test_run_gateway_http_wires_upstream_and_signal_handler(
    gateway_stubs: Any,
) -> None:
    upstream = MagicMock()
    upstream.start = AsyncMock()
    upstream.stop = AsyncMock()
    upstream.handle_request = MagicMock()

    async def invoke() -> None:
        loop = asyncio.get_running_loop()
        with patch.object(
            loop, "add_signal_handler", side_effect=_signal_handler_shim()
        ):
            await _run_gateway(
                transport="http",
                host="127.0.0.1",
                port=9229,
                auth_token=None,
                upstream_mgr=upstream,
                db_path="/synthetic/threats.db",
            )

    await invoke()

    upstream.start.assert_awaited_once_with()
    upstream.stop.assert_awaited_once_with()
    assert (
        gateway_stubs.server_cls.call_args.kwargs["downstream_handler"]
        is upstream.handle_request
    )
    gateway_stubs.server.start_http.assert_awaited_once_with()
    gateway_stubs.server.stop.assert_awaited_once_with()
    gateway_stubs.repo.close.assert_called_once_with()


async def test_run_gateway_repository_failure_fails_fast() -> None:
    with (
        patch(
            "blackwall.cli.SQLiteThreatRepository", side_effect=RuntimeError("db down")
        ),
        pytest.raises(
            RuntimeError, match="Failed to initialize SQLiteThreatRepository"
        ),
    ):
        await _run_gateway(
            transport="http",
            host="127.0.0.1",
            port=9229,
            auth_token=None,
            upstream_mgr=None,
            db_path="/synthetic/threats.db",
        )


async def test_run_gateway_stdio_stream_lifecycle(gateway_stubs: Any) -> None:
    loop = asyncio.get_running_loop()

    async def fake_read_pipe(factory: Any, stream: Any) -> tuple[None, None]:
        return None, None

    async def fake_write_pipe(
        factory: Any, stream: Any
    ) -> tuple[MagicMock, MagicMock]:
        return MagicMock(), MagicMock()

    with (
        patch.object(loop, "connect_read_pipe", side_effect=fake_read_pipe),
        patch.object(loop, "connect_write_pipe", side_effect=fake_write_pipe),
    ):
        await _run_gateway(
            transport="stdio",
            host="127.0.0.1",
            port=9229,
            auth_token=None,
            upstream_mgr=None,
            db_path="/synthetic/threats.db",
        )

    gateway_stubs.server.handle_stdio_stream.assert_awaited_once()
    gateway_stubs.server.stop.assert_awaited_once_with()


async def test_run_gateway_tolerates_repo_without_close(tmp_path: Path) -> None:
    home = tmp_path / "home"
    home.mkdir()
    repo = SimpleNamespace()
    server = MagicMock()
    server.start_http = AsyncMock()
    server.stop = AsyncMock()

    async def invoke() -> None:
        loop = asyncio.get_running_loop()
        with patch.object(
            loop, "add_signal_handler", side_effect=_signal_handler_shim()
        ):
            await _run_gateway(
                transport="http",
                host="127.0.0.1",
                port=9229,
                auth_token=None,
                upstream_mgr=None,
                db_path="/synthetic/threats.db",
            )

    with (
        patch("blackwall.cli.Path.home", return_value=home),
        patch("blackwall.cli.SQLiteThreatRepository", return_value=repo),
        patch("blackwall.cli.MCPGatewayServer", return_value=server),
        patch("google.genai.Client", return_value=MagicMock()),
        patch("blackwall.sync_resolver.SyncResolver", return_value=MagicMock()),
    ):
        await invoke()

    server.start_http.assert_awaited_once_with()


async def test_run_gateway_tolerates_cleanup_failures(gateway_stubs: Any) -> None:
    upstream = MagicMock()
    upstream.start = AsyncMock()
    upstream.handle_request = MagicMock()
    upstream.stop = AsyncMock(side_effect=RuntimeError("stop boom"))
    gateway_stubs.repo.close = MagicMock(side_effect=RuntimeError("close boom"))

    async def invoke() -> None:
        loop = asyncio.get_running_loop()
        with patch.object(
            loop, "add_signal_handler", side_effect=_signal_handler_shim()
        ):
            await _run_gateway(
                transport="http",
                host="127.0.0.1",
                port=9229,
                auth_token=None,
                upstream_mgr=upstream,
                db_path="/synthetic/threats.db",
            )

    await invoke()

    upstream.stop.assert_awaited_once_with()
    gateway_stubs.repo.close.assert_called_once_with()


# --- ``serve`` command --------------------------------------------------------


@pytest.fixture
def serve_stubs() -> Any:
    stubs = SimpleNamespace(
        load_env=MagicMock(),
        run=AsyncMock(),
        validate=MagicMock(return_value=(True, "")),
        daemonize=MagicMock(),
        read_pid=MagicMock(return_value=None),
        alive=MagicMock(return_value=False),
        upstream_cls=MagicMock(),
        write_pid=MagicMock(),
        remove_pid=MagicMock(),
        tray_cls=MagicMock(),
    )
    with (
        patch("blackwall.cli.load_protected_env", stubs.load_env),
        patch("blackwall.cli._run_gateway", stubs.run),
        patch("blackwall.cli.validate_gcp_credentials", stubs.validate),
        patch("blackwall.cli.daemonize", stubs.daemonize),
        patch("blackwall.cli.read_pid_file", stubs.read_pid),
        patch("blackwall.cli.is_process_alive", stubs.alive),
        patch("blackwall.cli.UpstreamManager", stubs.upstream_cls),
        patch("blackwall.cli.write_pid_file", stubs.write_pid),
        patch("blackwall.cli.remove_pid_file", stubs.remove_pid),
        patch("blackwall.cli.TrayBridge", stubs.tray_cls),
    ):
        yield stubs


def test_serve_wraps_protected_env_load_failure(serve_stubs: Any) -> None:
    serve_stubs.load_env.side_effect = RuntimeError("env boom")

    result = CliRunner().invoke(
        cli, ["serve", "--foreground", "--skip-gcp-check"]
    )

    assert result.exit_code != 0
    assert "Failed to load protected environment file: env boom" in result.output
    serve_stubs.run.assert_not_awaited()


def test_serve_continues_when_gcp_validation_succeeds(serve_stubs: Any) -> None:
    result = CliRunner().invoke(cli, ["serve", "--foreground"])

    assert result.exit_code == 0
    serve_stubs.validate.assert_called_once_with()
    serve_stubs.run.assert_awaited_once()


def test_serve_surfaces_gcp_validation_failure(serve_stubs: Any) -> None:
    serve_stubs.validate.return_value = (False, "synthetic GCP error")

    result = CliRunner().invoke(cli, ["serve", "--foreground"])

    assert result.exit_code != 0
    assert "synthetic GCP error" in result.output
    serve_stubs.validate.assert_called_once_with()
    serve_stubs.run.assert_not_awaited()


def test_serve_refuses_when_daemon_already_running(serve_stubs: Any) -> None:
    serve_stubs.read_pid.return_value = 4242
    serve_stubs.alive.return_value = True

    result = CliRunner().invoke(
        cli, ["serve", "--foreground", "--skip-gcp-check"]
    )

    assert result.exit_code != 0
    assert "already running (PID 4242)" in result.output
    serve_stubs.run.assert_not_awaited()


@pytest.mark.parametrize(
    ("options", "expected_kwargs"),
    [
        (["--wrap", "echo synthetic"], {"wrap_command": "echo synthetic"}),
        (
            ["--config", "/synthetic/gateway.yaml"],
            {"config_path": "/synthetic/gateway.yaml"},
        ),
    ],
)
def test_serve_builds_upstream_manager_from_options(
    serve_stubs: Any, options: list[str], expected_kwargs: dict[str, str]
) -> None:
    result = CliRunner().invoke(
        cli, ["serve", "--foreground", "--skip-gcp-check", *options]
    )

    assert result.exit_code == 0
    serve_stubs.upstream_cls.assert_called_once_with(**expected_kwargs)
    assert (
        serve_stubs.run.call_args.kwargs["upstream_mgr"]
        is serve_stubs.upstream_cls.return_value
    )


def test_serve_tolerates_broken_default_gateway_config(
    serve_stubs: Any, tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    home = tmp_path / "home"
    default_config = home / ".blackwall" / "gateway.yaml"
    default_config.parent.mkdir(parents=True)
    default_config.write_text("synthetic: true", encoding="utf-8")
    serve_stubs.upstream_cls.side_effect = RuntimeError("bad default yaml")

    with (
        patch("blackwall.cli.Path.home", return_value=home),
        caplog.at_level("WARNING", logger="blackwall.cli"),
    ):
        result = CliRunner().invoke(
            cli, ["serve", "--foreground", "--skip-gcp-check"]
        )

    assert result.exit_code == 0
    assert serve_stubs.run.call_args.kwargs["upstream_mgr"] is None
    assert "bad default yaml" in caplog.text


def test_serve_daemonizes_http_transport(serve_stubs: Any) -> None:
    result = CliRunner().invoke(
        cli, ["serve", "--transport", "http", "--skip-gcp-check"]
    )

    assert result.exit_code == 0
    serve_stubs.daemonize.assert_called_once()
    assert serve_stubs.run.await_count == 1


def test_serve_accepts_non_loopback_with_env_token(serve_stubs: Any) -> None:
    result = CliRunner().invoke(
        cli,
        [
            "serve",
            "--transport",
            "http",
            "--host",
            "0.0.0.0",
            "--foreground",
            "--skip-gcp-check",
        ],
        env={"BLACKWALL_AUTH_TOKEN": "synthetic-token"},
    )

    assert result.exit_code == 0
    assert serve_stubs.run.call_args.kwargs["auth_token"] == "synthetic-token"


@pytest.mark.parametrize(
    ("error", "message"),
    [
        (click.ClickException("synthetic click error"), "synthetic click error"),
        (RuntimeError("synthetic boom"), "Failed to start Blackwall gateway"),
    ],
)
def test_serve_maps_run_gateway_failures(
    serve_stubs: Any, tmp_path: Path, error: Exception, message: str
) -> None:
    serve_stubs.run.side_effect = error
    pid_file = tmp_path / "blackwall.pid"

    result = CliRunner().invoke(
        cli,
        [
            "serve",
            "--foreground",
            "--skip-gcp-check",
            "--pidfile",
            str(pid_file),
        ],
    )

    assert result.exit_code != 0
    assert message in result.output
    serve_stubs.write_pid.assert_called_once_with(pid_file)
    serve_stubs.remove_pid.assert_called_once_with(pid_file)


# --- ``service`` command group ------------------------------------------------


class FakeServiceError(Exception):
    """Stand-in for the service module's error type."""


@pytest.fixture
def service_stubs() -> Any:
    stubs = SimpleNamespace(
        is_macos=MagicMock(return_value=True),
        build_service_config=MagicMock(return_value="synthetic-config"),
        install_service=MagicMock(return_value="/synthetic/gateway.plist"),
        start_service=MagicMock(),
        stop_service=MagicMock(),
        service_status=MagicMock(
            return_value=subprocess.CompletedProcess([], 0, "", "")
        ),
        uninstall_service=MagicMock(return_value=True),
        configure_service=MagicMock(return_value="/synthetic/gateway.plist"),
        ServiceError=FakeServiceError,
        SERVICE_LABEL="com.blackwall.gateway",
        DEFAULT_PORT=9229,
    )
    with patch("blackwall.cli.gateway_service", stubs):
        yield stubs


@pytest.mark.parametrize(
    "args",
    [
        ["install"],
        ["start"],
        ["stop"],
        ["status"],
        ["uninstall"],
        ["configure"],
    ],
)
def test_service_commands_reject_non_macos(service_stubs: Any, args: list[str]) -> None:
    service_stubs.is_macos.return_value = False

    result = CliRunner().invoke(cli, ["service", *args])

    assert result.exit_code != 0
    assert "macOS launchd LaunchAgents only" in result.output


def test_service_install_wraps_service_error(service_stubs: Any) -> None:
    service_stubs.build_service_config.side_effect = FakeServiceError(
        "bad synthetic config"
    )

    result = CliRunner().invoke(cli, ["service", "install"])

    assert result.exit_code != 0
    assert "bad synthetic config" in result.output
    service_stubs.install_service.assert_not_called()


@pytest.mark.parametrize(
    ("command", "attr"),
    [
        ("start", "start_service"),
        ("stop", "stop_service"),
        ("configure", "configure_service"),
        ("uninstall", "uninstall_service"),
    ],
)
def test_service_commands_wrap_service_error(
    service_stubs: Any, command: str, attr: str
) -> None:
    getattr(service_stubs, attr).side_effect = FakeServiceError("service failed")

    result = CliRunner().invoke(cli, ["service", command])

    assert result.exit_code != 0
    assert "service failed" in result.output


@pytest.mark.parametrize(
    ("returncode", "stdout", "expected"),
    [
        (1, "", "not running"),
        (0, "   ", "running"),
    ],
)
def test_service_status_reports_launchctl_state(
    service_stubs: Any, returncode: int, stdout: str, expected: str
) -> None:
    service_stubs.service_status.return_value = subprocess.CompletedProcess(
        [], returncode, stdout, ""
    )

    result = CliRunner().invoke(cli, ["service", "status"])

    assert result.exit_code == 0
    assert expected in result.output


def test_service_uninstall_reports_not_installed(service_stubs: Any) -> None:
    service_stubs.uninstall_service.return_value = False

    result = CliRunner().invoke(cli, ["service", "uninstall"])

    assert result.exit_code == 0
    assert "was not installed" in result.output


# --- ``hook`` command group ---------------------------------------------------


@pytest.fixture
def hook_stubs() -> Any:
    stubs = SimpleNamespace(
        install_hook=MagicMock(return_value=[Path("/synthetic/site-a")]),
        uninstall_hook=MagicMock(return_value=[Path("/synthetic/site-a")]),
        hook_status=MagicMock(
            return_value={
                "active": True,
                "installed": True,
                "paths": [Path("/synthetic/site-a")],
            }
        ),
    )
    with patch("blackwall.cli.audit_bootstrap", stubs):
        yield stubs


@pytest.mark.parametrize("command", ["install", "uninstall"])
def test_hook_commands_accept_explicit_targets(
    hook_stubs: Any, command: str
) -> None:
    result = CliRunner().invoke(
        cli,
        [
            "hook",
            command,
            "--site-packages",
            "/synthetic/site-a",
            "--site-packages",
            "/synthetic/site-b",
        ],
    )

    assert result.exit_code == 0
    getattr(hook_stubs, f"{command}_hook").assert_called_once_with(
        [Path("/synthetic/site-a"), Path("/synthetic/site-b")]
    )
    assert "sitecustomize.py" in result.output


@pytest.mark.parametrize("command", ["install", "uninstall"])
def test_hook_commands_wrap_os_errors(hook_stubs: Any, command: str) -> None:
    getattr(hook_stubs, f"{command}_hook").side_effect = OSError("disk readonly")

    result = CliRunner().invoke(cli, ["hook", command])

    assert result.exit_code != 0
    assert f"Failed to {command} audit hook bootstrap: disk readonly" in result.output


def test_hook_status_reports_inactive_bootstrap(hook_stubs: Any) -> None:
    hook_stubs.hook_status.return_value = {
        "active": False,
        "installed": False,
        "paths": [Path("/synthetic/site-a")],
    }

    result = CliRunner().invoke(cli, ["hook", "status"])

    assert result.exit_code == 0
    assert "not installed" in result.output
    assert "inactive" in result.output
    assert "/synthetic/site-a" in result.output


# --- ``tray`` command group ---------------------------------------------------


@pytest.fixture
def tray_stubs(tmp_path: Path) -> Any:
    home = tmp_path / "home"
    database = home / ".blackwall" / "threat_signatures.db"
    database.parent.mkdir(parents=True)
    database.write_bytes(b"synthetic")
    bridge = MagicMock()
    stubs = SimpleNamespace(
        home=home,
        database=database,
        bridge_cls=MagicMock(return_value=bridge),
        bridge=bridge,
        read_pid=MagicMock(return_value=4242),
        alive=MagicMock(return_value=True),
        blackwall_process=MagicMock(return_value=True),
        db_status=AsyncMock(return_value=({"totalSignatures": 7}, [], None)),
        resolve_executable=MagicMock(return_value=("blackwall",)),
        which=MagicMock(return_value=None),
    )
    with (
        patch("blackwall.cli.Path.home", return_value=home),
        patch("blackwall.cli.TrayBridge", stubs.bridge_cls),
        patch("blackwall.cli.read_pid_file", stubs.read_pid),
        patch("blackwall.cli.is_process_alive", stubs.alive),
        patch("blackwall.cli.is_blackwall_process", stubs.blackwall_process),
        patch("blackwall.cli._get_db_status", stubs.db_status),
        patch("blackwall.cli.resolve_executable", stubs.resolve_executable),
        patch("blackwall.cli.shutil.which", stubs.which),
    ):
        yield stubs


def test_tray_status_publishes_snapshot_from_database(tray_stubs: Any) -> None:
    result = CliRunner().invoke(cli, ["tray", "status"])

    assert result.exit_code == 0
    assert "signatures: 7" in result.output
    assert "service: running" in result.output
    snapshot = tray_stubs.bridge.publish_status.call_args.args[0]
    assert snapshot.service_running is True
    assert snapshot.signature_count == 7
    assert snapshot.executable_path == sys.executable
    assert snapshot.cli_prefix == ("blackwall",)


def test_tray_status_ignores_database_error(tray_stubs: Any) -> None:
    tray_stubs.db_status.return_value = (None, None, "synthetic db error")

    result = CliRunner().invoke(cli, ["tray", "status"])

    assert result.exit_code == 0
    assert "signatures: 0" in result.output
    tray_stubs.bridge.publish_status.assert_called_once()


def test_tray_status_ignores_unexpected_read_failure(tray_stubs: Any) -> None:
    tray_stubs.db_status.side_effect = RuntimeError("read boom")

    result = CliRunner().invoke(cli, ["tray", "status"])

    assert result.exit_code == 0
    assert "signatures: 0" in result.output


def test_tray_register_wraps_lookup_error() -> None:
    with patch("blackwall.cli.find_target", side_effect=ValueError("bad tool")):
        result = CliRunner().invoke(cli, ["tray", "register", "--tool", "cursor"])

    assert result.exit_code != 0
    assert "bad tool" in result.output


def test_tray_register_requires_tool_option() -> None:
    result = CliRunner().invoke(cli, ["tray", "register"])

    assert result.exit_code != 0
    assert "Missing option" in result.output

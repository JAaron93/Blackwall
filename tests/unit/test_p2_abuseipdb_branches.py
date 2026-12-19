"""Branch-completing tests for the AbuseIPDB threat-intel provider.

Covers provider/key resolution, request construction, HTTP status and payload
variants, response parsing edge cases and quota accounting. All aiohttp
traffic, filesystem access and environment configuration are mocked at the
module boundary: there are no real network calls and no live API keys.
Synthetic keys always carry the ``BW_SYNTHETIC_`` prefix.
"""

from __future__ import annotations

import asyncio
import json
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any, Self
from unittest.mock import AsyncMock, MagicMock, mock_open, patch

import pytest
import yaml

from blackwall.threat_intel.abuseipdb import (
    AbuseIPDBLookupError,
    AbuseIPDBProvider,
    AbuseIPDBRateLimitError,
)
from blackwall.threat_intel.models import ThreatIndicatorType


class _FakeResponse:
    """Minimal async context-manager response standing in for aiohttp."""

    def __init__(
        self,
        status: int = 200,
        payload: Any = None,
        exc: BaseException | None = None,
    ) -> None:
        self.status = status
        self._payload = {} if payload is None else payload
        self._exc = exc

    async def json(self) -> Any:
        if self._exc is not None:
            raise self._exc
        return self._payload

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(self, *args: object) -> bool:
        return False


class _FakeSession:
    """Minimal async context-manager session that records GET calls."""

    def __init__(
        self,
        response: _FakeResponse | None = None,
        get_exc: BaseException | None = None,
    ) -> None:
        self.response = response
        self.get_exc = get_exc
        self.get_calls: list[dict[str, Any]] = []

    def get(
        self,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        params: dict[str, str] | None = None,
    ) -> _FakeResponse:
        self.get_calls.append({"url": url, "headers": headers, "params": params})
        if self.get_exc is not None:
            raise self.get_exc
        assert self.response is not None
        return self.response

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(self, *args: object) -> bool:
        return False


@contextmanager
def _patch_session(session: _FakeSession) -> Iterator[MagicMock]:
    with patch(
        "blackwall.threat_intel.abuseipdb.aiohttp.ClientSession",
        return_value=session,
    ) as session_cls:
        yield session_cls


def _provider_from_config(config_data: Any, *, exists: bool = True) -> AbuseIPDBProvider:
    """Build a provider with env cleared and a synthetic config.yaml payload."""
    yaml_text = yaml.safe_dump(config_data)
    with (
        patch.dict("os.environ", {}, clear=True),
        patch("os.path.exists", return_value=exists),
        patch("builtins.open", mock_open(read_data=yaml_text)),
    ):
        return AbuseIPDBProvider()


# ---------------------------------------------------------------------------
# Provider initialization / API-key resolution
# ---------------------------------------------------------------------------


def test_explicit_key_is_stripped_and_budget_is_full() -> None:
    with (
        patch.dict("os.environ", {}, clear=True),
        patch("os.path.exists", return_value=False),
    ):
        provider = AbuseIPDBProvider(api_key="  BW_SYNTHETIC_TEST_KEY  ")
    assert provider.api_key == "BW_SYNTHETIC_TEST_KEY"
    assert provider.get_remaining_budget() == 10000
    assert provider.base_url == "https://api.abuseipdb.com/api/v2"
    assert provider.max_age_in_days == 90


def test_env_key_used_when_no_explicit_key() -> None:
    with (
        patch.dict("os.environ", {"BW_ABUSEIPDB_API_KEY": "  BW_SYNTHETIC_ENV_KEY  "}),
        patch("os.path.exists", return_value=False),
    ):
        provider = AbuseIPDBProvider()
    assert provider.api_key == "BW_SYNTHETIC_ENV_KEY"
    assert provider.get_remaining_budget() == 10000


def test_explicit_key_takes_precedence_over_env() -> None:
    with (
        patch.dict("os.environ", {"BW_ABUSEIPDB_API_KEY": "BW_SYNTHETIC_ENV_KEY"}),
        patch("os.path.exists", return_value=False),
    ):
        provider = AbuseIPDBProvider(api_key="BW_SYNTHETIC_EXPLICIT_KEY")
    assert provider.api_key == "BW_SYNTHETIC_EXPLICIT_KEY"


def test_env_key_short_circuits_config_file() -> None:
    with (
        patch.dict("os.environ", {"BW_ABUSEIPDB_API_KEY": "BW_SYNTHETIC_ENV_KEY"}),
        patch("os.path.exists", return_value=True),
        patch("builtins.open", side_effect=AssertionError("config must not be read")),
    ):
        provider = AbuseIPDBProvider()
    assert provider.api_key == "BW_SYNTHETIC_ENV_KEY"


@pytest.mark.parametrize(
    ("config_data", "expected_key"),
    [
        (
            {"threat_intel": {"abuseipdb_api_key": "BW_SYNTHETIC_NESTED_KEY"}},
            "BW_SYNTHETIC_NESTED_KEY",
        ),
        (
            {"threat_intel": {"abuseipdb": {"api_key": "BW_SYNTHETIC_DEEP_KEY"}}},
            "BW_SYNTHETIC_DEEP_KEY",
        ),
        ({"abuseipdb_api_key": "BW_SYNTHETIC_FLAT_KEY"}, "BW_SYNTHETIC_FLAT_KEY"),
        (
            {"BW_ABUSEIPDB_API_KEY": "BW_SYNTHETIC_FLAT_ENV_KEY"},
            "BW_SYNTHETIC_FLAT_ENV_KEY",
        ),
    ],
)
def test_config_yaml_key_locations(config_data: Any, expected_key: str) -> None:
    provider = _provider_from_config(config_data)
    assert provider.api_key == expected_key
    assert provider.get_remaining_budget() == 10000


@pytest.mark.parametrize(
    "config_data",
    [
        None,  # empty document -> safe_load returns None
        [1, 2, 3],  # top-level data is not a dict
        {"threat_intel": "not-a-dict"},  # threat_intel section is not a dict
        {"threat_intel": {"other": 1}},  # nested abuseipdb section absent
        {"threat_intel": {"abuseipdb_api_key": "   "}},  # blank nested key
        {"abuseipdb_api_key": ""},  # blank flat key
    ],
)
def test_config_yaml_without_usable_key(config_data: Any) -> None:
    provider = _provider_from_config(config_data)
    assert provider.api_key == ""
    assert provider.get_remaining_budget() == 0


def test_config_yaml_read_failure_is_swallowed() -> None:
    with (
        patch.dict("os.environ", {}, clear=True),
        patch("os.path.exists", return_value=True),
        patch("builtins.open", side_effect=OSError("disk unavailable")),
    ):
        provider = AbuseIPDBProvider()
    assert provider.api_key == ""
    assert provider.get_remaining_budget() == 0


def test_config_yaml_parse_failure_is_swallowed() -> None:
    parse_error = yaml.YAMLError("bad indentation")
    with (
        patch.dict("os.environ", {}, clear=True),
        patch("os.path.exists", return_value=True),
        patch("builtins.open", mock_open(read_data="broken: [")),
        patch("yaml.safe_load", side_effect=parse_error),
    ):
        provider = AbuseIPDBProvider()
    assert provider.api_key == ""
    assert provider.get_remaining_budget() == 0


def test_base_url_trailing_slash_is_normalized_and_max_age_configurable() -> None:
    provider = AbuseIPDBProvider(
        api_key="BW_SYNTHETIC_TEST_KEY",
        base_url="https://mock.abuseipdb.local/api/v2///",
        max_age_in_days=7,
    )
    assert provider.base_url == "https://mock.abuseipdb.local/api/v2"
    assert provider.max_age_in_days == 7


# ---------------------------------------------------------------------------
# _execute_http_get: URL/headers/params, status codes, transport failures
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_execute_http_get_success_constructs_full_request() -> None:
    payload = {"data": {"abuseConfidenceScore": 10}}
    session = _FakeSession(_FakeResponse(200, payload))
    provider = AbuseIPDBProvider(api_key="BW_SYNTHETIC_TEST_KEY")

    with _patch_session(session) as session_cls:
        result = await provider._execute_http_get(
            "check", {"ipAddress": "1.1.1.1"}, timeout=2.5
        )

    assert result is payload
    session_cls.assert_called_once()
    assert session_cls.call_args.kwargs["timeout"].total == 2.5
    assert session.get_calls == [
        {
            "url": "https://api.abuseipdb.com/api/v2/check",
            "headers": {
                "Key": "BW_SYNTHETIC_TEST_KEY",
                "Accept": "application/json",
                "User-Agent": "Blackwall-Firewall/3.0",
            },
            "params": {"ipAddress": "1.1.1.1"},
        }
    ]


@pytest.mark.asyncio
async def test_execute_http_get_uses_normalized_base_url() -> None:
    session = _FakeSession(_FakeResponse(200, {"data": {}}))
    provider = AbuseIPDBProvider(
        api_key="BW_SYNTHETIC_TEST_KEY",
        base_url="https://mock.abuseipdb.local/api/v2/",
    )
    with _patch_session(session):
        await provider._execute_http_get("check", {})
    assert session.get_calls[0]["url"] == "https://mock.abuseipdb.local/api/v2/check"


@pytest.mark.asyncio
async def test_execute_http_get_rate_limit_is_reraised_unwrapped() -> None:
    session = _FakeSession(_FakeResponse(429, {}))
    provider = AbuseIPDBProvider(api_key="BW_SYNTHETIC_TEST_KEY")

    with _patch_session(session), pytest.raises(AbuseIPDBRateLimitError) as exc:
        await provider._execute_http_get("check", {})

    assert str(exc.value) == "AbuseIPDB rate limit exceeded (HTTP 429)"
    assert "HTTP request to AbuseIPDB failed" not in str(exc.value)


@pytest.mark.asyncio
@pytest.mark.parametrize("status", [400, 403, 404, 500, 503])
async def test_execute_http_get_http_errors_become_connection_error(
    status: int,
) -> None:
    session = _FakeSession(_FakeResponse(status, {}))
    provider = AbuseIPDBProvider(api_key="BW_SYNTHETIC_TEST_KEY")

    with _patch_session(session), pytest.raises(ConnectionError) as exc:
        await provider._execute_http_get("check", {})

    # The status-specific ConnectionError is itself caught by the generic
    # handler and re-wrapped, so both substrings are present.
    assert "HTTP request to AbuseIPDB failed" in str(exc.value)
    assert f"HTTP error: {status}" in str(exc.value)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "json_exc",
    [
        json.JSONDecodeError("expecting value", "not-json", 0),
        TimeoutError("read timed out"),
    ],
)
async def test_execute_http_get_json_failures_become_connection_error(
    json_exc: BaseException,
) -> None:
    session = _FakeSession(_FakeResponse(200, exc=json_exc))
    provider = AbuseIPDBProvider(api_key="BW_SYNTHETIC_TEST_KEY")

    with _patch_session(session), pytest.raises(ConnectionError) as exc:
        await provider._execute_http_get("check", {})

    assert "HTTP request to AbuseIPDB failed" in str(exc.value)
    assert exc.value.__cause__ is json_exc


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "transport_exc",
    [TimeoutError("connect timed out"), ConnectionResetError("reset")],
)
async def test_execute_http_get_transport_errors_become_connection_error(
    transport_exc: BaseException,
) -> None:
    session = _FakeSession(get_exc=transport_exc)
    provider = AbuseIPDBProvider(api_key="BW_SYNTHETIC_TEST_KEY")

    with _patch_session(session), pytest.raises(ConnectionError) as exc:
        await provider._execute_http_get("check", {})

    assert exc.value.__cause__ is transport_exc
    assert session.get_calls[0]["url"].endswith("/check")


@pytest.mark.asyncio
async def test_execute_http_get_session_creation_error_becomes_connection_error() -> None:
    creation_error = RuntimeError("cannot create client session")
    provider = AbuseIPDBProvider(api_key="BW_SYNTHETIC_TEST_KEY")

    with (
        patch(
            "blackwall.threat_intel.abuseipdb.aiohttp.ClientSession",
            side_effect=creation_error,
        ),
        pytest.raises(ConnectionError) as exc,
    ):
        await provider._execute_http_get("check", {})

    assert exc.value.__cause__ is creation_error


# ---------------------------------------------------------------------------
# _parse_abuseipdb_response: aggregation and scoring edge cases
# ---------------------------------------------------------------------------


def test_parse_response_non_dict_raw_is_benign() -> None:
    provider = AbuseIPDBProvider(api_key="BW_SYNTHETIC_TEST_KEY")
    for raw in (None, ["unexpected", "list"], 123):
        resp = provider._parse_abuseipdb_response(
            "1.1.1.1", ThreatIndicatorType.IPV4, raw
        )
        assert resp.is_malicious is False
        assert resp.risk_score == 0.0
        assert resp.detection_count == 0
        assert resp.raw_response == {}


@pytest.mark.parametrize(
    ("score", "expected_risk", "expected_malicious"),
    [
        (150, 1.0, True),  # clamped high
        (-50, 0.0, False),  # clamped low
        ("85", 0.85, True),  # numeric string coerced
        (49.9, 0.49, True),  # float truncated by int()
        (None, 0.0, False),  # missing score
    ],
)
def test_parse_response_score_normalization(
    score: Any, expected_risk: float, expected_malicious: bool
) -> None:
    provider = AbuseIPDBProvider(api_key="BW_SYNTHETIC_TEST_KEY")
    resp = provider._parse_abuseipdb_response(
        "1.1.1.1",
        ThreatIndicatorType.IPV4,
        {"data": {"abuseConfidenceScore": score}},
    )
    assert resp.risk_score == expected_risk
    assert resp.is_malicious is expected_malicious


def test_parse_response_numeric_field_coercion() -> None:
    provider = AbuseIPDBProvider(api_key="BW_SYNTHETIC_TEST_KEY")
    resp = provider._parse_abuseipdb_response(
        "1.1.1.1",
        ThreatIndicatorType.IPV4,
        {"data": {"totalReports": "7", "numDistinctUsers": "3"}},
    )
    assert resp.detection_count == 7
    assert resp.total_engines == 3
    assert resp.pulse_count == 7


def test_parse_response_non_numeric_field_raises() -> None:
    provider = AbuseIPDBProvider(api_key="BW_SYNTHETIC_TEST_KEY")
    with pytest.raises(ValueError):
        provider._parse_abuseipdb_response(
            "1.1.1.1",
            ThreatIndicatorType.IPV4,
            {"data": {"abuseConfidenceScore": "not-a-number"}},
        )


def test_parse_response_category_aggregation_and_sorting() -> None:
    provider = AbuseIPDBProvider(api_key="BW_SYNTHETIC_TEST_KEY")
    resp = provider._parse_abuseipdb_response(
        "1.1.1.1",
        ThreatIndicatorType.IPV4,
        {
            "data": {
                "usageType": "Data Center",
                "isp": "Bad Hosting",
                "reports": [
                    {"categories": [18, 22, 999]},  # 999 is unknown
                    {"categories": None},  # falsy -> inner loop skipped
                    "not-a-dict",  # non-dict report -> skipped
                    123,  # non-dict report -> skipped
                    {},  # dict with no categories -> skipped
                ],
            }
        },
    )
    assert resp.threat_categories == [
        "Bad Hosting",
        "Brute-Force",
        "Data Center",
        "SSH",
    ]


@pytest.mark.parametrize(
    ("usage_type", "isp"),
    [(None, None), ("", "")],
)
def test_parse_response_absent_usage_and_isp(usage_type: Any, isp: Any) -> None:
    provider = AbuseIPDBProvider(api_key="BW_SYNTHETIC_TEST_KEY")
    resp = provider._parse_abuseipdb_response(
        "1.1.1.1",
        ThreatIndicatorType.IPV4,
        {"data": {"usageType": usage_type, "isp": isp}},
    )
    assert resp.threat_categories == []


def test_parse_response_metadata() -> None:
    provider = AbuseIPDBProvider(api_key="BW_SYNTHETIC_TEST_KEY")
    data = {"abuseConfidenceScore": 60, "totalReports": 4, "numDistinctUsers": 2}
    resp = provider._parse_abuseipdb_response(
        "2001:db8::9", ThreatIndicatorType.IPV6, {"data": data}
    )
    assert resp.indicator_type == ThreatIndicatorType.IPV6
    assert resp.provider_name == "abuseipdb"
    assert resp.cached is False
    assert resp.malware_families == []
    assert resp.pulse_count == 4
    assert resp.references == ["https://www.abuseipdb.com/check/2001:db8::9"]
    assert resp.raw_response == data


# ---------------------------------------------------------------------------
# lookup: request params, quota accounting, timeout and error wrapping
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_lookup_builds_params_and_forwards_timeout() -> None:
    provider = AbuseIPDBProvider(api_key="BW_SYNTHETIC_TEST_KEY", max_age_in_days=7)
    with (
        patch.object(
            provider,
            "_execute_http_get",
            new_callable=AsyncMock,
            return_value={"data": {"abuseConfidenceScore": 0}},
        ) as mock_get,
    ):
        resp = await provider.lookup(
            "  198.51.100.7  ", ThreatIndicatorType.IPV4, timeout=1.25
        )
    assert resp.indicator == "198.51.100.7"
    mock_get.assert_awaited_once_with(
        "check",
        params={"ipAddress": "198.51.100.7", "maxAgeInDays": "7", "verbose": ""},
        timeout=1.25,
    )


@pytest.mark.asyncio
async def test_lookup_decrements_budget_once_per_success() -> None:
    provider = AbuseIPDBProvider(api_key="BW_SYNTHETIC_TEST_KEY")
    assert provider.get_remaining_budget() == 10000
    with patch.object(
        provider,
        "_execute_http_get",
        new_callable=AsyncMock,
        return_value={"data": {}},
    ):
        await provider.lookup("1.1.1.1", ThreatIndicatorType.IPV4)
        await provider.lookup("1.1.1.2", ThreatIndicatorType.IPV4)
    assert provider.get_remaining_budget() == 9998


@pytest.mark.asyncio
@pytest.mark.parametrize("exhausted_budget", [0, -3])
async def test_lookup_with_exhausted_budget_still_queries_without_going_positive(
    exhausted_budget: int,
) -> None:
    provider = AbuseIPDBProvider(api_key="BW_SYNTHETIC_TEST_KEY")
    provider._remaining_budget = exhausted_budget
    with patch.object(
        provider,
        "_execute_http_get",
        new_callable=AsyncMock,
        return_value={"data": {"abuseConfidenceScore": 30}},
    ) as mock_get:
        resp = await provider.lookup("1.1.1.1", ThreatIndicatorType.IPV4)
    mock_get.assert_awaited_once()
    assert resp.risk_score == 0.3
    assert provider.get_remaining_budget() == exhausted_budget


@pytest.mark.asyncio
async def test_lookup_failed_fetch_does_not_decrement_budget() -> None:
    provider = AbuseIPDBProvider(api_key="BW_SYNTHETIC_TEST_KEY")
    with (
        patch.object(
            provider,
            "_execute_http_get",
            new_callable=AsyncMock,
            side_effect=ConnectionError("boom"),
        ),
        pytest.raises(AbuseIPDBLookupError),
    ):
        await provider.lookup("1.1.1.1", ThreatIndicatorType.IPV4)
    assert provider.get_remaining_budget() == 10000


@pytest.mark.asyncio
async def test_lookup_wraps_rate_limit_with_indicator_and_preserves_cause() -> None:
    provider = AbuseIPDBProvider(api_key="BW_SYNTHETIC_TEST_KEY")
    inner = AbuseIPDBRateLimitError("AbuseIPDB rate limit exceeded (HTTP 429)")
    with (
        patch.object(
            provider,
            "_execute_http_get",
            new_callable=AsyncMock,
            side_effect=inner,
        ),
        pytest.raises(AbuseIPDBRateLimitError) as exc,
    ):
        await provider.lookup("1.1.1.1", ThreatIndicatorType.IPV4)
    assert "for 1.1.1.1" in str(exc.value)
    assert exc.value.__cause__ is inner


@pytest.mark.asyncio
async def test_lookup_wait_for_timeout_is_wrapped_and_consumes_no_budget() -> None:
    provider = AbuseIPDBProvider(api_key="BW_SYNTHETIC_TEST_KEY")

    async def _never_finishes(*args: Any, **kwargs: Any) -> Any:
        await asyncio.Event().wait()

    with (
        patch.object(provider, "_execute_http_get", _never_finishes),
        pytest.raises(AbuseIPDBLookupError, match="lookup failed"),
    ):
        await provider.lookup("1.1.1.1", ThreatIndicatorType.IPV4, timeout=0.01)
    assert provider.get_remaining_budget() == 10000


@pytest.mark.asyncio
async def test_lookup_wraps_malformed_payload_field() -> None:
    provider = AbuseIPDBProvider(api_key="BW_SYNTHETIC_TEST_KEY")
    with (
        patch.object(
            provider,
            "_execute_http_get",
            new_callable=AsyncMock,
            return_value={"data": {"abuseConfidenceScore": "not-a-number"}},
        ),
        pytest.raises(AbuseIPDBLookupError, match="lookup failed"),
    ):
        await provider.lookup("1.1.1.1", ThreatIndicatorType.IPV4)

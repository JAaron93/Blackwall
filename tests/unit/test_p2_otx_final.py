"""Remaining P2 branch coverage for the AlienVault OTX provider."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Self
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
import yaml

from blackwall.threat_intel import otx as otx_module
from blackwall.threat_intel.models import ThreatIndicatorType
from blackwall.threat_intel.otx import (
    AlienVaultOTXProvider,
    OTXCircuitBreakerOpenError,
    OTXLookupError,
    OTXTokenBucketExhaustedError,
    _sanitize_indicator_for_log,
)


class _Response:
    def __init__(self, status: int, payload: Any = None) -> None:
        self.status = status
        self.payload = payload

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(self, *_args: object) -> bool:
        return False

    async def json(self) -> Any:
        if isinstance(self.payload, Exception):
            raise self.payload
        return self.payload


class _Session:
    def __init__(self, response: _Response) -> None:
        self.response = response
        self.calls: list[tuple[str, dict[str, Any]]] = []

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(self, *_args: object) -> bool:
        return False

    def get(self, url: str, **kwargs: Any) -> _Response:
        self.calls.append((url, kwargs))
        return self.response


class _SessionFactory:
    def __init__(self, session: _Session) -> None:
        self.session = session

    async def __aenter__(self) -> Self:
        return self.session

    async def __aexit__(self, *_args: object) -> bool:
        return False


def _provider() -> AlienVaultOTXProvider:
    return AlienVaultOTXProvider(api_key="BW_SYNTHETIC_KEY")


def test_sanitize_indicator_for_log_redacts_sensitive_data() -> None:
    secret = "BW_SYNTHETIC_SECRET"
    out = _sanitize_indicator_for_log(
        f"https://user:{secret}@evil.example/path", ThreatIndicatorType.URL
    )
    assert secret not in out


@pytest.mark.parametrize(
    ("explicit", "env", "config", "expected"),
    [
        ("  key-a  ", "", None, "key-a"),
        (None, "  key-b  ", None, "key-b"),
        (None, "", {"threat_intel": {"otx_api_key": "nested"}}, "nested"),
        (None, "", {"threat_intel": {"otx": {"api_key": "nested2"}}}, "nested2"),
        (None, "", {"otx_api_key": "flat"}, "flat"),
        (None, "", {"BW_OTX_API_KEY": "flat-env"}, "flat-env"),
        (None, "", [], ""),
    ],
)
def test_api_key_resolution(
    explicit: str | None,
    env: str,
    config: Any,
    expected: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    path = tmp_path / ".blackwall" / "config.yaml"
    path.parent.mkdir(parents=True)
    if config is not None:
        path.write_text(yaml.safe_dump(config), encoding="utf-8")
    monkeypatch.setattr(otx_module.os.path, "expanduser", lambda _p: str(path))
    with patch.dict(os.environ, {"BW_OTX_API_KEY": env} if env else {}, clear=True):
        assert AlienVaultOTXProvider(api_key=explicit).api_key == expected


@pytest.mark.parametrize(
    ("kind", "indicator", "expected"),
    [
        (ThreatIndicatorType.IPV4, "198.51.100.7", "indicators/IPv4/198.51.100.7/general"),
        (ThreatIndicatorType.IPV6, "2607:f8b0::1", "indicators/IPv6/2607:f8b0::1/general"),
        (ThreatIndicatorType.DOMAIN, "evil.example", "indicators/domain/evil.example/general"),
        (ThreatIndicatorType.URL, "https://evil.example/a b", "indicators/url/https%3A%2F%2Fevil.example%2Fa%20b/general"),
        (ThreatIndicatorType.FILE_HASH, "a" * 64, f"indicators/file/{'a' * 64}/general"),
    ],
)
def test_map_endpoint(kind: ThreatIndicatorType, indicator: str, expected: str) -> None:
    assert _provider()._map_endpoint(indicator, kind) == expected


def test_map_endpoint_rejects_unsupported() -> None:
    with pytest.raises(ValueError, match="Unsupported indicator type"):
        _provider()._map_endpoint("x", "BOGUS")  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("status", "payload", "expected"),
    [
        (404, None, {"indicator": "", "pulse_info": {"count": 0, "pulses": []}}),
        (403, None, ConnectionError),
        (200, {"pulse_info": {"count": 0}}, {"pulse_info": {"count": 0}}),
    ],
)
async def test_http_get_statuses(status: int, payload: Any, expected: Any) -> None:
    session = _Session(_Response(status, payload))
    provider = _provider()
    with patch.object(
        otx_module.aiohttp,
        "ClientSession",
        side_effect=lambda *_a, **_k: _SessionFactory(session),
    ):
        if isinstance(expected, dict):
            assert await provider._execute_http_get("indicators/domain/x/general") == expected
        else:
            with pytest.raises(ConnectionError):
                await provider._execute_http_get("indicators/domain/x/general")
    assert session.calls[0][1]["headers"]["X-OTX-API-KEY"] == "BW_SYNTHETIC_KEY"


def test_parse_otx_response_malformed_pulses() -> None:
    provider = _provider()
    result = provider._parse_otx_response(
        "evil.example",
        ThreatIndicatorType.DOMAIN,
        {
            "pulse_info": {
                "count": 2,
                "pulses": [
                    {"tags": ["c2"], "malware_families": [{"display_name": "Emotet"}], "references": ["r1", "r1"]},
                    {"tags": [], "malware_families": ["AgentTesla"], "references": ["r2"]},
                ],
            }
        },
    )
    assert result.is_malicious is True
    assert result.threat_categories == ["c2"]
    assert result.malware_families == ["AgentTesla", "Emotet"]
    assert result.references == ["r1", "r2"]


@pytest.mark.parametrize(
    ("raw", "raises"),
    [
        ({}, False),
        ({"pulse_info": None}, True),
        ({"pulse_info": {"pulses": None}}, True),
    ],
)
def test_parse_otx_response_missing_fields(raw: dict[str, Any], raises: bool) -> None:
    if raises:
        # Current behavior: malformed pulse_info / pulses propagate TypeError.
        with pytest.raises((TypeError, AttributeError)):
            _provider()._parse_otx_response("x", ThreatIndicatorType.DOMAIN, raw)
        return
    result = _provider()._parse_otx_response("x", ThreatIndicatorType.DOMAIN, raw)
    assert result.is_malicious is False
    assert result.risk_score == 0.0


async def test_get_pulse_circuit_open_and_token_exhausted() -> None:
    provider = _provider()
    provider._check_circuit_breaker = MagicMock(return_value=False)  # type: ignore[method-assign]
    with pytest.raises(OTXCircuitBreakerOpenError):
        await provider.get_pulse("pulse-1")

    provider = _provider()
    provider.token_bucket.try_acquire = AsyncMock(return_value=False)  # type: ignore[method-assign]
    with pytest.raises(OTXTokenBucketExhaustedError):
        await provider.get_pulse("pulse-1")


async def test_get_pulse_success_and_failure() -> None:
    session = _Session(_Response(200, {"id": "pulse-1"}))
    provider = _provider()
    with patch.object(
        otx_module.aiohttp,
        "ClientSession",
        side_effect=lambda *_a, **_k: _SessionFactory(session),
    ):
        assert await provider.get_pulse("pulse id/1") == {"id": "pulse-1"}
    assert session.calls[0][0].endswith("pulses/pulse%20id%2F1")

    provider = _provider()
    provider._execute_http_get = AsyncMock(side_effect=RuntimeError("boom"))  # type: ignore[method-assign]
    with pytest.raises(OTXLookupError, match="pulse fetch failed"):
        await provider.get_pulse("pulse-1")

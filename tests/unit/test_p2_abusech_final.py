"""Remaining P2 branch coverage for the abuse.ch threat-intel provider."""

from __future__ import annotations

import os
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Self
from unittest.mock import AsyncMock, patch

import pytest
import yaml

from blackwall.threat_intel import abusech as abusech_module
from blackwall.threat_intel.abusech import (
    AbuseChLookupError,
    AbuseChProvider,
    AbuseChRateLimitError,
    _sanitize_indicator_for_log,
)
from blackwall.threat_intel.models import ThreatIndicatorType


class _Response:
    def __init__(self, status: int = 200, payload: Any = None) -> None:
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

    def post(self, url: str, **kwargs: Any) -> _Response:
        self.calls.append((url, kwargs))
        return self.response


class _SessionFactory:
    def __init__(self, session: _Session) -> None:
        self.session = session

    async def __aenter__(self) -> _Session:
        return self.session

    async def __aexit__(self, *_args: object) -> bool:
        return False


def _provider_with_response(response: _Response, auth: str = "BW_SYNTHETIC_KEY") -> tuple[AbuseChProvider, _Session]:
    session = _Session(response)
    provider = AbuseChProvider(auth_key=auth)
    return provider, session


@pytest.mark.parametrize(
    ("explicit", "env", "config", "expected"),
    [
        ("  key-a  ", "", None, "key-a"),
        (None, "  key-b  ", None, "key-b"),
        (None, "", {"threat_intel": {"abusech_auth_key": "nested"}}, "nested"),
        (None, "", {"threat_intel": {"abusech": {"auth_key": "nested2"}}}, "nested2"),
        (None, "", {"abusech_auth_key": "flat"}, "flat"),
        (None, "", {"BW_ABUSECH_AUTH_KEY": "flat-env"}, "flat-env"),
        (None, "", [], ""),
    ],
)
def test_auth_key_resolution(
    explicit: str | None,
    env: str,
    config: Any,
    expected: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    config_path = tmp_path / ".blackwall" / "config.yaml"
    config_path.parent.mkdir(parents=True)
    if config is not None:
        config_path.write_text(yaml.safe_dump(config), encoding="utf-8")
    monkeypatch.setattr(abusech_module.os.path, "expanduser", lambda _p: str(config_path))
    with patch.dict(os.environ, {"BW_ABUSECH_AUTH_KEY": env} if env else {}, clear=True):
        assert AbuseChProvider(auth_key=explicit).auth_key == expected


def test_auth_key_resolution_handles_parse_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    config_path = tmp_path / ".blackwall" / "config.yaml"
    config_path.parent.mkdir(parents=True)
    config_path.write_text("this: [is: not: valid", encoding="utf-8")
    monkeypatch.setattr(abusech_module.os.path, "expanduser", lambda _p: str(config_path))
    with patch.dict(os.environ, {}, clear=True):
        assert AbuseChProvider().auth_key == ""


@pytest.mark.parametrize(
    ("status", "payload", "exception"),
    [
        (429, None, AbuseChRateLimitError),
        (503, None, ConnectionError),
        (200, {"query_status": "rate_limited"}, AbuseChRateLimitError),
        (200, ValueError("bad json"), ConnectionError),
        (200, {"query_status": "ok"}, None),
    ],
)
async def test_execute_post_status_and_payload_paths(
    status: int, payload: Any, exception: Any
) -> None:
    provider, session = _provider_with_response(_Response(status, payload))
    with patch.object(
        abusech_module.aiohttp,
        "ClientSession",
        side_effect=lambda *_a, **_k: _SessionFactory(session),
    ):
        if exception is None:
            assert await provider._execute_post("https://example.invalid", json_data={"a": 1}) == payload
        else:
            with pytest.raises(exception):
                await provider._execute_post("https://example.invalid", data={"a": 1})
    url, kwargs = session.calls[0]
    assert url == "https://example.invalid"
    assert kwargs["headers"]["Auth-Key"] == "BW_SYNTHETIC_KEY"


async def test_execute_post_omits_auth_header_without_key(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    missing_config = tmp_path / ".blackwall" / "config.yaml"
    monkeypatch.setattr(abusech_module.os.path, "expanduser", lambda _p: str(missing_config))
    with patch.dict(os.environ, {}, clear=True):
        provider, session = _provider_with_response(
            _Response(200, {"query_status": "ok"}), auth=""
        )
        with patch.object(
            abusech_module.aiohttp,
            "ClientSession",
            side_effect=lambda *_a, **_k: _SessionFactory(session),
        ):
            await provider._execute_post("https://example.invalid")
    assert "Auth-Key" not in session.calls[0][1]["headers"]


async def test_urlhaus_fallback_to_threatfox() -> None:
    provider, session = _provider_with_response(
        _Response(200, {"query_status": "no_results"})
    )
    malicious = SimpleNamespace(is_malicious=True)
    provider._lookup_threatfox = AsyncMock(return_value=malicious)  # type: ignore[method-assign]
    with patch.object(
        abusech_module.aiohttp,
        "ClientSession",
        side_effect=lambda *_a, **_k: _SessionFactory(session),
    ):
        result = await provider._lookup_urlhaus(
            "https://evil.example", ThreatIndicatorType.URL, 3.0
        )
    assert result is malicious


async def test_urlhaus_benign_and_fallback_failure() -> None:
    provider, session = _provider_with_response(
        _Response(200, {"query_status": "no_results"})
    )
    provider._lookup_threatfox = AsyncMock(side_effect=RuntimeError("tf down"))  # type: ignore[method-assign]
    with patch.object(
        abusech_module.aiohttp,
        "ClientSession",
        side_effect=lambda *_a, **_k: _SessionFactory(session),
    ):
        result = await provider._lookup_urlhaus(
            "https://evil.example", ThreatIndicatorType.URL, 3.0
        )
    assert result.is_malicious is False

    provider, session = _provider_with_response(
        _Response(
            200,
            {
                "query_status": "ok",
                "url_status": "online",
                "threat": " malware ",
                "tags": ["phishing", None],
                "urlhaus_reference": "https://urlhaus.example/1",
            },
        )
    )
    with patch.object(
        abusech_module.aiohttp,
        "ClientSession",
        side_effect=lambda *_a, **_k: _SessionFactory(session),
    ):
        result = await provider._lookup_urlhaus(
            "https://evil.example", ThreatIndicatorType.URL, 3.0
        )
    assert result.is_malicious is True
    assert result.risk_score == 1.0
    assert result.threat_categories == [" malware ", "phishing"]  # provider lowercases but does not strip
    assert result.references == ["https://urlhaus.example/1"]


async def test_malwarebazaar_valid_items_and_fallbacks() -> None:
    raw = {
        "query_status": "ok",
        "data": [
            {
                "signature": "Emotet",
                "tags": [" BOTNET ", None],
                "file_type": " exe ",
                "sha256_hash": "abc123",
            },
            "not-a-dict",
        ],
    }
    provider, session = _provider_with_response(_Response(200, raw))
    with patch.object(
        abusech_module.aiohttp,
        "ClientSession",
        side_effect=lambda *_a, **_k: _SessionFactory(session),
    ):
        result = await provider._lookup_malwarebazaar(
            "A" * 64, ThreatIndicatorType.FILE_HASH, 3.0
        )
    assert result.is_malicious is True
    assert result.detection_count == 1
    assert result.malware_families == ["Emotet"]
    assert result.threat_categories == [" botnet ", " exe "]  # provider lowercases but does not strip
    assert result.references == ["https://bazaar.abuse.ch/sample/abc123/"]

    provider, session = _provider_with_response(
        _Response(200, {"query_status": "ok", "data": []})
    )
    provider._lookup_threatfox = AsyncMock(  # type: ignore[method-assign]
        return_value=SimpleNamespace(is_malicious=True)
    )
    with patch.object(
        abusech_module.aiohttp,
        "ClientSession",
        side_effect=lambda *_a, **_k: _SessionFactory(session),
    ):
        result = await provider._lookup_malwarebazaar(
            "A" * 64, ThreatIndicatorType.FILE_HASH, 3.0
        )
    assert result.is_malicious is True


async def test_lookup_validation_and_error_wrapping() -> None:
    provider = AbuseChProvider(auth_key="BW_SYNTHETIC_KEY")
    with pytest.raises(ValueError, match="cannot be empty"):
        await provider.lookup("   ", ThreatIndicatorType.IPV4)
    with pytest.raises(ValueError, match="Unsupported"):
        await provider.lookup("value", "NOT_A_TYPE")  # type: ignore[arg-type]

    provider._lookup_urlhaus = AsyncMock(side_effect=AbuseChRateLimitError("429"))  # type: ignore[method-assign]
    with pytest.raises(AbuseChRateLimitError, match="rate limit exceeded"):
        await provider.lookup("https://evil.example", ThreatIndicatorType.URL)

    provider._lookup_urlhaus = AsyncMock(side_effect=RuntimeError("boom"))  # type: ignore[method-assign]
    with pytest.raises(AbuseChLookupError, match="lookup failed"):
        await provider.lookup("https://evil.example", ThreatIndicatorType.URL)


def test_sanitize_indicator_for_log_redacts_credentials() -> None:
    secret = "BW_SYNTHETIC_SECRET"
    out = _sanitize_indicator_for_log(f"https://user:{secret}@evil.example", ThreatIndicatorType.URL)
    assert secret not in out

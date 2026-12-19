"""Branch-focused unit tests for ``WebhookListener``.

Targets security-relevant paths that are not exercised by
``tests/unit/test_webhook.py`` or the ``webhook_signature_verification`` BDD
scenarios: timestamp-format errors, missing header fields, missing ``kid``,
payload shape errors, JWKS cooldown/fetch failures, and background-processing
error paths.

All crypto, network and request objects are synthetic or mocked at module
boundaries. No sockets are opened and no credentials are read.
"""

import datetime
import json
import time
import types
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from blackwall.api.webhook_listener import WebhookListener

AUDIENCE = "test-audience"
INTERACTION_ID = "interaction-abc-123"
WEBHOOK_ID = "webhook-branch-test"

JWT_HEADER = "blackwall.api.webhook_listener.jwt.get_unverified_header"
JWT_DECODE = "blackwall.api.webhook_listener.jwt.decode"
CREATE_TASK = "blackwall.api.webhook_listener.asyncio.create_task"
SIG_GEN = (
    "blackwall.api.webhook_listener.Agent_Behavioral_Analytics"
    ".generateSignature"
)


def _base_headers(**overrides):
    headers = {
        "Webhook-Signature": "Bearer eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ4In0.sig",
        "webhook-timestamp": str(time.time()),
        "webhook-id": WEBHOOK_ID,
    }
    headers.update(overrides)
    return headers


def _make_request(headers, body=b"{}"):
    request = MagicMock()
    request.headers = dict(headers)
    request.read = AsyncMock(return_value=body)
    return request


def _valid_claims(interaction_id=INTERACTION_ID):
    return {
        "sub": interaction_id,
        "aud": AUDIENCE,
        "exp": int(time.time()) + 3600,
    }


def _discard_coroutine(coro):
    """Close the fire-and-forget coroutine created by a stubbed create_task."""
    coro.close()
    return MagicMock()


@pytest.fixture
def listener():
    """Listener with recording stubs for every collaborator."""
    db = AsyncMock()
    db.is_task_valid = AsyncMock(return_value=True)
    db.write_signatures_batch = AsyncMock()
    db.remove_in_flight_task = AsyncMock()

    gemini = MagicMock()
    gemini.interactions.get = AsyncMock(
        return_value={
            "task_id": "task-default",
            "threat_signature_candidates": [],
        }
    )

    return WebhookListener(
        db_repository=db,
        gemini_client=gemini,
        audience=AUDIENCE,
        resolver=MagicMock(),
    )


async def _invoke_with_valid_jwt(listener, request, claims=None):
    """Drive ``handle_webhook`` through JWT verification with stubbed crypto."""
    with (
        patch(JWT_HEADER, return_value={"kid": "branch-kid"}),
        patch.object(
            listener,
            "_get_public_key",
            new_callable=AsyncMock,
            return_value=MagicMock(),
        ),
        patch(JWT_DECODE, return_value=claims or _valid_claims()),
        patch(CREATE_TASK, side_effect=_discard_coroutine) as create_task,
    ):
        response = await listener.handle_webhook(request)
    return response, create_task


# ---------------------------------------------------------------------------
# Required header validation
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_missing_timestamp_header_rejected(listener):
    headers = _base_headers()
    headers.pop("webhook-timestamp")
    request = _make_request(headers)

    with patch(JWT_HEADER) as jwt_header, patch(JWT_DECODE) as jwt_decode:
        response = await listener.handle_webhook(request)

    assert response.status == 400
    assert response.text == "Bad Request"
    jwt_header.assert_not_called()
    jwt_decode.assert_not_called()


@pytest.mark.asyncio
async def test_missing_webhook_id_header_rejected(listener):
    headers = _base_headers()
    headers.pop("webhook-id")
    request = _make_request(headers)

    with patch(JWT_HEADER) as jwt_header, patch(JWT_DECODE) as jwt_decode:
        response = await listener.handle_webhook(request)

    assert response.status == 400
    assert response.text == "Bad Request"
    jwt_header.assert_not_called()
    jwt_decode.assert_not_called()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "bad_timestamp",
    ["not-a-number", "2026-13-99T99:99:99Z", "12:not:a:time"],
)
async def test_unparseable_timestamp_rejected(listener, bad_timestamp):
    headers = _base_headers()
    headers["webhook-timestamp"] = bad_timestamp
    request = _make_request(headers)

    with patch(JWT_HEADER) as jwt_header, patch(JWT_DECODE) as jwt_decode:
        response = await listener.handle_webhook(request)

    assert response.status == 400
    assert response.text == "Bad Request"
    jwt_header.assert_not_called()
    jwt_decode.assert_not_called()


@pytest.mark.asyncio
async def test_iso8601_timestamp_within_skew_is_accepted(listener):
    """The fromisoformat() timestamp branch yields a processable webhook."""
    iso_now = datetime.datetime.now(datetime.UTC).isoformat()
    body = json.dumps({"data": {"id": INTERACTION_ID}}).encode("utf-8")
    headers = _base_headers()
    headers["webhook-timestamp"] = iso_now
    request = _make_request(headers, body=body)

    response, create_task = await _invoke_with_valid_jwt(listener, request)

    assert response.status == 200
    assert response.text == "OK"
    create_task.assert_called_once()


# ---------------------------------------------------------------------------
# JWT structure / binding validation
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_jwt_header_without_kid_rejected_and_reservation_rolled_back(
    listener,
):
    with patch(JWT_HEADER, return_value={"alg": "RS256"}), patch.object(
        listener, "_get_public_key", new_callable=AsyncMock
    ) as get_key:
        response = await listener.handle_webhook(_make_request(_base_headers()))

    assert response.status == 400
    get_key.assert_not_awaited()
    assert WEBHOOK_ID not in listener.processed_webhooks
    assert WEBHOOK_ID not in list(listener.processed_webhooks_queue)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "body",
    [
        b'{"data": {}}',
        b'{"unrelated": 1}',
        b"[]",
        b'"just-a-string"',
    ],
)
async def test_payload_without_data_id_rejected_and_rolled_back(
    listener, body
):
    request = _make_request(_base_headers(), body=body)

    response, create_task = await _invoke_with_valid_jwt(listener, request)

    assert response.status == 400
    assert response.text == "Bad Request"
    create_task.assert_not_called()
    assert WEBHOOK_ID not in listener.processed_webhooks


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "claims",
    [
        {"sub": "a-different-interaction", "exp": 1},
        {"interaction_id": "yet-another-id", "exp": 1},
    ],
)
async def test_jwt_not_bound_to_payload_is_rejected(listener, claims):
    """A valid signature for another interaction must not be accepted."""
    body = json.dumps({"data": {"id": INTERACTION_ID}}).encode("utf-8")

    # Use a fresh webhook id for each parametrized claim set.
    unbound_id = claims.get("sub") or claims["interaction_id"]
    headers = _base_headers()
    headers["webhook-id"] = f"unbound-{unbound_id}"
    request = _make_request(headers, body=body)

    response, create_task = await _invoke_with_valid_jwt(
        listener, request, claims=claims
    )

    assert response.status == 400
    create_task.assert_not_called()
    assert headers["webhook-id"] not in listener.processed_webhooks


# ---------------------------------------------------------------------------
# JWKS retrieval / caching paths
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_fetch_jwks_non_200_raises(listener):
    class FakeResponse:
        status = 503

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

    class FakeSession:
        def __init__(self, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        def get(self, url):
            return FakeResponse()

    with (
        patch(
            "blackwall.api.webhook_listener.aiohttp.ClientSession", FakeSession
        ),
        pytest.raises(Exception, match="HTTP 503"),
    ):
        await listener._fetch_jwks()


@pytest.mark.asyncio
async def test_unknown_kid_during_cooldown_is_not_refetched(listener):
    listener._jwks_cache = {"other-kid": object()}
    listener._jwks_cache_expiry = time.time() + 100
    listener._jwks_last_fetch_attempt = time.time()

    with (
        patch.object(listener, "_fetch_jwks", new_callable=AsyncMock) as fetch,
        pytest.raises(ValueError, match="Key ID missing-kid not found"),
    ):
        await listener._get_public_key("missing-kid")

    fetch.assert_not_awaited()


@pytest.mark.asyncio
async def test_double_checked_cooldown_inside_lock(listener):
    """A fetch recorded between the two checks still blocks a refetch."""

    class MutatingLock:
        async def __aenter__(self):
            listener._jwks_last_fetch_attempt = time.time()
            return self

        async def __aexit__(self, *args):
            return False

    listener._jwks_lock = MutatingLock()
    listener._jwks_cache = {"other-kid": object()}
    listener._jwks_cache_expiry = time.time() + 100
    listener._jwks_last_fetch_attempt = 0.0

    with (
        patch.object(listener, "_fetch_jwks", new_callable=AsyncMock) as fetch,
        pytest.raises(ValueError, match="Key ID missing-kid not found"),
    ):
        await listener._get_public_key("missing-kid")

    fetch.assert_not_awaited()


@pytest.mark.asyncio
async def test_expired_cooldown_allows_jwks_refetch(listener):
    """Key rotation after the cooldown refetches and caches the new key."""
    listener._jwks_cache = {"old-kid": object()}
    listener._jwks_cache_expiry = time.time() + 100
    listener._jwks_last_fetch_attempt = time.time() - 20
    jwks = {"keys": [{"kid": "rotated-kid"}]}
    rotated_key = MagicMock(name="rotated-public-key")

    with (
        patch.object(
            listener,
            "_fetch_jwks",
            new_callable=AsyncMock,
            return_value=jwks,
        ) as fetch,
        patch(
            "blackwall.api.webhook_listener.RSAAlgorithm.from_jwk",
            return_value=rotated_key,
        ) as from_jwk,
    ):
        resolved = await listener._get_public_key("rotated-kid")

    fetch.assert_awaited_once()
    from_jwk.assert_called_once_with({"kid": "rotated-kid"})
    assert resolved is rotated_key
    assert listener._jwks_cache == {"rotated-kid": rotated_key}


@pytest.mark.asyncio
async def test_jwks_keys_without_kid_are_skipped(listener):
    """A malformed JWKS entry cannot be used to satisfy a lookup."""
    jwks = {"keys": [{"kty": "RSA", "n": "abc", "e": "AQAB"}]}

    with (
        patch.object(
            listener, "_fetch_jwks", new_callable=AsyncMock, return_value=jwks
        ) as fetch,
        pytest.raises(ValueError, match="Key ID absent-kid not found"),
    ):
        await listener._get_public_key("absent-kid")

    fetch.assert_awaited_once()
    assert listener._jwks_cache == {}


@pytest.mark.asyncio
async def test_fetch_failure_with_cached_key_uses_cache(listener):
    cached_key = MagicMock(name="cached-public-key")
    listener._jwks_cache = {"cached-kid": cached_key}
    listener._jwks_cache_expiry = 0.0

    with patch.object(
        listener,
        "_fetch_jwks",
        new_callable=AsyncMock,
        side_effect=RuntimeError("JWKS temporarily offline"),
    ):
        resolved = await listener._get_public_key("cached-kid")

    assert resolved is cached_key


@pytest.mark.asyncio
async def test_fetch_failure_without_cached_key_propagates(listener):
    with (
        patch.object(
            listener,
            "_fetch_jwks",
            new_callable=AsyncMock,
            side_effect=RuntimeError("JWKS temporarily offline"),
        ),
        pytest.raises(RuntimeError, match="JWKS temporarily offline"),
    ):
        await listener._get_public_key("unknown-kid")


# ---------------------------------------------------------------------------
# Deduplication bookkeeping
# ---------------------------------------------------------------------------


def test_rollback_of_id_absent_from_queue(listener):
    listener.processed_webhooks.add("orphan-id")

    listener._rollback_webhook_id("orphan-id")

    assert "orphan-id" not in listener.processed_webhooks
    assert list(listener.processed_webhooks_queue) == []


def test_queue_eviction_keeps_set_synchronized(listener):
    for index in range(10000):
        assert listener._reserve_webhook_id(f"webhook-{index}") is True

    assert listener._reserve_webhook_id("webhook-overflow") is True

    assert "webhook-0" not in listener.processed_webhooks
    assert "webhook-overflow" in listener.processed_webhooks
    assert len(listener.processed_webhooks) == 10000
    assert set(listener.processed_webhooks_queue) == listener.processed_webhooks


# ---------------------------------------------------------------------------
# Background payload processing
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_interaction_fetch_failure_stops_processing(listener):
    listener.gemini_client.interactions.get = AsyncMock(
        side_effect=RuntimeError("interaction API down")
    )

    await listener._process_payload(INTERACTION_ID, 1.0)

    listener.db.is_task_valid.assert_not_called()
    listener.db.write_signatures_batch.assert_not_called()
    listener.db.remove_in_flight_task.assert_not_called()


@pytest.mark.asyncio
async def test_object_interaction_uses_attribute_access(listener):
    interaction = types.SimpleNamespace(
        task_id="task-obj",
        threat_signature_candidates=[{"payloadPattern": "object-pattern"}],
    )
    listener.gemini_client.interactions.get = AsyncMock(return_value=interaction)

    with patch(
        SIG_GEN, new_callable=AsyncMock, return_value="signature-obj"
    ) as generate:
        await listener._process_payload(INTERACTION_ID, 2.5)

    generate.assert_awaited_once_with({"payloadPattern": "object-pattern"})
    listener.db.is_task_valid.assert_awaited_once_with("task-obj")
    listener.db.write_signatures_batch.assert_awaited_once_with(["signature-obj"])
    listener.db.remove_in_flight_task.assert_awaited_once_with("task-obj")


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "interaction",
    [
        {},
        {"task_id": None},
        types.SimpleNamespace(task_id=None),
    ],
)
async def test_missing_task_id_discards_without_db_write(listener, interaction):
    listener.gemini_client.interactions.get = AsyncMock(return_value=interaction)

    await listener._process_payload(INTERACTION_ID, 1.0)

    listener.db.is_task_valid.assert_not_called()
    listener.db.remove_in_flight_task.assert_not_called()


@pytest.mark.asyncio
async def test_signature_generation_failure_skips_batch_write(listener):
    listener.gemini_client.interactions.get = AsyncMock(
        return_value={
            "task_id": "task-sig-failure",
            "threat_signature_candidates": [{"n": 1}, {"n": 2}],
        }
    )

    with patch(
        SIG_GEN, new_callable=AsyncMock, side_effect=RuntimeError("sig boom")
    ) as generate:
        await listener._process_payload(INTERACTION_ID, 3.0)

    assert generate.await_count == 2
    listener.db.write_signatures_batch.assert_not_called()
    listener.db.remove_in_flight_task.assert_awaited_once_with(
        "task-sig-failure"
    )


# ---------------------------------------------------------------------------
# Lifecycle
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_start_creates_runner_and_site_without_network(listener):
    runner = MagicMock()
    runner.setup = AsyncMock()
    site = MagicMock()
    site.start = AsyncMock()

    with (
        patch(
            "blackwall.api.webhook_listener.web.AppRunner",
            return_value=runner,
        ) as app_runner,
        patch(
            "blackwall.api.webhook_listener.web.TCPSite",
            return_value=site,
        ) as tcp_site,
    ):
        await listener.start()

    app_runner.assert_called_once_with(listener.app)
    runner.setup.assert_awaited_once()
    tcp_site.assert_called_once_with(runner, "127.0.0.1", listener.port)
    site.start.assert_awaited_once()
    assert listener.runner is runner
    assert listener.site is site


@pytest.mark.asyncio
async def test_stop_cleans_up_configured_runner(listener):
    runner = MagicMock()
    runner.cleanup = AsyncMock()
    listener.runner = runner

    await listener.stop()

    runner.cleanup.assert_awaited_once()


@pytest.mark.asyncio
async def test_stop_cancels_pending_background_tasks(listener):
    pending_task = MagicMock()
    pending_task.cancel = MagicMock()
    listener.background_tasks.add(pending_task)

    with patch(
        "blackwall.api.webhook_listener.asyncio.wait",
        new_callable=AsyncMock,
        return_value=(set(), {pending_task}),
    ) as wait:
        await listener.stop()

    wait.assert_awaited_once()
    pending_task.cancel.assert_called_once()

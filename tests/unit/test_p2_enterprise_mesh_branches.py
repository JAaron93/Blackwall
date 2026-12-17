"""P2 branch coverage for the Enterprise threat mesh receiver and broadcaster."""

from __future__ import annotations

import asyncio
import json
import uuid
from enum import Enum
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from blackwall.enterprise.mesh import broadcaster as bc_module
from blackwall.enterprise.mesh import receiver as rx_module
from blackwall.enterprise.mesh.broadcaster import MeshBroadcaster
from blackwall.enterprise.mesh.receiver import MeshReceiver


def _receiver(**kwargs: Any) -> MeshReceiver:
    kwargs.setdefault("repository", SimpleNamespace(initialize=AsyncMock()))
    return MeshReceiver(**kwargs)


def _zmq_mock() -> MagicMock:
    zmq = MagicMock()
    socket = MagicMock()

    async def _idle_recv() -> Any:
        # A healthy SUB socket blocks until a frame arrives or the worker is cancelled.
        await asyncio.Future()
        return []

    socket.recv_multipart = AsyncMock(side_effect=_idle_recv)
    socket.send_multipart = AsyncMock()
    context = zmq.asyncio.Context.return_value
    context.socket.return_value = socket
    return zmq


# ---------------------------------------------------------------------------
# MeshReceiver
# ---------------------------------------------------------------------------


def test_receiver_initial_state() -> None:
    receiver = _receiver()
    assert receiver.is_active is False
    assert receiver.is_ready is False


async def test_receiver_wait_until_ready_short_circuits() -> None:
    receiver = _receiver()
    receiver._is_ready = True
    receiver.start = AsyncMock()  # type: ignore[method-assign]
    await receiver.wait_until_ready()
    receiver.start.assert_not_awaited()


async def test_receiver_wait_until_ready_starts_when_inactive() -> None:
    receiver = _receiver()

    async def _start() -> None:
        receiver._is_ready = True

    receiver.start = AsyncMock(side_effect=_start)  # type: ignore[method-assign]
    await receiver.wait_until_ready(timeout=0)
    receiver.start.assert_awaited_once()


async def test_receiver_start_requires_pyzmq() -> None:
    receiver = _receiver()
    with (
        patch.object(rx_module, "HAS_ZMQ", False),
        pytest.raises(ImportError, match="pyzmq"),
    ):
        await receiver.start()


async def test_receiver_start_is_idempotent_when_active_and_ready() -> None:
    receiver = _receiver()
    receiver._is_active = True
    receiver._is_ready = True
    receiver.repository.initialize = AsyncMock()  # type: ignore[method-assign]
    await receiver.start()
    receiver.repository.initialize.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize("connect", [True, False])
async def test_receiver_start_configures_socket(
    connect: bool, caplog: pytest.LogCaptureFixture
) -> None:
    zmq = _zmq_mock()
    receiver = _receiver(topic="alerts", connect=connect, warmup_delay_s=0.01)
    with (
        patch.object(rx_module, "zmq", zmq),
        patch.object(rx_module, "HAS_ZMQ", True),
    ):
        await receiver.start()
        assert receiver.is_active is True
        assert receiver.is_ready is True
        socket = zmq.asyncio.Context.return_value.socket.return_value
        setter_calls = [c.args[0] for c in socket.setsockopt.call_args_list]
        assert zmq.LINGER in setter_calls
        assert zmq.SUBSCRIBE in setter_calls
        if connect:
            socket.connect.assert_called_once_with(receiver.endpoint)
            socket.bind.assert_not_called()
        else:
            socket.bind.assert_called_once_with(receiver.endpoint)
            socket.connect.assert_not_called()
        assert "Error in MeshReceiver ingestion loop" not in caplog.text
        await receiver.stop()


async def test_receiver_start_escalates_failure_and_stops() -> None:
    receiver = _receiver()
    receiver.repository.initialize = AsyncMock(side_effect=OSError("db down"))  # type: ignore[method-assign]
    with (
        patch.object(rx_module, "zmq", _zmq_mock()),
        patch.object(rx_module, "HAS_ZMQ", True),
        pytest.raises(OSError, match="db down"),
    ):
        await receiver.start()
    assert receiver.is_active is False


async def test_receiver_stop_is_noop_when_inactive() -> None:
    receiver = _receiver()
    socket = MagicMock()
    receiver._socket = socket
    await receiver.stop()  # inactive but socket present -> cleanup path
    socket.close.assert_called_once()
    receiver = _receiver()
    await receiver.stop()


async def test_receiver_stop_cancels_worker_and_releases_resources() -> None:
    receiver = _receiver()
    receiver._is_active = True
    receiver._is_ready = True
    receiver._worker_task = asyncio.create_task(asyncio.sleep(60))
    socket = MagicMock()
    context = MagicMock()
    socket.close.side_effect = RuntimeError("close failed")
    context.term.side_effect = RuntimeError("term failed")
    receiver._socket = socket
    receiver._context = context
    await receiver.stop()
    assert receiver.is_active is False
    assert receiver.is_ready is False
    assert receiver._worker_task is None
    assert receiver._socket is None
    assert receiver._context is None


@pytest.mark.parametrize(
    ("frames", "expected"),
    [
        ([b"alerts", b'{"signature_id": "s1"}'], {"signature_id": "s1"}),
        ([b"alerts {\"signature_id\": \"s2\"}"], {"signature_id": "s2"}),
        ([b'{"signature_id":"s3"}'], {"signature_id": "s3"}),
        ([], None),
        ([b"bad-json"], None),
    ],
)
def test_receiver_parse_message(frames: list[bytes], expected: Any) -> None:
    assert _receiver()._parse_message(frames) == expected


def test_receiver_normalize_signature_rejects_empty_pattern() -> None:
    assert _receiver()._normalize_signature({"signature_id": "s"}) is None
    assert _receiver()._normalize_signature({"pattern": "   "}) is None


@pytest.mark.parametrize(
    ("payload", "expected"),
    [
        ({"payload_pattern": "curl evil", "signature_id": "s1"}, "s1"),
        ({"pattern": "curl evil"}, "mesh_sig_"),
    ],
)
def test_receiver_normalize_signature_fields(payload: dict[str, Any], expected: Any) -> None:
    normalized = _receiver()._normalize_signature(payload)
    assert normalized is not None
    if expected == "mesh_sig_":
        assert normalized["signatureId"].startswith("mesh_sig_")
    else:
        assert normalized["signatureId"] == expected
    assert normalized["payloadPattern"] == "curl evil"
    if "intent" not in payload and "attacker_intent" not in payload and "threat_level" not in payload:
        assert normalized["attackerIntent"] == "UNKNOWN"


@pytest.mark.parametrize(
    ("payload", "expected"),
    [
        ({"created_at": 1700000000}, 1700000000),
        ({"createdAt": "2026-01-01T00:00:00+00:00"}, 1767225600),
        ({"created_at": "bad"}, int),
        ({}, int),
    ],
)
def test_receiver_normalize_signature_timestamps(payload: dict[str, Any], expected: Any) -> None:
    payload["pattern"] = "curl evil"
    normalized = _receiver()._normalize_signature(payload)
    assert normalized is not None
    if expected is int:
        assert isinstance(normalized["createdAt"], int)
    else:
        assert normalized["createdAt"] == expected


async def test_receiver_ingest_signature_rejects_invalid() -> None:
    receiver = _receiver()
    receiver.repository.writeSignature = AsyncMock()  # type: ignore[method-assign]
    assert await receiver._ingest_signature({"signature_id": "s"}) is None
    receiver.repository.writeSignature.assert_not_awaited()


async def test_receiver_ingest_signature_invokes_sync_and_async_callbacks() -> None:
    receiver = _receiver()
    receiver.repository.writeSignature = AsyncMock(return_value="s1")  # type: ignore[method-assign]
    seen: list[Any] = []

    def _callback(data: dict[str, Any]) -> None:
        seen.append(data)

    async def _async_callback(data: dict[str, Any]) -> None:
        seen.append(data)

    receiver.on_signature_received = _callback
    assert await receiver._ingest_signature({"pattern": "curl evil"}) == "s1"
    receiver.on_signature_received = _async_callback
    await receiver._ingest_signature({"pattern": "curl evil"})
    assert len(seen) == 2
    assert receiver.signatures_ingested_count == 2


async def test_receiver_ingest_signature_swallows_callback_errors() -> None:
    receiver = _receiver()
    receiver.repository.writeSignature = AsyncMock(return_value="s1")  # type: ignore[method-assign]
    receiver.on_signature_received = MagicMock(side_effect=RuntimeError("callback failed"))
    assert await receiver._ingest_signature({"pattern": "curl evil"}) == "s1"


async def test_receiver_ingestion_loop_queues_valid_messages() -> None:
    receiver = _receiver()
    receiver._is_active = True
    payload = json.dumps({"pattern": "curl evil", "created_at": 1700000000}).encode()
    socket = MagicMock()
    socket.recv_multipart = AsyncMock(
        side_effect=[[b"topic", payload], asyncio.CancelledError()]
    )
    receiver._socket = socket
    receiver.repository.writeSignature = AsyncMock(return_value="s1")  # type: ignore[method-assign]
    await receiver._ingestion_loop()
    assert receiver.signatures_ingested_count == 1
    assert receiver._inbound_queue.qsize() == 1
    assert receiver.last_latency_ms > 0


async def test_receiver_ingestion_loop_evicts_on_full_queue() -> None:
    receiver = _receiver()
    receiver._is_active = True
    payload = json.dumps({"pattern": "curl evil"}).encode()
    socket = MagicMock()
    socket.recv_multipart = AsyncMock(
        side_effect=[[b"topic", payload], asyncio.CancelledError()]
    )
    receiver._socket = socket
    receiver.repository.writeSignature = AsyncMock(return_value="s1")  # type: ignore[method-assign]
    queue = MagicMock()
    queue.put_nowait.side_effect = [asyncio.QueueFull(), None]
    queue.get_nowait.return_value = {"old": True}
    receiver._inbound_queue = queue
    await receiver._ingestion_loop()
    queue.get_nowait.assert_called_once()


async def test_receiver_ingestion_loop_recovers_from_errors() -> None:
    receiver = _receiver()
    receiver._is_active = True
    socket = MagicMock()
    socket.recv_multipart = AsyncMock(side_effect=[RuntimeError("bad frame"), asyncio.CancelledError()])
    receiver._socket = socket
    with patch.object(rx_module.asyncio, "sleep", new=AsyncMock()):
        await receiver._ingestion_loop()
    assert receiver.signatures_ingested_count == 0


async def test_receiver_receive_one_returns_none_on_timeout() -> None:
    receiver = _receiver()
    receiver._is_active = True

    async def _timeout(awaitable: Any, timeout: float) -> Any:
        awaitable.close()
        raise TimeoutError

    with patch.object(rx_module.asyncio, "wait_for", _timeout):
        assert await receiver.receive_one(timeout=0.01) is None


@pytest.mark.asyncio
async def test_receiver_context_manager() -> None:
    receiver = _receiver()
    receiver.start = AsyncMock()  # type: ignore[method-assign]
    receiver.stop = AsyncMock()  # type: ignore[method-assign]
    async with receiver as active:
        assert active is receiver
    receiver.start.assert_awaited_once()
    receiver.stop.assert_awaited_once()


# ---------------------------------------------------------------------------
# MeshBroadcaster
# ---------------------------------------------------------------------------


def test_broadcaster_initial_state() -> None:
    broadcaster = MeshBroadcaster()
    assert broadcaster.is_active is False
    assert broadcaster.is_ready is False


async def test_broadcaster_wait_until_ready_paths() -> None:
    broadcaster = MeshBroadcaster(warmup_delay_s=0)
    broadcaster._is_ready = True
    broadcaster.start = AsyncMock()  # type: ignore[method-assign]
    await broadcaster.wait_until_ready()
    broadcaster.start.assert_not_awaited()

    broadcaster._is_ready = False

    async def _start() -> None:
        broadcaster._is_ready = True

    broadcaster.start = AsyncMock(side_effect=_start)  # type: ignore[method-assign]
    await broadcaster.wait_until_ready(timeout=0)
    broadcaster.start.assert_awaited_once()


async def test_broadcaster_start_requires_pyzmq() -> None:
    with (
        patch.object(bc_module, "HAS_ZMQ", False),
        pytest.raises(ImportError, match="pyzmq"),
    ):
        await MeshBroadcaster().start()


@pytest.mark.asyncio
@pytest.mark.parametrize("bind", [True, False])
async def test_broadcaster_start_binds_or_connects(bind: bool) -> None:
    zmq = _zmq_mock()
    broadcaster = MeshBroadcaster(bind=bind, warmup_delay_s=0.01)
    with (
        patch.object(bc_module, "zmq", zmq),
        patch.object(bc_module, "HAS_ZMQ", True),
    ):
        await broadcaster.start()
        assert broadcaster.is_active is True
        assert broadcaster.is_ready is True
        socket = zmq.asyncio.Context.return_value.socket.return_value
        if bind:
            socket.bind.assert_called_once_with(broadcaster.endpoint)
        else:
            socket.connect.assert_called_once_with(broadcaster.endpoint)
        await broadcaster.stop()


async def test_broadcaster_start_failure_escalates_and_stops() -> None:
    zmq = _zmq_mock()
    zmq.asyncio.Context.return_value.socket.side_effect = RuntimeError("no socket")
    broadcaster = MeshBroadcaster()
    with (
        patch.object(bc_module, "zmq", zmq),
        patch.object(bc_module, "HAS_ZMQ", True),
        pytest.raises(RuntimeError, match="no socket"),
    ):
        await broadcaster.start()
    assert broadcaster.is_active is False


async def test_broadcaster_stop_releases_all_resources() -> None:
    broadcaster = MeshBroadcaster()
    broadcaster._is_active = True
    broadcaster._socket = MagicMock()
    broadcaster._context = MagicMock()
    broadcaster._sync_socket = MagicMock()
    broadcaster._sync_context = MagicMock()
    broadcaster._socket.close.side_effect = RuntimeError("x")
    await broadcaster.stop()
    assert broadcaster.is_active is False
    assert broadcaster._socket is None
    assert broadcaster._context is None
    assert broadcaster._sync_socket is None
    assert broadcaster._sync_context is None
    await broadcaster.stop()  # no-op


class _Colour(Enum):
    RED = "red"


@pytest.mark.parametrize(
    ("payload", "contains"),
    [
        ({"a": 1}, b'"a": 1'),
        (SimpleNamespace(name="x"), b'"name": "x"'),
        ("plain", b"plain"),
        ({"id": uuid.UUID(int=0)}, b"00000000-0000-0000-0000-000000000000"),
        ({"colour": _Colour.RED}, b"red"),
    ],
)
def test_broadcaster_serialize_payload(payload: Any, contains: bytes) -> None:
    assert contains in MeshBroadcaster()._serialize_payload(payload)


def test_broadcaster_serialize_pydantic_model() -> None:
    from blackwall.models import ToolCallContext

    payload = MeshBroadcaster()._serialize_payload(
        ToolCallContext(tool_name="run", arguments={})
    )
    assert b"run" in payload


async def test_broadcaster_broadcast_returns_false_without_socket() -> None:
    broadcaster = MeshBroadcaster()
    broadcaster.start = AsyncMock()  # type: ignore[method-assign]
    assert await broadcaster.broadcast({"a": 1}) is False
    broadcaster.start.assert_awaited_once()


async def test_broadcaster_broadcast_sends_multipart_and_handles_errors() -> None:
    broadcaster = MeshBroadcaster(topic="alerts")
    broadcaster._is_active = True
    broadcaster._is_ready = True
    socket = MagicMock()
    socket.send_multipart = AsyncMock()
    broadcaster._socket = socket
    assert await broadcaster.broadcast({"a": 1}) is True
    assert socket.send_multipart.call_args.args[0][0] == b"alerts"
    socket.send_multipart.side_effect = RuntimeError("send failed")
    assert await broadcaster.broadcast({"a": 1}) is False


@pytest.mark.parametrize("bind", [True, False])
def test_broadcaster_broadcast_sync(bind: bool) -> None:
    zmq = _zmq_mock()
    broadcaster = MeshBroadcaster(bind=bind, warmup_delay_s=0)
    with (
        patch.object(bc_module, "zmq", zmq),
        patch.object(bc_module, "HAS_ZMQ", True),
    ):
        assert broadcaster.broadcast_sync({"a": 1}) is True
        socket = zmq.Context.return_value.socket.return_value
        if bind:
            socket.bind.assert_called_once_with(broadcaster.endpoint)
        else:
            socket.connect.assert_called_once_with(broadcaster.endpoint)
        socket.send_multipart.assert_called_once()


def test_broadcaster_broadcast_sync_requires_zmq_and_handles_errors() -> None:
    with (
        patch.object(bc_module, "HAS_ZMQ", False),
        pytest.raises(ImportError, match="pyzmq"),
    ):
        MeshBroadcaster().broadcast_sync({"a": 1})

    zmq = _zmq_mock()
    zmq.Context.return_value.socket.side_effect = RuntimeError("no socket")
    with (
        patch.object(bc_module, "zmq", zmq),
        patch.object(bc_module, "HAS_ZMQ", True),
    ):
        assert MeshBroadcaster().broadcast_sync({"a": 1}) is False


async def test_broadcaster_threat_signature_delegates() -> None:
    broadcaster = MeshBroadcaster()
    broadcaster.broadcast = AsyncMock(return_value=True)  # type: ignore[method-assign]
    assert await broadcaster.broadcast_threat_signature("curl evil", {"src": "node-1"}) is True
    payload = broadcaster.broadcast.call_args.args[0]
    assert payload["pattern"] == "curl evil"
    assert payload["threat_level"] == "CRITICAL"
    assert payload["metadata"] == {"src": "node-1"}
    assert payload["signature_id"].startswith("mesh_sig_")


@pytest.mark.asyncio
async def test_broadcaster_context_manager() -> None:
    broadcaster = MeshBroadcaster()
    broadcaster.start = AsyncMock()  # type: ignore[method-assign]
    broadcaster.stop = AsyncMock()  # type: ignore[method-assign]
    async with broadcaster as active:
        assert active is broadcaster
    broadcaster.start.assert_awaited_once()
    broadcaster.stop.assert_awaited_once()

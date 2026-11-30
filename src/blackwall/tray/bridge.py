"""Protected file-based IPC between the gateway and the macOS menu-bar app."""

from __future__ import annotations

import fcntl
import json
import os
import tempfile
import time
import uuid
from collections import deque
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from blackwall.models import ToolCallContext, Verdict, VerdictDecision
from blackwall.tray.model import ProtectionState, TraySnapshot
from blackwall.tray.notifications import (
    NotificationPayload,
    build_notification,
    sanitize_label,
)

MAX_EVENTS = 50
NOTIFY_WINDOW_SECONDS = 60.0
MAX_NOTIFICATIONS_PER_WINDOW = 5
DEDUP_WINDOW_SECONDS = 10.0


class TrayBridge:
    """Publishes bounded, sanitized status/verdict events to ``~/.blackwall``.

    The Swift menu-bar app polls these small mode-0600 files every two seconds.
    Publication is rate-limited so a rogue agent cannot flood native banners.
    """

    def __init__(self, home: Path | None = None) -> None:
        base = Path(home).expanduser().resolve() if home is not None else Path.home().resolve()
        self.home = base
        self.directory = base / ".blackwall"
        self.status_path = self.directory / "tray_status.json"
        self.events_path = self.directory / "tray_events.jsonl"
        self.lock_path = self.directory / "tray_events.lock"
        self._recent_publications: deque[float] = deque()
        self._last_key: str | None = None
        self._last_publication = 0.0

    def _atomic_write(self, path: Path, content: str) -> Path:
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        fd, tmp_name = tempfile.mkstemp(prefix=".tray-", dir=str(path.parent))
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(content)
            os.replace(tmp_name, path)
        finally:
            if os.path.exists(tmp_name):
                os.unlink(tmp_name)
        os.chmod(path, 0o600)
        return path

    @contextmanager
    def _locked(self) -> Iterator[None]:
        self.directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        fd = os.open(self.lock_path, os.O_CREAT | os.O_RDWR, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
            os.close(fd)
        os.chmod(self.lock_path, 0o600)

    def publish_status(self, snapshot: TraySnapshot) -> Path:
        return self._atomic_write(self.status_path, snapshot.to_json())

    def read_status(self) -> TraySnapshot | None:
        if not self.status_path.is_file():
            return None
        try:
            data = json.loads(self.status_path.read_text(encoding="utf-8"))
            return TraySnapshot(
                state=ProtectionState(data["state"]),
                service_running=bool(data.get("service_running", False)),
                signature_count=int(data.get("signature_count", 0)),
                recent_incidents=tuple(data.get("recent_incidents", ())),
                updated_at=str(data.get("updated_at", "")),
                executable_path=str(data.get("executable_path", "")),
                cli_prefix=tuple(data.get("cli_prefix", ())),
            )
        except (OSError, ValueError, KeyError, TypeError):
            return None

    def _allow_publication(self, key: str) -> bool:
        now = time.monotonic()
        while self._recent_publications and now - self._recent_publications[0] > NOTIFY_WINDOW_SECONDS:
            self._recent_publications.popleft()
        if key == self._last_key and now - self._last_publication < DEDUP_WINDOW_SECONDS:
            return False
        if len(self._recent_publications) >= MAX_NOTIFICATIONS_PER_WINDOW:
            return False
        self._recent_publications.append(now)
        self._last_key = key
        self._last_publication = now
        return True

    def publish_verdict(
        self,
        verdict: Verdict,
        context: ToolCallContext,
        agent_name: str | None = None,
    ) -> NotificationPayload | None:
        metadata = context.metadata or {}
        client_meta = metadata.get("client_meta")
        resolved_agent = agent_name
        if resolved_agent is None and isinstance(client_meta, dict):
            resolved_agent = client_meta.get("client_name")
        if resolved_agent is None:
            resolved_agent = metadata.get("client_name")

        payload = build_notification(
            verdict.decision,
            context.tool_name,
            resolved_agent,
            verdict.confidence_score,
        )
        key = f"{verdict.decision.value}:{payload.body}"
        with self._locked():
            # Status always advances, even when banner delivery is rate-limited.
            current = self.read_status()
            state = (
                ProtectionState.BLOCKED
                if verdict.decision == VerdictDecision.BLOCK
                else ProtectionState.QUARANTINE
            )
            incident = f"{sanitize_label(context.tool_name)}: {payload.title}"
            recent = ((incident,) + (current.recent_incidents if current else ()))[:5]
            self.publish_status(
                TraySnapshot(
                    state=state,
                    service_running=True,
                    signature_count=current.signature_count if current else 0,
                    recent_incidents=recent,
                    updated_at=datetime.now(timezone.utc).isoformat(),
                    executable_path=current.executable_path if current else "",
                    cli_prefix=current.cli_prefix if current else (),
                )
            )

            if not self._allow_publication(key):
                return None

            event = {
                "id": str(uuid.uuid4()),
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "state": state.value,
                "title": payload.title,
                "body": payload.body,
            }
            self.directory.mkdir(parents=True, exist_ok=True, mode=0o700)
            fd = os.open(self.events_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            try:
                with os.fdopen(fd, "a", encoding="utf-8") as handle:
                    handle.write(json.dumps(event, sort_keys=True) + "\n")
            finally:
                os.chmod(self.events_path, 0o600)
            self._trim_events_locked()
        return payload

    def _trim_events_locked(self) -> None:
        events = self.events(limit=MAX_EVENTS * 2)
        if len(events) <= MAX_EVENTS:
            return
        kept = events[-MAX_EVENTS:]
        self._atomic_write(
            self.events_path, "".join(json.dumps(event, sort_keys=True) + "\n" for event in kept)
        )

    def events(self, limit: int = 5) -> list[dict[str, Any]]:
        if not self.events_path.is_file():
            return []
        result: list[dict[str, Any]] = []
        try:
            for line in self.events_path.read_text(encoding="utf-8").splitlines():
                if not line.strip():
                    continue
                parsed = json.loads(line)
                if isinstance(parsed, dict):
                    result.append(parsed)
        except (OSError, ValueError):
            return []
        return result[-limit:]

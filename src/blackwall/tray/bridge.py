"""Protected file-based IPC between the gateway and the macOS menu-bar app."""

from __future__ import annotations

import json
import os
import tempfile
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from blackwall.models import ToolCallContext, Verdict, VerdictDecision
from blackwall.tray.model import ProtectionState, TraySnapshot
from blackwall.tray.notifications import NotificationPayload, build_notification

MAX_EVENTS = 50


class TrayBridge:
    """Publishes status snapshots and sanitized verdict events to ``~/.blackwall``.

    The Swift menu-bar app polls these small files every two seconds. Files are
    mode 0600 because even sanitized telemetry is internal security state.
    """

    def __init__(self, home: Path | None = None) -> None:
        base = Path(home).expanduser().resolve() if home is not None else Path.home().resolve()
        self.home = base
        self.directory = base / ".blackwall"
        self.status_path = self.directory / "tray_status.json"
        self.events_path = self.directory / "tray_events.jsonl"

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
            )
        except (OSError, ValueError, KeyError, TypeError):
            return None

    def publish_verdict(
        self,
        verdict: Verdict,
        context: ToolCallContext,
        agent_name: str | None = None,
    ) -> NotificationPayload:
        payload = build_notification(
            verdict.decision,
            context.tool_name,
            agent_name or (context.metadata or {}).get("client_name"),
            verdict.confidence_score,
        )
        event = {
            "id": str(uuid.uuid4()),
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "state": (
                ProtectionState.BLOCKED.value
                if verdict.decision == VerdictDecision.BLOCK
                else ProtectionState.QUARANTINE.value
            ),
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
        self._trim_events()
        return payload

    def _trim_events(self) -> None:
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

"""Menu-bar state model for the macOS tray application (TASK-F03 / FR-11)."""

from __future__ import annotations

import json
from dataclasses import dataclass
from enum import Enum
from typing import Any

from blackwall.models import VerdictDecision


class ProtectionState(str, Enum):
    OFFLINE = "offline"
    PROTECTED = "protected"
    QUARANTINE = "quarantine"
    BLOCKED = "blocked"


@dataclass(frozen=True)
class TrayMenuItem:
    label: str
    action: str = "none"


@dataclass(frozen=True)
class TraySnapshot:
    state: ProtectionState
    service_running: bool
    signature_count: int
    recent_incidents: tuple[str, ...] = ()
    updated_at: str = ""
    executable_path: str = ""
    cli_prefix: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "state": self.state.value,
            "service_running": self.service_running,
            "signature_count": self.signature_count,
            "recent_incidents": list(self.recent_incidents),
            "updated_at": self.updated_at,
            "executable_path": self.executable_path,
            "cli_prefix": list(self.cli_prefix),
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), sort_keys=True)


def derive_state(
    service_running: bool, latest_decision: VerdictDecision | None = None
) -> ProtectionState:
    """Map daemon liveness plus the latest verdict to a tray icon state."""
    if not service_running:
        return ProtectionState.OFFLINE
    if latest_decision == VerdictDecision.BLOCK:
        return ProtectionState.BLOCKED
    if latest_decision == VerdictDecision.QUARANTINE:
        return ProtectionState.QUARANTINE
    return ProtectionState.PROTECTED


def build_menu(
    snapshot: TraySnapshot, registered: frozenset[str] = frozenset()
) -> tuple[TrayMenuItem, ...]:
    """Build the native menu entries shown by the Swift menu-bar app."""
    items = [
        TrayMenuItem(
            f"Service: {'Running' if snapshot.service_running else 'Stopped'}"
        ),
        TrayMenuItem(f"Threat signatures: {snapshot.signature_count}"),
    ]
    if snapshot.recent_incidents:
        items.append(TrayMenuItem(f"Recent incidents: {snapshot.recent_incidents[0]}"))
    for key, label in (
        ("claude-desktop", "Claude Desktop"),
        ("cursor", "Cursor"),
        ("warp", "Warp Terminal"),
        ("antigravity", "Google Antigravity"),
    ):
        prefix = "Registered" if key in registered else "Register in"
        items.append(TrayMenuItem(f"{prefix} {label}", f"register:{key}"))
    items.append(TrayMenuItem("Quit Blackwall", "quit"))
    return tuple(items)

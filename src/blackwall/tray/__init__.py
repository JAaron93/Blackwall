"""macOS menu-bar tray support for Blackwall Core (FR-11 / TASK-F03)."""

from __future__ import annotations

from blackwall.tray.bridge import TrayBridge
from blackwall.tray.model import (
    ProtectionState,
    TrayMenuItem,
    TraySnapshot,
    build_menu,
    derive_state,
)
from blackwall.tray.notifications import NotificationPayload, build_notification
from blackwall.tray.registration import KNOWN_TARGETS, ToolTarget, find_target, register_tool

__all__ = [
    "TrayBridge",
    "ProtectionState",
    "TrayMenuItem",
    "TraySnapshot",
    "build_menu",
    "derive_state",
    "NotificationPayload",
    "build_notification",
    "KNOWN_TARGETS",
    "ToolTarget",
    "find_target",
    "register_tool",
]

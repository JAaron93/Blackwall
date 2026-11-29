"""Sanitized notification payloads for native macOS banners (FR-11)."""

from __future__ import annotations

import math
import re
from dataclasses import dataclass

from blackwall.models import VerdictDecision

_ALLOWED_CHARS = re.compile(r"[^A-Za-z0-9 ._/-]+")
_ENV_TOKEN = re.compile(r"[A-Z][A-Z0-9_]{6,}")
_SENSITIVE_ASSIGNMENT = re.compile(
    r"(?i)\b(password|passwd|pwd|secret|token|api[_-]?key)\s*[:=]\s*\S+"
)
_BEARER_TOKEN = re.compile(
    r"(?:AKIA[0-9A-Z]{16}|sk-[A-Za-z0-9_-]{10,}|"
    r"github_pat_[A-Za-z0-9_]{20,}|gh[pousr]_[A-Za-z0-9]{20,}|"
    r"AIza[0-9A-Za-z_-]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|"
    r"eyJ[A-Za-z0-9_-]{10,})",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class NotificationPayload:
    title: str
    body: str


def _sanitize(value: object, limit: int = 48) -> str:
    text = str(value if value is not None else "")
    text = _SENSITIVE_ASSIGNMENT.sub("[redacted]", text)
    text = _BEARER_TOKEN.sub("[redacted]", text)
    text = _ENV_TOKEN.sub("[redacted]", text)
    text = _ALLOWED_CHARS.sub(" ", text)
    text = " ".join(text.split())
    return text[:limit] or "unknown"


def build_notification(
    decision: VerdictDecision,
    tool_name: str,
    agent_name: str | None = None,
    confidence_score: float = 0.0,
) -> NotificationPayload:
    """Build an allowlisted banner payload; raw verdict reasoning is never included."""
    titles = {
        VerdictDecision.BLOCK: "Blackwall: Threat blocked",
        VerdictDecision.QUARANTINE: "Blackwall: Quarantine",
        VerdictDecision.ALLOW: "Blackwall: Tool allowed",
    }
    title = titles.get(decision, "Blackwall: Security event")
    score = float(confidence_score) if math.isfinite(confidence_score) else 0.0
    score = min(1.0, max(0.0, score))
    body = (
        f"Tool: {_sanitize(tool_name)} | "
        f"Agent (self-reported): {_sanitize(agent_name or 'unknown')} | "
        f"Risk: {score:.0%}"
    )
    return NotificationPayload(title=title, body=body)


def sanitize_label(value: object) -> str:
    """Public wrapper for the allowlisted tool/agent label sanitizer."""
    return _sanitize(value)


def select_new_events(
    events: list[dict[str, object]], last_id: str | None
) -> list[dict[str, object]]:
    """Return only events strictly after ``last_id`` (old IDs are never re-delivered)."""
    if last_id is None:
        return []
    ids = [event.get("id") for event in events]
    try:
        index = ids.index(last_id)
    except ValueError:
        return []
    return events[index + 1 :]

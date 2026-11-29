"""Sanitized notification payloads for native macOS banners (FR-11)."""

from __future__ import annotations

import math
import re
from dataclasses import dataclass

from blackwall.models import VerdictDecision

_ALLOWED_CHARS = re.compile(r"[^A-Za-z0-9 ._/-]+")
_ENV_TOKEN = re.compile(r"[A-Z][A-Z0-9_]{6,}")
_BEARER_TOKEN = re.compile(r"\b(sk|ghp|gho|AKIA)[A-Za-z0-9_-]{10,}\b", re.IGNORECASE)


@dataclass(frozen=True)
class NotificationPayload:
    title: str
    body: str


def _sanitize(value: object, limit: int = 48) -> str:
    text = str(value if value is not None else "")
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
        f"Agent: {_sanitize(agent_name or 'unknown')} | "
        f"Risk: {score:.0%}"
    )
    return NotificationPayload(title=title, body=body)

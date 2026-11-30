"""Property checks for notification sanitization and bounded IPC (TASK-F03)."""

from __future__ import annotations

import tempfile
from pathlib import Path

from hypothesis import given, settings
from hypothesis import strategies as st

from blackwall.models import VerdictDecision
from blackwall.tray import notifications
from blackwall.tray.bridge import TrayBridge


@settings(max_examples=40, deadline=None)
@given(
    raw=st.text(
        alphabet="abcXYZ0123 _-=()[]{}:%$@#", min_size=0, max_size=80
    ),
    score=st.floats(allow_nan=True, allow_infinity=True),
)
def test_notification_body_never_contains_credential_markers(
    raw: str, score: float
) -> None:
    secret = "BW_SYNTHETIC_MOCK_SECRET_0192"
    payload = notifications.build_notification(
        VerdictDecision.BLOCK,
        tool_name=f"{raw}{secret}",
        agent_name=secret,
        confidence_score=score,
    )
    rendered = f"{payload.title} {payload.body}"
    assert secret not in rendered
    assert len(rendered) < 200


@settings(max_examples=15, deadline=None)
@given(count=st.integers(min_value=0, max_value=80))
def test_event_log_is_bounded(count: int) -> None:
    from blackwall.models import ToolCallContext, Verdict

    with tempfile.TemporaryDirectory() as tmp:
        bridge = TrayBridge(home=Path(tmp))
        verdict = Verdict(decision=VerdictDecision.BLOCK, reasoning="", confidence_score=0.5)
        context = ToolCallContext(tool_name="tool", arguments={})
        for _ in range(count):
            bridge.publish_verdict(verdict, context)
        if count:
            assert len(bridge.events_path.read_text().splitlines()) <= 50

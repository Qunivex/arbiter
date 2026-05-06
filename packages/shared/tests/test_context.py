import uuid
from datetime import datetime, timezone

from arbiter_shared.context import DecisionContext


def test_decision_context_construction() -> None:
    tid = uuid.uuid4()
    ctx = DecisionContext(
        tenant_id=tid,
        agent_id="bot-1",
        action="send_email",
        params={"to": "x@y.com"},
        request_metadata={"trace_id": "abc"},
        timestamp=datetime.now(tz=timezone.utc),
    )
    assert ctx.tenant_id == tid
    assert ctx.action == "send_email"
    assert ctx.params["to"] == "x@y.com"

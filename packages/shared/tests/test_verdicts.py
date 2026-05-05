import uuid
from datetime import datetime, timezone

import pytest

from arbiter_shared.verdicts import Verdict, VerdictType


def test_verdict_type_values() -> None:
    assert VerdictType.ALLOW == "ALLOW"
    assert VerdictType.DENY == "DENY"
    assert VerdictType.TRANSFORM == "TRANSFORM"
    assert VerdictType.REQUIRE_APPROVAL == "REQUIRE_APPROVAL"
    assert VerdictType.SHADOW == "SHADOW"
    assert VerdictType.DEFER == "DEFER"


def test_verdict_construction() -> None:
    rid = uuid.uuid4()
    v = Verdict(
        type=VerdictType.ALLOW,
        reason="test",
        request_id=rid,
        policy_version="v1",
        latency_ms=5.0,
        issued_at=datetime.now(tz=timezone.utc),
    )
    assert v.type == VerdictType.ALLOW
    assert v.request_id == rid
    assert v.modules_invoked == []
    assert v.modules_degraded == {}
    assert v.transformed_params is None


def test_verdict_serializes_to_dict() -> None:
    v = Verdict(
        type=VerdictType.DENY,
        reason="blocked",
        request_id=uuid.uuid4(),
        policy_version="v2",
        latency_ms=2.1,
        issued_at=datetime.now(tz=timezone.utc),
    )
    d = v.model_dump()
    assert d["type"] == "DENY"
    assert d["reason"] == "blocked"


def test_verdict_with_transform_params() -> None:
    v = Verdict(
        type=VerdictType.TRANSFORM,
        reason="capped",
        request_id=uuid.uuid4(),
        policy_version="v1",
        latency_ms=3.0,
        transformed_params={"amount": 1000},
        issued_at=datetime.now(tz=timezone.utc),
    )
    assert v.transformed_params == {"amount": 1000}

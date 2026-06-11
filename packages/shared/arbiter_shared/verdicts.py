from __future__ import annotations

import uuid
from datetime import datetime
from enum import Enum
from typing import Any

from pydantic import BaseModel


class VerdictType(str, Enum):
    ALLOW = "ALLOW"
    DENY = "DENY"
    TRANSFORM = "TRANSFORM"
    REQUIRE_APPROVAL = "REQUIRE_APPROVAL"


class Verdict(BaseModel):
    type: VerdictType
    reason: str
    request_id: uuid.UUID
    policy_version: str
    transformed_params: dict[str, Any] | None = None
    approval_request_id: uuid.UUID | None = None
    latency_ms: float
    issued_at: datetime

from __future__ import annotations

import uuid
from datetime import datetime
from enum import Enum
from typing import Any, Optional

from pydantic import BaseModel, Field


class VerdictType(str, Enum):
    ALLOW = "ALLOW"
    DENY = "DENY"
    TRANSFORM = "TRANSFORM"
    REQUIRE_APPROVAL = "REQUIRE_APPROVAL"
    SHADOW = "SHADOW"
    DEFER = "DEFER"


class Verdict(BaseModel):
    type: VerdictType
    reason: str
    request_id: uuid.UUID
    policy_version: str
    transformed_params: Optional[dict[str, Any]] = None
    approval_request_id: Optional[uuid.UUID] = None
    shadow_would_be: Optional[VerdictType] = None
    latency_ms: float
    modules_invoked: list[str] = Field(default_factory=list)
    modules_degraded: dict[str, str] = Field(default_factory=dict)
    issued_at: datetime

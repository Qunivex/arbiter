from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from pydantic import BaseModel


class DecisionContext(BaseModel):
    tenant_id: uuid.UUID
    agent_id: str
    action: str
    params: dict[str, Any]
    request_metadata: dict[str, Any]
    timestamp: datetime

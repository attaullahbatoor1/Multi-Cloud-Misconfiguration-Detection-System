from typing import Optional
from pydantic import BaseModel


class AuditLogResponse(BaseModel):
    """Response model for a single audit log entry."""
    action: str
    scan_id: Optional[str] = None
    timestamp: str
    user_id: str
    details: Optional[dict] = None


class AuditLogListResponse(BaseModel):
    logs: list[AuditLogResponse]
    total: int
    skip: int
    limit: int

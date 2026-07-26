from datetime import datetime, timezone
from enum import Enum
from typing import Optional
from pydantic import BaseModel, Field
from .finding import CloudProvider, ServiceCategory


class ScanStatus(str, Enum):
    PENDING   = "PENDING"
    RUNNING   = "RUNNING"
    COMPLETED = "COMPLETED"
    PARTIAL   = "PARTIAL"
    FAILED    = "FAILED"


class ScanConfig(BaseModel):
    """
    Defines the scope of a scan session.
    Stored alongside ScanSession so scans are fully reproducible.
    """
    target_providers:   list[CloudProvider]   = Field(..., description="Which clouds to scan")
    categories:         list[ServiceCategory] = Field(..., description="Service categories to check")
    regions:            list[str]             = Field(default=["us-east-1"], description="AWS regions or Azure locations")
    severity_threshold: Optional[str]         = Field(default="LOW", description="Minimum severity to store findings")
    account_id:         Optional[str]         = Field(default=None, description="AWS account ID for credential lookup")
    azure_account_id:   Optional[str]         = Field(default=None, description="Azure account ID for credential lookup")  # ← NEW


class ScanSummary(BaseModel):
    """Aggregated counts populated after a scan completes."""
    total_findings:    int = 0
    critical_count:    int = 0
    high_count:        int = 0
    medium_count:      int = 0
    low_count:         int = 0
    info_count:        int = 0
    resources_scanned: int = 0


class ScanSession(BaseModel):
    """
    Represents one complete scan execution — the top-level record
    that findings reference via scan_id.
    """
    scan_id:      Optional[str]      = Field(default=None, description="MongoDB ObjectId as string")
    config:       ScanConfig         = Field(..., description="Scope configuration used for this scan")
    status:       ScanStatus         = Field(default=ScanStatus.PENDING)
    started_at:   datetime           = Field(default_factory=lambda: datetime.now(timezone.utc))
    ended_at:     Optional[datetime] = Field(default=None)
    summary:      ScanSummary        = Field(default_factory=ScanSummary)
    error_log:    list[str]          = Field(default=[], description="Non-fatal errors during the scan")
    initiated_by: Optional[str]      = Field(default="system", description="User ID who triggered the scan")

    class Config:
        use_enum_values = True


class ScanSessionResponse(ScanSession):
    """Response model with id field for API responses."""
    id: Optional[str] = Field(default=None, alias="_id")

from datetime import datetime, timezone
from enum import Enum
from typing import Optional
from pydantic import BaseModel, Field
from bson import ObjectId


class SeverityLevel(str, Enum):
    """Unified severity levels aligned with CIS Benchmark risk ratings."""
    CRITICAL = "CRITICAL"
    HIGH     = "HIGH"
    MEDIUM   = "MEDIUM"
    LOW      = "LOW"
    INFO     = "INFO"


class FindingStatus(str, Enum):
    """Lifecycle status of a finding — tracks remediation workflow."""
    OPEN         = "OPEN"
    ACKNOWLEDGED = "ACK"
    RESOLVED     = "RESOLVED"
    SUPPRESSED   = "SUPPRESSED"


class ServiceCategory(str, Enum):
    """Maps to the five detection categories from the FYP scope."""
    STORAGE    = "STORAGE"
    COMPUTE    = "COMPUTE"
    IAM        = "IAM"
    NETWORKING = "NETWORKING"
    DATABASE   = "DATABASE"


class CloudProvider(str, Enum):
    AWS   = "AWS"
    AZURE = "AZURE"


# ── Core Unified Schema ─────────────────────────────────────────────

class NormalizedFinding(BaseModel):
    """
    The unified data contract for all detected misconfigurations,
    regardless of originating cloud provider.
    Aligned with the normalization layer defined in FYP Chapter 3 (Class Diagram).
    """
    # Identity
    finding_id:   Optional[str]  = Field(default=None, description="MongoDB ObjectId as string")
    scan_id:      str            = Field(..., description="Parent ScanSession ID")

    # Provider metadata
    provider:     CloudProvider  = Field(..., description="AWS or AZURE")
    account_id:   str            = Field(..., description="AWS Account ID or Azure Subscription ID")
    region:       Optional[str]  = Field(default=None, description="Region/location of the resource")

    # Resource info
    resource_id:  str            = Field(..., description="Provider-specific resource identifier (ARN, Azure Resource ID)")
    resource_name: Optional[str] = Field(default=None)
    category:     ServiceCategory = Field(..., description="Storage | Compute | IAM | Networking | Database")

    # Finding details
    issue:        str            = Field(..., description="Short human-readable description of the misconfiguration")
    description:  str            = Field(..., description="Detailed explanation of the security risk")
    evidence:     Optional[str]  = Field(default=None, description="Raw API response snippet that triggered this finding")
    severity:     SeverityLevel  = Field(..., description="CRITICAL | HIGH | MEDIUM | LOW | INFO")

    # Benchmark mapping (CIS / OWASP)
    rule_id:      Optional[str]  = Field(default=None, description="Detection rule identifier")
    control_id:   Optional[str]  = Field(default=None, description="e.g. CIS AWS 2.1.5 or OWASP-C6")
    control_name: Optional[str]  = Field(default=None)

    # Remediation
    remediation:  str            = Field(..., description="Actionable fix recommendation")

    # Workflow
    status:       FindingStatus  = Field(default=FindingStatus.OPEN)
    detected_at:  datetime       = Field(default_factory=lambda: datetime.now(timezone.utc))
    resolved_at:  Optional[datetime] = Field(default=None)

    class Config:
        use_enum_values = True
        json_encoders = {ObjectId: str}


class NormalizedFindingInDB(NormalizedFinding):
    """Extends NormalizedFinding with the MongoDB _id field for DB reads."""
    id: Optional[str] = Field(default=None, alias="_id")

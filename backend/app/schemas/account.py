from datetime import datetime
from enum import Enum
from typing import Optional
from pydantic import BaseModel, Field


class CloudProviderEnum(str, Enum):
    AWS = "AWS"
    AZURE = "AZURE"


class AccountStatus(str, Enum):
    PENDING = "PENDING"
    VALIDATED = "VALIDATED"
    INVALID = "INVALID"


class AccountCreate(BaseModel):
    """Input model for creating a cloud account."""
    account_name: str = Field(..., min_length=1, max_length=100)
    provider: CloudProviderEnum
    region: str = Field(default="us-east-1", max_length=50)
    # AWS credentials (required when provider=AWS)
    access_key_id: Optional[str] = None
    secret_access_key: Optional[str] = None
    # Optional root credentials for IAM root remediations (AWS only)
    root_access_key_id: Optional[str] = None
    root_secret_access_key: Optional[str] = None
    # Azure credentials (required when provider=AZURE)
    tenant_id: Optional[str] = None
    client_id: Optional[str] = None
    client_secret: Optional[str] = None
    subscription_id: Optional[str] = None
    remediation_bootstrap_object_id: Optional[str] = Field(
        default=None,
        description="Optional Azure user Object ID used as temporary admin during IAM remediation",
    )


class AccountResponse(BaseModel):
    """Response model for a cloud account (credentials excluded)."""
    account_id: str
    account_name: str
    provider: str
    region: str
    status: str
    created_at: str
    aws_credential_type: Optional[str] = None
    root_remediation_status: Optional[str] = None


class AccountListResponse(BaseModel):
    accounts: list[AccountResponse]
    total: int

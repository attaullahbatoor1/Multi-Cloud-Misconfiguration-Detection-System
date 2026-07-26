"""
Shared pytest fixtures for the Multi-Cloud MDS backend test suite.

Sets required environment variables BEFORE any app module is imported,
then provides reusable fixtures for the async FastAPI test client,
mock database, and common test data.
"""

import os
import pytest

# ── Set environment variables before any app import ────────────────
os.environ.setdefault("APP_SECRET_KEY", "test-secret-key-minimum-16chars!")
os.environ.setdefault("CREDENTIALS_ENCRYPTION_KEY", "01234567890123456789012345678901")  # 32 chars
os.environ.setdefault("JWT_SECRET_KEY", "test-jwt-secret-key-minimum-16!")
os.environ.setdefault("ADMIN_PASSWORD", "test-admin-password-123")
os.environ.setdefault("MONGODB_URI", "mongodb://localhost:27017")
os.environ.setdefault("MONGODB_DB_NAME", "multi_cloud_mds_test")
os.environ.setdefault("APP_ENV", "testing")

from httpx import AsyncClient, ASGITransport
from bson import ObjectId
from app.main import app
from app.database import get_db
from app.auth.dependencies import get_current_user
import app.database as _db_module


TEST_USER_ID = ObjectId("507f1f77bcf86cd799439011")


@pytest.fixture
def test_user():
    """A verified test user used to override auth dependencies."""
    return {
        "_id": TEST_USER_ID,
        "email": "test@example.com",
        "full_name": "Test User",
        "is_verified": True,
        "role": "user",
    }


@pytest.fixture
async def client(test_user):
    """HTTP client with authenticated user dependency override."""
    async def override_get_current_user():
        return test_user

    app.dependency_overrides[get_current_user] = override_get_current_user
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as c:
        yield c
    app.dependency_overrides.clear()


@pytest.fixture(autouse=True)
def _reset_motor_client():
    """Reset the Motor singleton before each test so it binds to the current loop."""
    _db_module._client = None
    yield
    _db_module._client = None


@pytest.fixture
async def anon_client():
    """Unauthenticated HTTP client for auth-guard tests."""
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as c:
        yield c


@pytest.fixture
def sample_scan_config():
    """Minimal valid ScanConfig payload."""
    return {
        "target_providers": ["AWS"],
        "categories": ["STORAGE"],
        "regions": ["us-east-1"],
        "severity_threshold": "LOW",
    }


@pytest.fixture
def sample_raw_finding():
    """A raw finding dict as produced by detection rules."""
    return {
        "provider": "AWS",
        "resource_id": "arn:aws:s3:::test-bucket",
        "resource_name": "test-bucket",
        "category": "STORAGE",
        "issues": ["Public Access Block settings are disabled"],
        "evidence": "PublicAccessBlockConfiguration: not set",
        "rule_id": "AWS-S3-001",
        "control_id": "CIS-AWS-2.1.5",
        "control_name": "Ensure S3 buckets are not publicly accessible",
        "severity": "HIGH",
        "remediation": "Enable all four S3 Block Public Access settings.",
        "region": "us-east-1",
    }

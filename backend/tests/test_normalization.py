"""Tests for the normalization layer."""

from app.normalization.normalizer import normalize_finding, normalize_findings
from app.schemas.finding import (
    SeverityLevel,
    FindingStatus,
    ServiceCategory,
    CloudProvider,
)


class TestNormalizeFinding:
    def test_basic_aws_finding(self, sample_raw_finding):
        result = normalize_finding(sample_raw_finding, scan_id="scan-1", account_id="acc-1")

        assert result.scan_id == "scan-1"
        assert result.account_id == "acc-1"
        assert result.provider == CloudProvider.AWS
        assert result.resource_id == "arn:aws:s3:::test-bucket"
        assert result.resource_name == "test-bucket"
        assert result.category == ServiceCategory.STORAGE
        assert result.severity == SeverityLevel.HIGH
        assert result.status == FindingStatus.OPEN
        assert result.control_id == "CIS-AWS-2.1.5"
        assert result.rule_id == "AWS-S3-001"
        assert result.remediation.startswith("Enable all four")
        assert result.finding_id is not None
        assert result.detected_at is not None

    def test_issues_joined(self):
        raw = {
            "provider": "AWS",
            "resource_id": "arn:aws:s3:::bucket",
            "category": "STORAGE",
            "issues": ["Issue A", "Issue B"],
            "severity": "MEDIUM",
            "remediation": "Fix it.",
        }
        result = normalize_finding(raw, "scan-1", "acc-1")
        assert result.issue == "Issue A; Issue B"

    def test_missing_issues_defaults(self):
        raw = {
            "provider": "AZURE",
            "resource_id": "/subscriptions/x/storage/y",
            "category": "STORAGE",
            "severity": "LOW",
            "remediation": "Fix it.",
        }
        result = normalize_finding(raw, "scan-1", "acc-1")
        assert "Unspecified" in result.issue

    def test_unknown_severity_defaults_to_medium(self):
        raw = {
            "provider": "AWS",
            "resource_id": "arn:aws:s3:::bucket",
            "category": "STORAGE",
            "severity": "UNKNOWN_LEVEL",
            "remediation": "Fix it.",
        }
        result = normalize_finding(raw, "scan-1", "acc-1")
        assert result.severity == SeverityLevel.MEDIUM

    def test_unknown_category_defaults_to_storage(self):
        raw = {
            "provider": "AWS",
            "resource_id": "arn:aws:s3:::bucket",
            "category": "NONEXISTENT",
            "severity": "HIGH",
            "remediation": "Fix it.",
        }
        result = normalize_finding(raw, "scan-1", "acc-1")
        assert result.category == ServiceCategory.STORAGE

    def test_azure_provider(self):
        raw = {
            "provider": "AZURE",
            "resource_id": "/subscriptions/x/storage/y",
            "resource_name": "mystorage",
            "category": "STORAGE",
            "severity": "HIGH",
            "remediation": "Disable public blob access.",
            "region": "eastus",
        }
        result = normalize_finding(raw, "scan-1", "acc-1")
        assert result.provider == CloudProvider.AZURE
        assert result.region == "eastus"

    def test_optional_fields(self):
        raw = {
            "provider": "AWS",
            "resource_id": "arn:aws:s3:::bucket",
            "category": "STORAGE",
            "severity": "LOW",
            "remediation": "Fix.",
            "evidence": "some evidence",
            "description": "custom description",
            "control_id": "CIS-1.1",
            "control_name": "Test Control",
        }
        result = normalize_finding(raw, "scan-1", "acc-1")
        assert result.evidence == "some evidence"
        assert result.description == "custom description"
        assert result.control_id == "CIS-1.1"
        assert result.control_name == "Test Control"


class TestNormalizeFindings:
    def test_batch_normalize(self, sample_raw_finding):
        results = normalize_findings([sample_raw_finding, sample_raw_finding], "scan-1", "acc-1")
        assert len(results) == 2
        # Each finding should have a unique ID
        assert results[0].finding_id != results[1].finding_id

    def test_empty_list(self):
        assert normalize_findings([], "scan-1", "acc-1") == []

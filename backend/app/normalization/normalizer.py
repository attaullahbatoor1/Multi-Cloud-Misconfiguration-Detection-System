"""
Normalization Layer
===================
Converts raw, provider-specific finding dicts (from aws_connector.py /
azure_connector.py) into NormalizedFinding Pydantic objects.

This is the key component that enables unified, cross-cloud reporting.
"""

import uuid
from datetime import datetime, timezone
from app.schemas.finding import (
    NormalizedFinding,
    SeverityLevel,
    FindingStatus,
    ServiceCategory,
    CloudProvider,
)


_SEVERITY_MAP = {
    "CRITICAL": SeverityLevel.CRITICAL,
    "HIGH":     SeverityLevel.HIGH,
    "MEDIUM":   SeverityLevel.MEDIUM,
    "LOW":      SeverityLevel.LOW,
    "INFO":     SeverityLevel.INFO,
}

_CATEGORY_MAP = {
    "STORAGE":    ServiceCategory.STORAGE,
    "COMPUTE":    ServiceCategory.COMPUTE,
    "IAM":        ServiceCategory.IAM,
    "NETWORKING": ServiceCategory.NETWORKING,
    "DATABASE":   ServiceCategory.DATABASE,
}


def normalize_finding(raw: dict, scan_id: str, account_id: str) -> NormalizedFinding:
    """
    Maps a raw provider finding dict → NormalizedFinding.

    Expected raw dict keys (produced by connectors):
        provider, resource_id, resource_name, category, issues (list[str]),
        evidence, rule_id, control_id, control_name, severity, remediation,
        region (optional)
    """
    issue_summary = "; ".join(raw.get("issues", ["Unspecified misconfiguration"]))

    return NormalizedFinding(
        finding_id   = str(uuid.uuid4()),
        scan_id      = scan_id,
        provider     = CloudProvider(raw["provider"]),
        account_id   = account_id,
        region       = raw.get("region"),
        resource_id  = raw["resource_id"],
        resource_name= raw.get("resource_name"),
        category     = _CATEGORY_MAP.get(raw.get("category", ""), ServiceCategory.STORAGE),
        issue        = issue_summary,
        description  = raw.get("description", issue_summary),
        evidence     = raw.get("evidence"),
        severity     = _SEVERITY_MAP.get(raw.get("severity", "MEDIUM"), SeverityLevel.MEDIUM),
        rule_id      = raw.get("rule_id"),
        control_id   = raw.get("control_id"),
        control_name = raw.get("control_name"),
        remediation  = raw.get("remediation", "Refer to provider security documentation."),
        status       = FindingStatus.OPEN,
        detected_at  = datetime.now(timezone.utc),
    )


def normalize_findings(raw_list: list[dict], scan_id: str, account_id: str) -> list[NormalizedFinding]:
    """Batch normalize a list of raw findings from one connector call."""
    return [normalize_finding(raw, scan_id, account_id) for raw in raw_list]

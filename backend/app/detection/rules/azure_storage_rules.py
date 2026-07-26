"""Azure Storage Account detection rules."""
from app.detection.engine import register_rule


def _storage_finding(res: dict, **overrides) -> dict:
    """Build a raw finding dict with shared storage-account fields."""
    base = {
        "provider":      "AZURE",
        "resource_id":   res["id"],
        "resource_name": res["name"],
        "category":      "STORAGE",
        "service":       "StorageAccount",
        "region":        res.get("location", ""),
    }
    base.update(overrides)
    return base


@register_rule(
    rule_id="AZ-STOR-001",
    provider="AZURE",
    category="STORAGE",
    name="Storage account public access and TLS check",
)
def check_storage_public_access(resources: list[dict]) -> list[dict]:
    """
    Expects resources produced by AzureConnector.fetch_storage_accounts().
    Each resource dict has: id, name, location, allow_blob_public_access,
    enable_https_traffic_only, minimum_tls_version.
    """
    findings: list[dict] = []
    for res in resources:
        issues: list[str] = []
        evidence_parts: list[str] = []

        if res.get("allow_blob_public_access"):
            issues.append("Public blob access is enabled")
            evidence_parts.append("allowBlobPublicAccess: true")

        if not res.get("enable_https_traffic_only", True):
            issues.append("HTTPS-only traffic is not enforced")
            evidence_parts.append("enableHttpsTrafficOnly: false")

        tls = str(res.get("minimum_tls_version", ""))
        if tls not in ("TLS1_2", "TLS1_3"):
            issues.append(f"Weak TLS version: {tls}")
            evidence_parts.append(f"minimumTlsVersion: {tls}")

        if issues:
            findings.append(_storage_finding(
                res,
                issues=issues,
                evidence=" | ".join(evidence_parts),
                rule_id="AZ-STOR-001",
                control_id="CIS-AZURE-3.5",
                control_name="Ensure storage account public access is disallowed",
                severity="HIGH",
                remediation="Set allowBlobPublicAccess=false and enableHttpsTrafficOnly=true.",
            ))
    return findings


@register_rule(
    rule_id="AZ-STOR-002",
    provider="AZURE",
    category="STORAGE",
    name="Storage account blob soft delete disabled",
)
def check_storage_soft_delete(resources: list[dict]) -> list[dict]:
    """Flags storage accounts without blob soft delete (delete retention) enabled."""
    findings: list[dict] = []
    for res in resources:
        enabled = res.get("blob_delete_retention_enabled")
        if enabled is None or enabled is True:
            continue
        findings.append(_storage_finding(
            res,
            issues=["Blob soft delete (delete retention) is disabled"],
            evidence="deleteRetentionPolicy.enabled: false",
            rule_id="AZ-STOR-002",
            control_id="CIS-AZURE-3.11",
            control_name="Ensure blob soft delete is enabled",
            severity="LOW",
            remediation="Enable blob service soft delete with an appropriate retention period.",
        ))
    return findings


@register_rule(
    rule_id="AZ-STOR-003",
    provider="AZURE",
    category="STORAGE",
    name="Storage account blob versioning disabled",
)
def check_storage_versioning(resources: list[dict]) -> list[dict]:
    """Flags storage accounts without blob versioning enabled."""
    findings: list[dict] = []
    for res in resources:
        enabled = res.get("blob_versioning_enabled")
        if enabled is None or enabled is True:
            continue
        findings.append(_storage_finding(
            res,
            issues=["Blob versioning is disabled"],
            evidence="isVersioningEnabled: false",
            rule_id="AZ-STOR-003",
            control_id="CIS-AZURE-3.10",
            control_name="Ensure blob versioning is enabled",
            severity="LOW",
            remediation="Enable blob versioning on the storage account blob service.",
        ))
    return findings


@register_rule(
    rule_id="AZ-STOR-004",
    provider="AZURE",
    category="STORAGE",
    name="Storage account network firewall allows all networks",
)
def check_storage_network_firewall(resources: list[dict]) -> list[dict]:
    """Flags storage accounts whose default network rule allows all networks."""
    findings: list[dict] = []
    for res in resources:
        default_action = str(res.get("network_default_action", "")).lower()
        if default_action != "allow":
            continue
        findings.append(_storage_finding(
            res,
            issues=["Storage account firewall default action allows all networks"],
            evidence=f"networkRuleSet.defaultAction: {res.get('network_default_action', 'Allow')}",
            rule_id="AZ-STOR-004",
            control_id="CIS-AZURE-3.8",
            control_name="Ensure default network access rule for storage accounts is set to Deny",
            severity="HIGH",
            remediation=(
                "Set networkRuleSet.defaultAction to Deny and add explicit virtual network or IP rules."
            ),
        ))
    return findings

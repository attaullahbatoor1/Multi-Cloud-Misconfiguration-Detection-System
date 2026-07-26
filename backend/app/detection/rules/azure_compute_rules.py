"""Azure Compute detection rules."""
from app.detection.engine import register_rule


@register_rule(
    rule_id="AZ-COMP-001",
    provider="AZURE",
    category="COMPUTE",
    name="Managed disk network access allows all networks",
)
def check_managed_disk_network_access(resources: list[dict]) -> list[dict]:
    """
    Expects resources produced by AzureConnector.fetch_managed_disks().
    Flags disks with networkAccessPolicy set to AllowAll.
    """
    findings: list[dict] = []
    for disk in resources:
        policy = str(disk.get("network_access_policy", ""))
        if policy != "AllowAll":
            continue
        findings.append({
            "provider":      "AZURE",
            "resource_id":   disk["id"],
            "resource_name": disk["name"],
            "category":      "COMPUTE",
            "service":       "ManagedDisk",
            "region":        disk.get("location", ""),
            "issues":        ["Managed disk network access policy allows all networks"],
            "evidence":      f"networkAccessPolicy: {policy}",
            "rule_id":       "AZ-COMP-001",
            "control_id":    "CIS-AZURE-7.1",
            "control_name":  "Ensure managed disks use restricted network access",
            "severity":      "HIGH",
            "remediation":   "Set networkAccessPolicy to DenyAll or AllowPrivate on the managed disk.",
        })
    return findings

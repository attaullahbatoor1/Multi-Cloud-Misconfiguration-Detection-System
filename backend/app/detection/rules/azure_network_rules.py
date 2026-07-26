"""Azure Network Security Group detection rules."""
from app.detection.engine import register_rule

DANGEROUS_PORTS = {
    "22":   "SSH",
    "3389": "RDP",
    "1433": "MSSQL",
    "3306": "MySQL",
    "5432": "PostgreSQL",
}


@register_rule(
    rule_id="AZ-NSG-001",
    provider="AZURE",
    category="NETWORKING",
    name="NSG rules allow unrestricted inbound access to admin ports",
)
def check_nsg_open_ports(resources: list[dict]) -> list[dict]:
    """
    Expects resources produced by AzureConnector.fetch_nsgs().
    Each resource dict has: id, name, location, security_rules (list of dicts).
    """
    findings: list[dict] = []
    OPEN_SOURCES = {"*", "Internet", "0.0.0.0/0", "Any"}

    for res in resources:
        issues: list[str] = []
        evidence_parts: list[str] = []

        for rule in res.get("security_rules", []):
            if rule.get("direction") != "Inbound":
                continue
            if rule.get("access") != "Allow":
                continue
            src = rule.get("source_address_prefix", "")
            if src not in OPEN_SOURCES:
                continue

            port = rule.get("destination_port_range", "")
            for p, svc in DANGEROUS_PORTS.items():
                if port == p or port == "*":
                    issues.append(
                        f"Port {p} ({svc}) open to internet via rule '{rule.get('name', '?')}'"
                    )
                    evidence_parts.append(
                        f"Rule:{rule.get('name', '?')} allows {p}/{svc} from {src}"
                    )

        if issues:
            findings.append({
                "provider":     "AZURE",
                "resource_id":  res["id"],
                "resource_name": res["name"],
                "category":     "NETWORKING",
                "service":      "NSG",
                "region":       res.get("location", ""),
                "issues":       issues,
                "evidence":     " | ".join(evidence_parts),
                "rule_id":      "AZ-NSG-001",
                "control_id":   "CIS-AZURE-6.2",
                "control_name": "Ensure RDP/SSH access is restricted from internet",
                "severity":     "HIGH",
                "remediation":  "Remove wildcard inbound rules for admin ports from NSG.",
            })
    return findings

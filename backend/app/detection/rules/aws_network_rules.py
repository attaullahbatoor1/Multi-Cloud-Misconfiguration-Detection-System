"""AWS EC2 Security Group detection rules."""
from app.detection.engine import register_rule

DANGEROUS_PORTS = {
    22:    "SSH",
    3389:  "RDP",
    3306:  "MySQL",
    5432:  "PostgreSQL",
    27017: "MongoDB",
}


@register_rule(
    rule_id="AWS-SG-001",
    provider="AWS",
    category="NETWORKING",
    name="Security groups with unrestricted inbound access to admin ports",
)
def check_security_groups_open_ports(resources: list[dict]) -> list[dict]:
    """
    Expects resources produced by AWSConnector.fetch_security_groups().
    Each resource dict has: group_id, group_name, ip_permissions, region.
    """
    findings: list[dict] = []

    for res in resources:
        sg_id   = res["group_id"]
        sg_name = res.get("group_name", sg_id)
        issues:  list[str] = []
        evidence_parts: list[str] = []

        for rule in res.get("ip_permissions", []):
            from_port = rule.get("FromPort", 0)
            to_port   = rule.get("ToPort", 65535)

            for cidr in rule.get("IpRanges", []):
                if cidr.get("CidrIp") == "0.0.0.0/0":
                    for port, service in DANGEROUS_PORTS.items():
                        if from_port <= port <= to_port:
                            issues.append(f"Port {port} ({service}) open to 0.0.0.0/0")
                            evidence_parts.append(
                                f"SecurityGroup {sg_name}: inbound {port}/{service} from 0.0.0.0/0"
                            )

        if issues:
            findings.append({
                "provider":     "AWS",
                "resource_id":  f"arn:aws:ec2:{res.get('region', 'us-east-1')}::security-group/{sg_id}",
                "resource_name": sg_name,
                "category":     "NETWORKING",
                "service":      "EC2",
                "region":       res.get("region", "us-east-1"),
                "issues":       issues,
                "evidence":     " | ".join(evidence_parts),
                "rule_id":      "AWS-SG-001",
                "control_id":   "CIS-AWS-5.2",
                "control_name": "Ensure no security groups allow unrestricted access to remote ports",
                "severity":     "HIGH",
                "remediation":  (
                    "Restrict inbound rules on port 22 and 3389 to known IP ranges only. "
                    "Never use 0.0.0.0/0 for administrative ports."
                ),
            })
    return findings

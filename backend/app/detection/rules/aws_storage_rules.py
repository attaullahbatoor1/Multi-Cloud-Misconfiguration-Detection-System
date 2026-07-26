"""AWS S3 storage detection rules."""
from app.detection.engine import register_rule


@register_rule(
    rule_id="AWS-S3-001",
    provider="AWS",
    category="STORAGE",
    name="S3 bucket public access and ACL check",
)
def check_s3_public_access(resources: list[dict]) -> list[dict]:
    """
    Expects resources produced by AWSConnector.fetch_s3_buckets().
    Each resource dict has: bucket_name, public_access_block, acl_grants, region.
    """
    findings: list[dict] = []
    PUBLIC_GRANTEES = {
        "http://acs.amazonaws.com/groups/global/AllUsers",
        "http://acs.amazonaws.com/groups/global/AuthenticatedUsers",
    }

    for res in resources:
        issues: list[str] = []
        evidence_parts: list[str] = []

        # Check Public Access Block
        pab = res.get("public_access_block")
        if pab is None:
            issues.append("No Public Access Block configuration found")
            evidence_parts.append("PublicAccessBlockConfiguration: not set")
        elif isinstance(pab, dict):
            disabled = [
                k for k, expected in {
                    "BlockPublicAcls": True,
                    "IgnorePublicAcls": True,
                    "BlockPublicPolicy": True,
                    "RestrictPublicBuckets": True,
                }.items()
                if not pab.get(k, False) == expected
            ]
            if disabled:
                issues.append("Public Access Block settings are disabled")
                evidence_parts.append(f"PublicAccessBlockConfiguration: {pab}")

        # Check ACL grants
        for grant in res.get("acl_grants", []):
            uri = grant.get("Grantee", {}).get("URI", "")
            if uri in PUBLIC_GRANTEES:
                perm = grant.get("Permission", "UNKNOWN")
                issues.append(f"ACL grants {perm} to {uri.split('/')[-1]}")
                evidence_parts.append(f"Grant: {grant}")

        if issues:
            findings.append({
                "provider":     "AWS",
                "resource_id":  f"arn:aws:s3:::{res['bucket_name']}",
                "resource_name": res["bucket_name"],
                "category":     "STORAGE",
                "service":      "S3",
                "region":       res.get("region", "us-east-1"),
                "issues":       issues,
                "evidence":     " | ".join(evidence_parts),
                "rule_id":      "AWS-S3-001",
                "control_id":   "CIS-AWS-2.1.5",
                "control_name": "Ensure S3 buckets are not publicly accessible",
                "severity":     "HIGH",
                "remediation":  (
                    "Enable all four S3 Block Public Access settings. "
                    "Review bucket ACL and remove grants to AllUsers/AuthenticatedUsers."
                ),
            })
    return findings

"""AWS IAM detection rules."""
from app.detection.engine import register_rule


@register_rule(
    rule_id="AWS-IAM-001",
    provider="AWS",
    category="IAM",
    name="Root account has active access keys",
)
def check_root_access_keys(resources: list[dict]) -> list[dict]:
    """
    Expects resources produced by AWSConnector.fetch_iam_summary().
    Single-element list with: root_access_keys_present, account_mfa_enabled.
    """
    findings: list[dict] = []
    for res in resources:
        if res.get("resource_type") not in (None, "account_summary"):
            continue
        if res.get("root_access_keys_present", 0) > 0:
            findings.append({
                "provider":     "AWS",
                "resource_id":  "arn:aws:iam::root",
                "resource_name": "Root Account",
                "category":     "IAM",
                "service":      "IAM",
                "region":       "global",
                "issues":       ["Root account has active access keys"],
                "evidence":     f"AccountAccessKeysPresent: {res['root_access_keys_present']}",
                "rule_id":      "AWS-IAM-001",
                "control_id":   "CIS-AWS-1.4",
                "control_name": "Ensure no root account access key exists",
                "severity":     "CRITICAL",
                "remediation":  "Delete all root account access keys immediately.",
            })
    return findings


@register_rule(
    rule_id="AWS-IAM-002",
    provider="AWS",
    category="IAM",
    name="Root account MFA not enabled",
)
def check_root_mfa(resources: list[dict]) -> list[dict]:
    """
    Expects resources produced by AWSConnector.fetch_iam_summary().
    Single-element list with: root_access_keys_present, account_mfa_enabled.
    """
    findings: list[dict] = []
    for res in resources:
        if res.get("resource_type") not in (None, "account_summary"):
            continue
        if res.get("account_mfa_enabled", 0) == 0:
            findings.append({
                "provider":     "AWS",
                "resource_id":  "arn:aws:iam::root",
                "resource_name": "Root Account MFA",
                "category":     "IAM",
                "service":      "IAM",
                "region":       "global",
                "issues":       ["MFA is not enabled on root account"],
                "evidence":     f"AccountMFAEnabled: {res.get('account_mfa_enabled', 0)}",
                "rule_id":      "AWS-IAM-002",
                "control_id":   "CIS-AWS-1.5",
                "control_name": "Ensure MFA is enabled for the root account",
                "severity":     "CRITICAL",
                "remediation":  "Enable MFA on root account via AWS Console → Security Credentials.",
            })
    return findings


@register_rule(
    rule_id="AWS-IAM-003",
    provider="AWS",
    category="IAM",
    name="IAM user console access without MFA",
)
def check_iam_user_mfa(resources: list[dict]) -> list[dict]:
    """Flag IAM users that can sign in to the console but do not have MFA enabled."""
    findings: list[dict] = []
    for res in resources:
        if res.get("resource_type") != "iam_user":
            continue
        if (res.get("console_access_enabled") or res.get("has_active_access_keys")) and not res.get("mfa_enabled"):
            username = res["user_name"]
            access_mode = (
                "console access"
                if res.get("console_access_enabled")
                else "active access keys"
            )
            findings.append({
                "provider":      "AWS",
                "resource_id":   res["user_arn"],
                "resource_name": username,
                "category":      "IAM",
                "service":       "IAM",
                "region":        "global",
                "issues":        [f"IAM user '{username}' has {access_mode} without MFA"],
                "evidence":      (
                    f"ConsoleAccess: {'enabled' if res.get('console_access_enabled') else 'disabled'}; "
                    f"ActiveAccessKeys: {'yes' if res.get('has_active_access_keys') else 'no'}; "
                    f"MFADevices: 0"
                ),
                "rule_id":       "AWS-IAM-003",
                "control_id":    "CIS-AWS-1.10",
                "control_name":  "Ensure MFA is enabled for IAM users with console access or active keys",
                "severity":      "HIGH",
                "remediation":   f"Enable MFA for IAM user '{username}' in AWS Console → IAM → Users → Security credentials.",
            })
    return findings


@register_rule(
    rule_id="AWS-IAM-004",
    provider="AWS",
    category="IAM",
    name="IAM user has AdministratorAccess policy",
)
def check_iam_user_administrator_access(resources: list[dict]) -> list[dict]:
    """Flag IAM users directly or indirectly granted AdministratorAccess."""
    findings: list[dict] = []
    for res in resources:
        if res.get("resource_type") != "iam_user":
            continue
        if res.get("has_administrator_access"):
            username = res["user_name"]
            policies = ", ".join(res.get("attached_policies", [])) or "AdministratorAccess"
            findings.append({
                "provider":      "AWS",
                "resource_id":   res["user_arn"],
                "resource_name": username,
                "category":      "IAM",
                "service":       "IAM",
                "region":        "global",
                "issues":        [f"IAM user '{username}' has overly permissive AdministratorAccess"],
                "evidence":      f"Attached policies: {policies}",
                "rule_id":       "AWS-IAM-004",
                "control_id":    "CIS-AWS-1.16",
                "control_name":  "Ensure IAM policies that allow full administrative privileges are not attached",
                "severity":      "CRITICAL",
                "remediation":   f"Remove AdministratorAccess from IAM user '{username}' and grant least-privilege permissions.",
            })
    return findings

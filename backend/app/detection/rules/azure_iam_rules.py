"""Azure IAM / RBAC detection rules."""
from app.detection.engine import register_rule

OWNER_ROLE_GUID = "8e3af657-a8ff-443c-a75c-2fe8c4bcb635"
CONTRIBUTOR_ROLE_GUID = "b24988ac-6180-42a0-ab88-73f9165942b4"


def _is_subscription_scope(scope: str, subscription_id: str) -> bool:
    expected = f"/subscriptions/{subscription_id}".lower()
    return scope.rstrip("/").lower() == expected


@register_rule(
    rule_id="AZ-IAM-001",
    provider="AZURE",
    category="IAM",
    name="Subscription-scoped Owner role assignment",
)
def check_subscription_owner_assignments(resources: list[dict]) -> list[dict]:
    """
    Expects resources produced by AzureConnector.fetch_role_assignments().
    Flags Owner role assignments scoped to the full subscription.
    """
    findings: list[dict] = []
    for res in resources:
        if res.get("role_name") != "Owner":
            continue
        subscription_id = res.get("subscription_id", "")
        if not _is_subscription_scope(res.get("scope", ""), subscription_id):
            continue
        principal = res.get("principal_id", "unknown")
        findings.append({
            "provider":      "AZURE",
            "resource_id":   res["id"],
            "resource_name": f"{res.get('principal_type', 'Principal')}:{principal}",
            "category":      "IAM",
            "service":       "RoleAssignment",
            "region":        "global",
            "issues":        [f"Owner role assigned at subscription scope to {principal}"],
            "evidence":      f"role=Owner scope={res.get('scope')} principalId={principal}",
            "rule_id":       "AZ-IAM-001",
            "control_id":    "CIS-AZURE-1.1",
            "control_name":  "Ensure privileged roles are not assigned at subscription scope",
            "severity":      "CRITICAL",
            "remediation":   "Remove subscription-scoped Owner assignments; use narrower scopes and PIM.",
        })
    return findings


@register_rule(
    rule_id="AZ-IAM-002",
    provider="AZURE",
    category="IAM",
    name="Subscription-scoped Contributor role assignment",
)
def check_subscription_contributor_assignments(resources: list[dict]) -> list[dict]:
    """
    Expects resources produced by AzureConnector.fetch_role_assignments().
    Flags Contributor role assignments scoped to the full subscription.
    """
    findings: list[dict] = []
    for res in resources:
        if res.get("role_name") != "Contributor":
            continue
        subscription_id = res.get("subscription_id", "")
        if not _is_subscription_scope(res.get("scope", ""), subscription_id):
            continue
        principal = res.get("principal_id", "unknown")
        findings.append({
            "provider":      "AZURE",
            "resource_id":   res["id"],
            "resource_name": f"{res.get('principal_type', 'Principal')}:{principal}",
            "category":      "IAM",
            "service":       "RoleAssignment",
            "region":        "global",
            "issues":        [f"Contributor role assigned at subscription scope to {principal}"],
            "evidence":      f"role=Contributor scope={res.get('scope')} principalId={principal}",
            "rule_id":       "AZ-IAM-002",
            "control_id":    "CIS-AZURE-1.2",
            "control_name":  "Ensure Contributor role is not assigned at subscription scope",
            "severity":      "HIGH",
            "remediation":   "Replace subscription Contributor with resource-group or resource-scoped roles.",
        })
    return findings

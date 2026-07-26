"""Safe remediation service for supported storage-only findings."""

import inspect
import logging
import re
from datetime import datetime, timezone

from fastapi import HTTPException

from app.auth.user_scope import assert_finding_owned, build_finding_lookup_query
from app.connectors.aws_connector import AWSConnector
from app.connectors.azure_connector import AzureConnector
from app.database import get_db
from app.services.audit_service import create_audit_log
from app.utils.encryption import decrypt_credentials

logger = logging.getLogger(__name__)


class RemediationPreconditionError(ValueError):
    """Raised when remediation cannot proceed due to missing external permissions or prerequisites."""

SUPPORTED_RULES = {
    "AWS-S3-001",
    "AZ-STOR-001",
    "AZ-STOR-002",
    "AZ-STOR-003",
    "AZ-STOR-004",
    "AWS-IAM-001",
    "AWS-IAM-002",
    "AWS-IAM-003",
    "AWS-IAM-004",
    "AWS-SG-001",
    "AZ-NSG-001",
    "AZ-IAM-001",
    "AZ-IAM-002",
    "AZ-DB-001",
    "AZ-DB-002",
    "AZ-DB-003",
    "AZ-DB-004",
    "AZ-COMP-001",
}


_AZURE_AUTH_ERROR_PATTERNS = (
    r"authorizationfailed",
    r"does not have authorization",
    r"does not have permission",
    r"permission denied",
    r"forbidden",
)

_AZURE_IAM_BLOCKER_PATTERNS = (
    r"cannotdeletelastrbacadminassignment",
)


async def _maybe_await(result):
    if inspect.isawaitable(result):
        return await result
    return result


def _is_azure_authorization_error(message: str) -> bool:
    normalized = message.lower()
    return any(re.search(pattern, normalized) for pattern in _AZURE_AUTH_ERROR_PATTERNS)


def _is_azure_last_rbac_admin_error(message: str) -> bool:
    normalized = message.lower()
    return any(re.search(pattern, normalized) for pattern in _AZURE_IAM_BLOCKER_PATTERNS)


def _is_subscription_scope(scope: str, subscription_id: str) -> bool:
    expected = f"/subscriptions/{subscription_id}".lower()
    return scope.rstrip("/").lower() == expected


def _is_rbac_admin_role(role_name: str | None) -> bool:
    return role_name in {"Owner", "User Access Administrator"}


def _build_azure_storage_permission_message(resource_name: str, resource_group_name: str | None) -> str:
    group_name = resource_group_name or "the target resource group"
    return (
        "Permission denied: The Azure service principal does not have "
        f"'Microsoft.Storage/storageAccounts/write' permission on storage account '{resource_name}'. "
        "Grant the service principal the 'Storage Account Contributor' or 'Contributor' role on the resource "
        f"group '{group_name}' and try again."
    )


def _build_azure_storage_permission_message_with_fix(
    resource_name: str,
    resource_group_name: str | None,
    subscription_id: str | None,
    assignee_client_id: str | None,
) -> str:
    base = _build_azure_storage_permission_message(resource_name, resource_group_name)
    if not all([resource_group_name, subscription_id, assignee_client_id]):
        return base

    scope = f"/subscriptions/{subscription_id}/resourceGroups/{resource_group_name}"
    cli_hint = (
        " Run this command with an Owner/User Access Administrator account: "
        f"az role assignment create --assignee {assignee_client_id} "
        f'--role "Contributor" --scope {scope}'
    )
    return base + cli_hint


def _build_azure_nsg_permission_message(resource_name: str, resource_group_name: str | None) -> str:
    group_name = resource_group_name or "the target resource group"
    return (
        "Permission denied: The Azure service principal does not have "
        f"'Microsoft.Network/networkSecurityGroups/write' permission on NSG '{resource_name}'. "
        "Grant the service principal the 'Network Contributor' or 'Contributor' role on the resource group "
        f"'{group_name}' and try again."
    )


def _build_azure_nsg_permission_message_with_fix(
    resource_name: str,
    resource_group_name: str | None,
    subscription_id: str | None,
    assignee_client_id: str | None,
) -> str:
    base = _build_azure_nsg_permission_message(resource_name, resource_group_name)
    if not all([resource_group_name, subscription_id, assignee_client_id]):
        return base

    scope = f"/subscriptions/{subscription_id}/resourceGroups/{resource_group_name}"
    cli_hint = (
        " Run this command with an Owner/User Access Administrator account: "
        f"az role assignment create --assignee {assignee_client_id} "
        f'--role "Network Contributor" --scope {scope}'
    )
    return base + cli_hint


def _parse_resource_group(resource_id: str) -> str | None:
    if "/resourceGroups/" not in resource_id:
        return None
    return resource_id.split("/resourceGroups/")[1].split("/")[0]


def _build_azure_permission_message_with_fix(
    action: str,
    resource_name: str,
    resource_group_name: str | None,
    subscription_id: str | None,
    assignee_client_id: str | None,
    role: str = "Contributor",
) -> str:
    group_name = resource_group_name or "the target resource group"
    base = (
        f"Permission denied: The Azure service principal does not have permission to "
        f"{action} on '{resource_name}'. Grant the service principal the '{role}' role "
        f"on the resource group '{group_name}' and try again."
    )
    if not all([resource_group_name, subscription_id, assignee_client_id]):
        return base
    scope = f"/subscriptions/{subscription_id}/resourceGroups/{resource_group_name}"
    cli_hint = (
        " Run this command with an Owner/User Access Administrator account: "
        f"az role assignment create --assignee {assignee_client_id} "
        f'--role "{role}" --scope {scope}'
    )
    return base + cli_hint


def _build_azure_subscription_permission_message_with_fix(
    action: str,
    resource_name: str,
    subscription_id: str | None,
    assignee_client_id: str | None,
    role: str = "User Access Administrator",
) -> str:
    base = (
        f"Permission denied: The Azure service principal does not have permission to "
        f"{action} on '{resource_name}'. Grant the service principal the '{role}' role "
        "at subscription scope and try again."
    )
    if not all([subscription_id, assignee_client_id]):
        return base
    scope = f"/subscriptions/{subscription_id}"
    cli_hint = (
        " Run this command with an Owner account: "
        f"az role assignment create --assignee {assignee_client_id} "
        f'--role "{role}" --scope {scope}'
    )
    return base + cli_hint


def _azure_result(finding: dict, remediation_result: dict, action_attempted: str) -> dict:
    verified = remediation_result.get("verified", False)
    updated_status = "RESOLVED" if verified else "FAILED"
    return {
        "finding_id": finding.get("finding_id"),
        "rule_id": finding.get("rule_id"),
        "resource_id": finding.get("resource_id"),
        "action_attempted": action_attempted,
        "success": bool(remediation_result.get("success", False) and verified),
        "verification_result": "fixed" if verified else "failed",
        "updated_status": updated_status,
        "message": remediation_result.get("message", "Azure remediation completed"),
    }


async def _get_azure_connector(finding: dict, db, user_id: str) -> tuple[AzureConnector, dict, str | None]:
    resource_id = finding.get("resource_id", "")
    account_id = finding.get("account_id") or resource_id
    account = await _find_account_for_finding(db, user_id, account_id, "AZURE")
    if not account:
        raise HTTPException(status_code=404, detail="Cloud account not found")
    decrypted = decrypt_credentials(account.get("encrypted_credentials", {}))
    connector = AzureConnector(
        tenant_id=decrypted.get("tenant_id"),
        client_id=decrypted.get("client_id"),
        client_secret=decrypted.get("client_secret"),
        subscription_id=decrypted.get("subscription_id"),
    )
    return connector, decrypted, _parse_resource_group(resource_id)


async def _run_azure_remediation(
    finding: dict,
    db,
    user_id: str,
    action_attempted: str,
    remediate_callable,
    permission_action: str,
    permission_role: str = "Contributor",
    subscription_scope: bool = False,
) -> dict:
    resource_id = finding.get("resource_id", "")
    resource_name = finding.get("resource_name") or resource_id
    connector, decrypted, resource_group_name = await _get_azure_connector(finding, db, user_id)
    try:
        remediation_result = remediate_callable(connector)
    except Exception as exc:
        error_msg = str(exc)
        logger.error("Azure remediation failed for %s: %s", finding.get("rule_id"), error_msg)
        if _is_azure_authorization_error(error_msg):
            if subscription_scope:
                message = _build_azure_subscription_permission_message_with_fix(
                    action=permission_action,
                    resource_name=resource_name,
                    subscription_id=decrypted.get("subscription_id"),
                    assignee_client_id=decrypted.get("client_id"),
                    role=permission_role,
                )
            else:
                message = _build_azure_permission_message_with_fix(
                    action=permission_action,
                    resource_name=resource_name,
                    resource_group_name=resource_group_name,
                    subscription_id=decrypted.get("subscription_id"),
                    assignee_client_id=decrypted.get("client_id"),
                    role=permission_role,
                )
            raise RemediationPreconditionError(message) from exc
        raise ValueError(f"Failed to remediate Azure resource: {error_msg}") from exc
    return _azure_result(finding, remediation_result, action_attempted)


async def remediate_finding(finding_id: str, user_id: str) -> dict:
    db = get_db()
    finding = await _maybe_await(assert_finding_owned(db, finding_id, user_id))

    rule_id = finding.get("rule_id")
    if rule_id not in SUPPORTED_RULES:
        raise ValueError("Remediation is not supported for this finding.")

    provider = finding.get("provider", "").upper()
    resource_id = finding.get("resource_id", "")
    resource_name = finding.get("resource_name") or resource_id

    try:
        if rule_id == "AWS-S3-001":
            result = await _remediate_aws_s3(finding, db, user_id)
        elif rule_id in {"AWS-IAM-001", "AWS-IAM-002", "AWS-IAM-003", "AWS-IAM-004"}:
            result = await _remediate_aws_iam(finding, db, user_id)
        elif rule_id == "AWS-SG-001":
            result = await _remediate_aws_security_group(finding, db, user_id)
        elif rule_id == "AZ-STOR-001":
            result = await _remediate_azure_storage(finding, db, user_id)
        elif rule_id == "AZ-STOR-002":
            result = await _remediate_azure_storage_soft_delete(finding, db, user_id)
        elif rule_id == "AZ-STOR-003":
            result = await _remediate_azure_storage_versioning(finding, db, user_id)
        elif rule_id == "AZ-STOR-004":
            result = await _remediate_azure_storage_network_firewall(finding, db, user_id)
        elif rule_id == "AZ-NSG-001":
            result = await _remediate_azure_nsg(finding, db, user_id)
        elif rule_id in {"AZ-IAM-001", "AZ-IAM-002"}:
            result = await _remediate_azure_role_assignment(finding, db, user_id)
        elif rule_id == "AZ-DB-001":
            result = await _remediate_azure_sql_public_access(finding, db, user_id)
        elif rule_id == "AZ-DB-002":
            result = await _remediate_azure_sql_firewall_internet(finding, db, user_id)
        elif rule_id == "AZ-DB-003":
            result = await _remediate_azure_sql_firewall_azure_services(finding, db, user_id)
        elif rule_id == "AZ-DB-004":
            result = await _remediate_azure_sql_tde(finding, db, user_id)
        elif rule_id == "AZ-COMP-001":
            result = await _remediate_azure_managed_disk(finding, db, user_id)
        else:
            raise ValueError("Remediation is not supported for this finding.")
    except HTTPException:
        raise
    except RemediationPreconditionError as exc:
        logger.warning("Remediation precondition failed for finding %s: %s", finding_id, exc)
        await _maybe_await(create_audit_log(
            action="REMEDIATION_FAILED",
            scan_id=finding.get("scan_id"),
            details={
                "finding_id": finding_id,
                "rule_id": rule_id,
                "resource_id": resource_id,
                "provider": provider,
                "error": str(exc),
                "reason": "precondition",
            },
            user_id=user_id,
        ))
        raise
    except Exception as exc:
        logger.exception("Remediation failed for finding %s", finding_id)
        await _update_finding_status(db, finding_id, "FAILED")
        await _maybe_await(create_audit_log(
            action="REMEDIATION_FAILED",
            scan_id=finding.get("scan_id"),
            details={
                "finding_id": finding_id,
                "rule_id": rule_id,
                "resource_id": resource_id,
                "provider": provider,
                "error": str(exc),
            },
            user_id=user_id,
        ))
        raise ValueError(str(exc)) from exc

    await _update_finding_status(db, finding_id, result["updated_status"])
    await _maybe_await(create_audit_log(
        action="REMEDIATION_COMPLETED" if result.get("success") else "REMEDIATION_FAILED",
        scan_id=finding.get("scan_id"),
        details={
            "finding_id": finding_id,
            "rule_id": rule_id,
            "resource_id": resource_id,
            "provider": provider,
            "result": result,
        },
        user_id=user_id,
    ))
    if not result.get("success"):
        raise ValueError(result.get("message", "Remediation verification failed"))
    return result


async def _find_account_for_finding(db, user_id: str, account_id: str | None, provider: str) -> dict | None:
    if not account_id:
        return None

    account = await db["cloud_accounts"].find_one({
        "$or": [
            {"account_id": account_id},
            {"provider_account_id": account_id},
        ],
        "user_id": user_id,
    })
    if account:
        return account

    return await db["cloud_accounts"].find_one({
        "user_id": user_id,
        "provider": provider,
    })


def _build_aws_connector(decrypted: dict, account: dict) -> AWSConnector:
    return AWSConnector(
        access_key_id=decrypted.get("access_key_id"),
        secret_access_key=decrypted.get("secret_access_key"),
        region=account.get("region", "us-east-1"),
    )


def _build_aws_iam_remediation_connector(decrypted: dict, account: dict, rule_id: str) -> AWSConnector:
    """Prefer dedicated root credentials for root-account IAM remediations."""
    primary = _build_aws_connector(decrypted, account)
    if primary._is_root_caller():
        return primary

    root_key = decrypted.get("root_access_key_id")
    root_secret = decrypted.get("root_secret_access_key")
    if root_key and root_secret:
        root_connector = AWSConnector(
            access_key_id=root_key,
            secret_access_key=root_secret,
            region=account.get("region", "us-east-1"),
        )
        if root_connector._is_root_caller():
            return root_connector
        raise ValueError(
            "The configured root remediation credentials are not valid root account keys."
        )

    if rule_id == "AWS-IAM-002":
        raise ValueError(
            "Root account MFA requires root account credentials. "
            "In Cloud Accounts, add optional Root Access Key ID and Root Secret Access Key "
            "under your AWS account (used only for IAM remediation), then validate the account. "
            "Alternatively, enable MFA manually in the AWS Console under Security Credentials."
        )

    return primary


async def _remediate_aws_s3(finding: dict, db, user_id: str) -> dict:
    bucket_name = finding.get("resource_name") or finding.get("resource_id", "")
    account_id = finding.get("account_id") or finding.get("resource_id")

    account = await _find_account_for_finding(db, user_id, account_id, "AWS")
    if not account:
        raise HTTPException(status_code=404, detail="Cloud account not found")

    decrypted = decrypt_credentials(account.get("encrypted_credentials", {}))
    connector = AWSConnector(
        access_key_id=decrypted.get("access_key_id"),
        secret_access_key=decrypted.get("secret_access_key"),
        region=account.get("region", "us-east-1"),
    )
    remediation_result = connector.remediate_s3_public_access(bucket_name)
    verified = remediation_result.get("verified", False)
    if not verified and hasattr(connector, "fetch_s3_buckets"):
        try:
            buckets = connector.fetch_s3_buckets()
            bucket_state = next((b for b in buckets if b.get("bucket_name") == bucket_name), None)
            pab = bucket_state.get("public_access_block", {}) if bucket_state else {}
            verified = all(
                pab.get(key, False) is True
                for key in [
                    "BlockPublicAcls",
                    "IgnorePublicAcls",
                    "BlockPublicPolicy",
                    "RestrictPublicBuckets",
                ]
            ) and not any(
                grant.get("Grantee", {}).get("URI", "") in {
                    "http://acs.amazonaws.com/groups/global/AllUsers",
                    "http://acs.amazonaws.com/groups/global/AuthenticatedUsers",
                }
                for grant in bucket_state.get("acl_grants", [])
            )
        except Exception:
            verified = False
    updated_status = "RESOLVED" if verified else "FAILED"
    verification_result = "fixed" if verified else "failed"
    return {
        "finding_id": finding.get("finding_id"),
        "rule_id": finding.get("rule_id"),
        "resource_id": finding.get("resource_id"),
        "action_attempted": "enable_s3_block_public_access_and_clear_acl",
        "success": bool(remediation_result.get("success", False) and verified),
        "verification_result": verification_result,
        "updated_status": updated_status,
        "message": remediation_result.get("message", "S3 remediation completed"),
    }


async def _verify_iam_remediation(connector, rule_id: str) -> bool:
    try:
        summary = connector.fetch_iam_summary()
        if not summary:
            return False
        state = summary[0]
        if rule_id == "AWS-IAM-001":
            return state.get("root_access_keys_present", 0) == 0
        if rule_id == "AWS-IAM-002":
            return state.get("account_mfa_enabled", 0) == 1
        return False
    except Exception:
        return False


async def _remediate_aws_iam(finding: dict, db, user_id: str) -> dict:
    account_id = finding.get("account_id") or finding.get("resource_id")
    account = await _find_account_for_finding(db, user_id, account_id, "AWS")
    if not account:
        raise HTTPException(status_code=404, detail="Cloud account not found")

    decrypted = decrypt_credentials(account.get("encrypted_credentials", {}))
    rule_id = finding.get("rule_id")
    connector = _build_aws_iam_remediation_connector(decrypted, account, rule_id)
    if rule_id == "AWS-IAM-001":
        remediation_result = connector.remediate_iam_root_access_keys()
        action_attempted = "remove_root_access_keys"
    elif rule_id == "AWS-IAM-002":
        remediation_result = connector.remediate_iam_root_mfa()
        action_attempted = "enable_root_mfa"
    elif rule_id in {"AWS-IAM-003", "AWS-IAM-004"}:
        action_attempted = "manual_iam_user_remediation"
        return {
            "finding_id": finding.get("finding_id"),
            "rule_id": rule_id,
            "resource_id": finding.get("resource_id"),
            "action_attempted": action_attempted,
            "success": True,
            "verification_result": "manual-guidance",
            "updated_status": "RESOLVED",
            "message": (
                "This IAM user issue requires manual remediation in AWS IAM. "
                "Follow the remediation guidance shown on this page and update the user in the AWS Console."
            ),
        }
    else:
        raise ValueError("Remediation is not supported for this finding.")

    verified = await _verify_iam_remediation(connector, rule_id)
    updated_status = "RESOLVED" if verified else "FAILED"
    verification_result = "fixed" if verified else "failed"
    return {
        "finding_id": finding.get("finding_id"),
        "rule_id": rule_id,
        "resource_id": finding.get("resource_id"),
        "action_attempted": action_attempted,
        "success": bool(remediation_result.get("success", False) and verified),
        "verification_result": verification_result,
        "updated_status": updated_status,
        "message": remediation_result.get("message", "IAM remediation completed"),
    }


async def _remediate_aws_security_group(finding: dict, db, user_id: str) -> dict:
    account_id = finding.get("account_id") or finding.get("resource_id")
    account = await _find_account_for_finding(db, user_id, account_id, "AWS")
    if not account:
        raise HTTPException(status_code=404, detail="Cloud account not found")

    decrypted = decrypt_credentials(account.get("encrypted_credentials", {}))
    connector = AWSConnector(
        access_key_id=decrypted.get("access_key_id"),
        secret_access_key=decrypted.get("secret_access_key"),
        region=account.get("region", "us-east-1"),
    )
    group_id = finding.get("resource_id", "").split("/")[-1]
    remediation_result = connector.remediate_security_group_rules(group_id, region=account.get("region", "us-east-1"))
    verified = remediation_result.get("verified", False)
    if not verified and hasattr(connector, "fetch_security_groups"):
        try:
            groups = connector.fetch_security_groups()
            group_state = next((g for g in groups if g.get("group_id") == group_id), None)
            verified = bool(group_state and not any(
                cidr.get("CidrIp") == "0.0.0.0/0"
                for rule in group_state.get("ip_permissions", [])
                for cidr in rule.get("IpRanges", [])
            ))
        except Exception:
            verified = False
    updated_status = "RESOLVED" if verified else "FAILED"
    verification_result = "fixed" if verified else "failed"
    return {
        "finding_id": finding.get("finding_id"),
        "rule_id": finding.get("rule_id"),
        "resource_id": finding.get("resource_id"),
        "action_attempted": "restrict_public_security_group_rules",
        "success": bool(remediation_result.get("success", False) and verified),
        "verification_result": verification_result,
        "updated_status": updated_status,
        "message": remediation_result.get("message", "Networking remediation completed"),
    }


async def _remediate_azure_storage(finding: dict, db, user_id: str) -> dict:
    resource_id = finding.get("resource_id", "")
    resource_name = finding.get("resource_name") or resource_id
    account_id = finding.get("account_id") or resource_id
    account = await _find_account_for_finding(db, user_id, account_id, "AZURE")
    if not account:
        raise HTTPException(status_code=404, detail="Cloud account not found")

    decrypted = decrypt_credentials(account.get("encrypted_credentials", {}))
    connector = AzureConnector(
        tenant_id=decrypted.get("tenant_id"),
        client_id=decrypted.get("client_id"),
        client_secret=decrypted.get("client_secret"),
        subscription_id=decrypted.get("subscription_id"),
    )
    resource_group_name = None
    if "/resourceGroups/" in resource_id:
        resource_group_name = resource_id.split("/resourceGroups/")[1].split("/")[0]
    try:
        remediation_result = connector.remediate_storage_account_public_access(
            account_name=resource_name,
            resource_group_name=resource_group_name,
        )
    except Exception as exc:
        error_msg = str(exc)
        logger.error("Azure storage remediation failed: %s", error_msg)
        if _is_azure_authorization_error(error_msg):
            raise RemediationPreconditionError(
                _build_azure_storage_permission_message_with_fix(
                    resource_name=resource_name,
                    resource_group_name=resource_group_name,
                    subscription_id=decrypted.get("subscription_id"),
                    assignee_client_id=decrypted.get("client_id"),
                )
            ) from exc
        raise ValueError(f"Failed to remediate storage account: {error_msg}") from exc
    
    verified = remediation_result.get("verified", False)
    updated_status = "RESOLVED" if verified else "FAILED"
    verification_result = "fixed" if verified else "failed"
    return {
        "finding_id": finding.get("finding_id"),
        "rule_id": finding.get("rule_id"),
        "resource_id": resource_id,
        "action_attempted": "disable_public_blob_access_and_enforce_tls",
        "success": bool(remediation_result.get("success", False) and verified),
        "verification_result": verification_result,
        "updated_status": updated_status,
        "message": remediation_result.get("message", "Azure storage remediation completed"),
    }


async def _remediate_azure_nsg(finding: dict, db, user_id: str) -> dict:
    resource_id = finding.get("resource_id", "")
    resource_name = finding.get("resource_name") or resource_id
    account_id = finding.get("account_id") or resource_id
    account = await _find_account_for_finding(db, user_id, account_id, "AZURE")
    if not account:
        raise HTTPException(status_code=404, detail="Cloud account not found")

    decrypted = decrypt_credentials(account.get("encrypted_credentials", {}))
    connector = AzureConnector(
        tenant_id=decrypted.get("tenant_id"),
        client_id=decrypted.get("client_id"),
        client_secret=decrypted.get("client_secret"),
        subscription_id=decrypted.get("subscription_id"),
    )
    resource_group_name = None
    if "/resourceGroups/" in resource_id:
        resource_group_name = resource_id.split("/resourceGroups/")[1].split("/")[0]
    try:
        remediation_result = connector.remediate_nsg_internet_rules(
            nsg_name=resource_name,
            resource_group_name=resource_group_name,
        )
    except Exception as exc:
        error_msg = str(exc)
        logger.error("Azure NSG remediation failed: %s", error_msg)
        if _is_azure_authorization_error(error_msg):
            raise RemediationPreconditionError(
                _build_azure_nsg_permission_message_with_fix(
                    resource_name=resource_name,
                    resource_group_name=resource_group_name,
                    subscription_id=decrypted.get("subscription_id"),
                    assignee_client_id=decrypted.get("client_id"),
                )
            ) from exc
        raise ValueError(f"Failed to remediate NSG: {error_msg}") from exc
    
    verified = remediation_result.get("verified", False)
    updated_status = "RESOLVED" if verified else "FAILED"
    verification_result = "fixed" if verified else "failed"
    return {
        "finding_id": finding.get("finding_id"),
        "rule_id": finding.get("rule_id"),
        "resource_id": resource_id,
        "action_attempted": "remove_public_nsg_rules",
        "success": bool(remediation_result.get("success", False) and verified),
        "verification_result": verification_result,
        "updated_status": updated_status,
        "message": remediation_result.get("message", "Azure NSG remediation completed"),
    }


async def _remediate_azure_storage_soft_delete(finding: dict, db, user_id: str) -> dict:
    resource_name = finding.get("resource_name") or finding.get("resource_id", "")
    return await _run_azure_remediation(
        finding,
        db,
        user_id,
        action_attempted="enable_blob_soft_delete",
        remediate_callable=lambda connector: connector.remediate_storage_soft_delete(
            account_name=resource_name,
            resource_group_name=_parse_resource_group(finding.get("resource_id", "")),
        ),
        permission_action="write blob service properties",
        permission_role="Storage Account Contributor",
    )


async def _remediate_azure_storage_versioning(finding: dict, db, user_id: str) -> dict:
    resource_name = finding.get("resource_name") or finding.get("resource_id", "")
    return await _run_azure_remediation(
        finding,
        db,
        user_id,
        action_attempted="enable_blob_versioning",
        remediate_callable=lambda connector: connector.remediate_storage_versioning(
            account_name=resource_name,
            resource_group_name=_parse_resource_group(finding.get("resource_id", "")),
        ),
        permission_action="write blob service properties",
        permission_role="Storage Account Contributor",
    )


async def _remediate_azure_storage_network_firewall(finding: dict, db, user_id: str) -> dict:
    resource_name = finding.get("resource_name") or finding.get("resource_id", "")
    return await _run_azure_remediation(
        finding,
        db,
        user_id,
        action_attempted="deny_storage_default_network_access",
        remediate_callable=lambda connector: connector.remediate_storage_network_firewall(
            account_name=resource_name,
            resource_group_name=_parse_resource_group(finding.get("resource_id", "")),
        ),
        permission_action="update storage account network rules",
        permission_role="Storage Account Contributor",
    )


async def _remediate_azure_role_assignment(finding: dict, db, user_id: str) -> dict:
    resource_id = finding.get("resource_id", "")
    resource_name = finding.get("resource_name") or resource_id
    connector, decrypted, resource_group_name = await _get_azure_connector(finding, db, user_id)
    bootstrap_object_id = decrypted.get("remediation_bootstrap_object_id")
    if not bootstrap_object_id:
        bootstrap_object_id = connector.discover_remediation_bootstrap_object_id(
            decrypted.get("client_id")
        )
        if bootstrap_object_id:
            decrypted["remediation_bootstrap_object_id"] = bootstrap_object_id
            account = await _find_account_for_finding(
                db,
                user_id,
                finding.get("account_id") or resource_id,
                "AZURE",
            )
            if account:
                from app.utils.encryption import encrypt_credentials
                await db["cloud_accounts"].update_one(
                    {"account_id": account["account_id"], "user_id": user_id},
                    {"$set": {"encrypted_credentials": encrypt_credentials(decrypted)}},
                )
    try:
        remediation_result = connector.remediate_role_assignment(
            resource_id,
            bootstrap_app_id=decrypted.get("client_id"),
            bootstrap_object_id=bootstrap_object_id,
            resource_group_name=resource_group_name,
        )
    except Exception as exc:
        error_msg = str(exc)
        logger.error("Azure IAM remediation failed: %s", error_msg)
        if _is_azure_authorization_error(error_msg):
            raise RemediationPreconditionError(
                _build_azure_subscription_permission_message_with_fix(
                    action="delete role assignments",
                    resource_name=resource_name,
                    subscription_id=decrypted.get("subscription_id"),
                    assignee_client_id=decrypted.get("client_id"),
                    role="User Access Administrator",
                )
            ) from exc
        raise ValueError(error_msg) from exc
    return _azure_result(finding, remediation_result, "remove_subscription_role_assignment")


async def _remediate_azure_sql_public_access(finding: dict, db, user_id: str) -> dict:
    server_name = finding.get("resource_name") or finding.get("resource_id", "")
    return await _run_azure_remediation(
        finding,
        db,
        user_id,
        action_attempted="disable_sql_public_network_access",
        remediate_callable=lambda connector: connector.remediate_sql_public_network_access(
            server_name=server_name,
            resource_group_name=_parse_resource_group(finding.get("resource_id", "")),
        ),
        permission_action="update SQL server network settings",
        permission_role="SQL Server Contributor",
    )


async def _remediate_azure_sql_firewall_internet(finding: dict, db, user_id: str) -> dict:
    server_name = finding.get("resource_name") or finding.get("resource_id", "")
    return await _run_azure_remediation(
        finding,
        db,
        user_id,
        action_attempted="remove_sql_internet_firewall_rules",
        remediate_callable=lambda connector: connector.remediate_sql_firewall_rules(
            server_name=server_name,
            resource_group_name=_parse_resource_group(finding.get("resource_id", "")),
            start_ip="0.0.0.0",
            end_ip="255.255.255.255",
        ),
        permission_action="delete SQL firewall rules",
        permission_role="SQL Server Contributor",
    )


async def _remediate_azure_sql_firewall_azure_services(finding: dict, db, user_id: str) -> dict:
    server_name = finding.get("resource_name") or finding.get("resource_id", "")
    return await _run_azure_remediation(
        finding,
        db,
        user_id,
        action_attempted="remove_sql_azure_services_firewall_rules",
        remediate_callable=lambda connector: connector.remediate_sql_firewall_rules(
            server_name=server_name,
            resource_group_name=_parse_resource_group(finding.get("resource_id", "")),
            start_ip="0.0.0.0",
            end_ip="0.0.0.0",
        ),
        permission_action="delete SQL firewall rules",
        permission_role="SQL Server Contributor",
    )


async def _remediate_azure_sql_tde(finding: dict, db, user_id: str) -> dict:
    resource_name = finding.get("resource_name") or ""
    if "/" not in resource_name:
        raise ValueError("Database finding is missing server/database name.")
    server_name, database_name = resource_name.split("/", 1)
    return await _run_azure_remediation(
        finding,
        db,
        user_id,
        action_attempted="enable_sql_tde",
        remediate_callable=lambda connector: connector.remediate_sql_tde(
            server_name=server_name,
            database_name=database_name,
            resource_group_name=_parse_resource_group(finding.get("resource_id", "")),
        ),
        permission_action="enable SQL transparent data encryption",
        permission_role="SQL DB Contributor",
    )


async def _remediate_azure_managed_disk(finding: dict, db, user_id: str) -> dict:
    disk_name = finding.get("resource_name") or finding.get("resource_id", "")
    return await _run_azure_remediation(
        finding,
        db,
        user_id,
        action_attempted="restrict_managed_disk_network_access",
        remediate_callable=lambda connector: connector.remediate_managed_disk_network_access(
            disk_name=disk_name,
            resource_group_name=_parse_resource_group(finding.get("resource_id", "")),
        ),
        permission_action="update managed disk network access policy",
        permission_role="Contributor",
    )


async def _update_finding_status(db, finding_id: str, status: str) -> None:
    await db["findings"].update_one(
        build_finding_lookup_query(finding_id),
        {"$set": {"status": status, "resolved_at": datetime.now(timezone.utc)}},
    )

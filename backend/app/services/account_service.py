"""
Account Service — centralizes cloud account operations.
All account business logic should go through this module.
"""
import uuid
from datetime import datetime, timezone

from fastapi import HTTPException

from app.database import get_db
from app.schemas.account import AccountCreate, AccountResponse, AccountListResponse
from app.utils.encryption import encrypt_credentials, decrypt_credentials
from app.services.audit_service import create_audit_log
from app.auth.user_scope import assert_account_owned


async def list_accounts(user_id: str, skip: int = 0, limit: int = 50) -> AccountListResponse:
    db = get_db()
    query = {"user_id": user_id}
    total = await db["cloud_accounts"].count_documents(query)
    accounts = await db["cloud_accounts"].find(query).skip(skip).limit(limit).to_list(limit)
    result = []
    for a in accounts:
        result.append(AccountResponse(
            account_id=a.get("account_id", ""),
            account_name=a.get("account_name", ""),
            provider=a.get("provider", ""),
            region=a.get("region", ""),
            status=a.get("status", ""),
            created_at=(
                a["created_at"].isoformat()
                if isinstance(a.get("created_at"), datetime)
                else str(a.get("created_at", ""))
            ),
            aws_credential_type=a.get("aws_credential_type"),
            root_remediation_status=a.get("root_remediation_status"),
        ))
    return AccountListResponse(accounts=result, total=total)


async def add_account(data: AccountCreate, user_id: str) -> dict:
    db = get_db()
    provider = data.provider.value

    if provider == "AWS":
        if not data.access_key_id or not data.secret_access_key:
            raise HTTPException(status_code=400, detail="AWS requires access_key_id and secret_access_key")
        raw_creds = {
            "access_key_id": data.access_key_id.strip(),
            "secret_access_key": data.secret_access_key.strip(),
        }
        if data.root_access_key_id and data.root_secret_access_key:
            raw_creds["root_access_key_id"] = data.root_access_key_id.strip()
            raw_creds["root_secret_access_key"] = data.root_secret_access_key.strip()
        elif data.root_access_key_id or data.root_secret_access_key:
            raise HTTPException(
                status_code=400,
                detail="Provide both root access key ID and root secret access key, or leave both empty.",
            )
    elif provider == "AZURE":
        if not all([data.tenant_id, data.client_id, data.client_secret, data.subscription_id]):
            raise HTTPException(
                status_code=400,
                detail="Azure requires tenant_id, client_id, client_secret, and subscription_id",
            )
        raw_creds = {
            "tenant_id": data.tenant_id,
            "client_id": data.client_id,
            "client_secret": data.client_secret,
            "subscription_id": data.subscription_id,
        }
        if data.remediation_bootstrap_object_id:
            raw_creds["remediation_bootstrap_object_id"] = data.remediation_bootstrap_object_id.strip()
    else:
        raise HTTPException(status_code=400, detail="Unsupported provider. Use AWS or AZURE.")

    encrypted = encrypt_credentials(raw_creds)

    account = {
        "account_id":             str(uuid.uuid4()),
        "user_id":                user_id,
        "account_name":           data.account_name,
        "provider":               provider,
        "status":                 "PENDING",
        "created_at":             datetime.now(timezone.utc),
        "region":                 data.region,
        "encrypted_credentials":  encrypted,
    }

    await db["cloud_accounts"].insert_one(account)
    await create_audit_log(
        action="ACCOUNT_ADDED",
        details={"account_name": account["account_name"], "provider": provider},
        user_id=user_id,
    )

    return {
        "account_id":   account["account_id"],
        "account_name": account["account_name"],
        "provider":     account["provider"],
        "status":       account["status"],
        "created_at":   account["created_at"].isoformat(),
        "message":      "Account added and credentials encrypted successfully",
    }


async def validate_account(account_id: str, user_id: str) -> dict:
    db = get_db()
    account = await assert_account_owned(db, account_id, user_id)

    creds = decrypt_credentials(account.get("encrypted_credentials", {}))
    validation_status = "VALIDATED"
    validation_detail = "Credentials accepted"
    provider_account_id = None
    update_data_extra: dict = {}

    if account.get("provider") == "AWS":
        try:
            from app.connectors.aws_connector import AWSConnector
            conn = AWSConnector(
                access_key_id=creds.get("access_key_id"),
                secret_access_key=creds.get("secret_access_key"),
                region=account.get("region", "us-east-1"),
            )
            result = conn.validate_credentials()
            validation_status = "VALIDATED" if result["valid"] else "INVALID"
            validation_detail = (
                f"Connected to AWS account {result['account_id']}"
                if result["valid"] else result.get("error", "Failed")
            )
            provider_account_id = result.get("account_id") if result.get("valid") else None
            if result.get("valid"):
                update_data_extra = {
                    "aws_credential_type": "root" if result.get("is_root_caller") else "iam_user",
                    "has_root_remediation_credentials": bool(
                        creds.get("root_access_key_id") and creds.get("root_secret_access_key")
                    ),
                }
                if update_data_extra["has_root_remediation_credentials"]:
                    root_conn = AWSConnector(
                        access_key_id=creds.get("root_access_key_id"),
                        secret_access_key=creds.get("root_secret_access_key"),
                        region=account.get("region", "us-east-1"),
                    )
                    root_result = root_conn.validate_credentials()
                    if root_result.get("valid") and root_result.get("is_root_caller"):
                        update_data_extra["root_remediation_status"] = "VALIDATED"
                    else:
                        update_data_extra["root_remediation_status"] = "INVALID"
                        validation_detail = (
                            f"Connected to AWS account {result['account_id']}. "
                            "Optional root remediation keys are invalid or not root account keys — "
                            "scanning will work, but root IAM remediations will not."
                        )
                else:
                    update_data_extra["root_remediation_status"] = "NOT_CONFIGURED"
        except Exception as e:
            validation_status = "INVALID"
            validation_detail = str(e)

    elif account.get("provider") == "AZURE":
        try:
            from app.connectors.azure_connector import AzureConnector
            conn = AzureConnector(
                tenant_id=creds.get("tenant_id"),
                client_id=creds.get("client_id"),
                client_secret=creds.get("client_secret"),
                subscription_id=creds.get("subscription_id"),
            )
            result = conn.validate_credentials()
            validation_status = "VALIDATED" if result["valid"] else "INVALID"
            validation_detail = (
                f"Connected to Azure subscription {result['subscription_id']}"
                if result["valid"] else result.get("error", "Failed")
            )
            provider_account_id = result.get("subscription_id") if result.get("valid") else None
            if result.get("valid"):
                bootstrap_id = conn.discover_remediation_bootstrap_object_id(creds.get("client_id"))
                if bootstrap_id:
                    creds["remediation_bootstrap_object_id"] = bootstrap_id
                    update_data_extra["encrypted_credentials"] = encrypt_credentials(creds)
                    validation_detail = (
                        f"{validation_detail}. IAM remediation delegate discovered automatically."
                    )
        except Exception as e:
            validation_status = "INVALID"
            validation_detail = str(e)

    update_data = {"status": validation_status, **update_data_extra}
    if provider_account_id:
        update_data["provider_account_id"] = provider_account_id

    await db["cloud_accounts"].update_one(
        {"account_id": account_id, "user_id": user_id},
        {"$set": update_data},
    )
    await create_audit_log(
        action="ACCOUNT_VALIDATED",
        details={"account_id": account_id, "status": validation_status},
        user_id=user_id,
    )
    return {
        "message": validation_detail,
        "status": validation_status,
        "aws_credential_type": update_data_extra.get("aws_credential_type"),
        "root_remediation_status": update_data_extra.get("root_remediation_status"),
    }


async def delete_account(account_id: str, user_id: str) -> dict:
    db = get_db()
    result = await db["cloud_accounts"].delete_one({"account_id": account_id, "user_id": user_id})
    if result.deleted_count == 0:
        raise HTTPException(status_code=404, detail="Account not found")
    await create_audit_log(
        action="ACCOUNT_DELETED",
        details={"account_id": account_id},
        user_id=user_id,
    )
    return {"message": "Deleted successfully"}

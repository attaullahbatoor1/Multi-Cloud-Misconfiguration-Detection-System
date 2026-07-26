"""
Scan Service — orchestrates the full scan pipeline:
Connectors → Detection → Normalization → MongoDB storage
- account_id       → AWS credentials from DB
- azure_account_id → Azure credentials from DB
- No .env fallback, no mock mode
"""
import asyncio
import logging
import uuid
from datetime import datetime, timezone
from app.database import get_db
from app.schemas.scan import ScanConfig, ScanStatus, ScanSummary

logger = logging.getLogger(__name__)
from app.schemas.finding import NormalizedFinding
from app.connectors.aws_connector import AWSConnector
from app.connectors.azure_connector import AzureConnector
from app.normalization.normalizer import normalize_findings
from app.utils.encryption import decrypt_credentials
from app.services.audit_service import create_audit_log


# ── Credential Resolver ──────────────────────────────────────────────
async def _resolve_credentials(config: ScanConfig, db, user_id: str) -> dict:
    creds = {
        "aws_access_key_id":     None,
        "aws_secret_access_key": None,
        "aws_region":            "us-east-1",
        "azure_tenant_id":       None,
        "azure_client_id":       None,
        "azure_client_secret":   None,
        "azure_subscription_id": None,
    }

    # ── AWS ──────────────────────────────────────────────────────
    if config.account_id:
        account = await db["cloud_accounts"].find_one({
            "account_id": config.account_id,
            "user_id": user_id,
        })
        if account and account.get("provider", "").upper() == "AWS":
            decrypted = decrypt_credentials(account.get("encrypted_credentials", {}))
            creds["aws_access_key_id"]     = decrypted.get("access_key_id")
            creds["aws_secret_access_key"] = decrypted.get("secret_access_key")
            creds["aws_region"]            = account.get("region", "us-east-1")

    # ── Azure ────────────────────────────────────────────────────
    if config.azure_account_id:
        account = await db["cloud_accounts"].find_one({
            "account_id": config.azure_account_id,
            "user_id": user_id,
        })
        if account and account.get("provider", "").upper() == "AZURE":
            decrypted = decrypt_credentials(account.get("encrypted_credentials", {}))
            creds["azure_tenant_id"]       = decrypted.get("tenant_id")
            creds["azure_client_id"]       = decrypted.get("client_id")
            creds["azure_client_secret"]   = decrypted.get("client_secret")
            creds["azure_subscription_id"] = decrypted.get("subscription_id")

    return creds


# ── Main Scan Orchestrator ───────────────────────────────────────────
async def run_scan(config: ScanConfig, scan_id: str) -> None:
    db = get_db()
    try:
        await _run_scan_inner(config, scan_id, db)
    except Exception:
        logger.exception("Scan %s crashed", scan_id)
        await db["scan_sessions"].update_one(
            {"scan_id": scan_id},
            {"$set": {
                "status":   ScanStatus.FAILED,
                "ended_at": datetime.now(timezone.utc),
                "error_log": ["Scan failed due to an internal error. Check server logs."],
            }},
        )


async def _run_scan_inner(config: ScanConfig, scan_id: str, db) -> None:
    scan_doc = await db["scan_sessions"].find_one({"scan_id": scan_id}, {"user_id": 1})
    user_id = scan_doc.get("user_id", "system") if scan_doc else "system"

    await create_audit_log(
        action="SCAN_STARTED",
        scan_id=scan_id,
        details={"providers": config.target_providers},
        user_id=user_id,
    )

    all_raw_findings  = []
    error_log         = []
    resources_scanned = 0

    creds = await _resolve_credentials(config, db, user_id)

    aws_configured   = bool(creds.get("aws_access_key_id"))
    azure_configured = bool(
        creds.get("azure_tenant_id")
        and creds.get("azure_client_id")
        and creds.get("azure_client_secret")
        and creds.get("azure_subscription_id")
    )

    # ── Hard credential check ────────────────────────────────────
    missing = []
    if "AWS" in config.target_providers and not aws_configured:
        missing.append("AWS credentials not found. Please add an AWS account in Cloud Accounts first.")
    if "AZURE" in config.target_providers and not azure_configured:
        missing.append("Azure credentials not found. Please add an Azure account in Cloud Accounts first.")

    if missing:
        await db["scan_sessions"].update_one(
            {"scan_id": scan_id},
            {"$set": {
                "status":    ScanStatus.FAILED,
                "ended_at":  datetime.now(timezone.utc),
                "summary":   ScanSummary().model_dump(),
                "error_log": missing,
            }}
        )
        return

    # ════════════════════════════════════════════════════════════
    # LIVE MODE — AWS
    # ════════════════════════════════════════════════════════════
    if "AWS" in config.target_providers:
        try:
            connector  = AWSConnector(
                access_key_id     = creds["aws_access_key_id"],
                secret_access_key = creds["aws_secret_access_key"],
                region            = creds.get("aws_region", "us-east-1"),
            )
            # Run synchronous boto3 calls in a thread so the event loop is not blocked
            cred_check = await asyncio.to_thread(connector.validate_credentials)
            if not cred_check["valid"]:
                error_log.append(f"AWS validation failed: {cred_check.get('error')}")
            else:
                account_id = cred_check["account_id"]
                if "STORAGE" in config.categories:
                    raw = await asyncio.to_thread(connector.check_s3_public_access)
                    for r in raw: r["account_id"] = account_id
                    all_raw_findings.extend(raw)
                    resources_scanned += 1
                if "NETWORKING" in config.categories:
                    raw = await asyncio.to_thread(connector.check_security_groups_open_ports)
                    for r in raw: r["account_id"] = account_id
                    all_raw_findings.extend(raw)
                    resources_scanned += 1
                if "IAM" in config.categories:
                    raw = await asyncio.to_thread(connector.check_iam_misconfigurations)
                    for r in raw: r["account_id"] = account_id
                    all_raw_findings.extend(raw)
                    resources_scanned += 1
        except Exception as e:
            error_log.append(f"AWS scan error: {str(e)}")

    # ════════════════════════════════════════════════════════════
    # LIVE MODE — Azure
    # ════════════════════════════════════════════════════════════
    if "AZURE" in config.target_providers:
        try:
            az = AzureConnector(
                tenant_id       = creds["azure_tenant_id"],
                client_id       = creds["azure_client_id"],
                client_secret   = creds["azure_client_secret"],
                subscription_id = creds["azure_subscription_id"],
            )
            # Run synchronous Azure SDK calls in a thread
            cred_check = await asyncio.to_thread(az.validate_credentials)
            if not cred_check["valid"]:
                error_log.append(f"Azure validation failed: {cred_check.get('error')}")
            else:
                account_id = cred_check["subscription_id"]
                if "STORAGE" in config.categories:
                    raw = await asyncio.to_thread(az.check_storage_public_access)
                    for r in raw: r["account_id"] = account_id
                    all_raw_findings.extend(raw)
                    resources_scanned += 1
                if "NETWORKING" in config.categories:
                    raw = await asyncio.to_thread(az.check_nsg_open_ports)
                    for r in raw: r["account_id"] = account_id
                    all_raw_findings.extend(raw)
                    resources_scanned += 1
                if "IAM" in config.categories:
                    raw = await asyncio.to_thread(az.check_iam_role_assignments)
                    for r in raw: r["account_id"] = account_id
                    all_raw_findings.extend(raw)
                    resources_scanned += 1
                if "DATABASE" in config.categories:
                    raw = await asyncio.to_thread(az.check_sql_misconfigurations)
                    for r in raw: r["account_id"] = account_id
                    all_raw_findings.extend(raw)
                    resources_scanned += 1
                if "COMPUTE" in config.categories:
                    raw = await asyncio.to_thread(az.check_compute_misconfigurations)
                    for r in raw: r["account_id"] = account_id
                    all_raw_findings.extend(raw)
                    resources_scanned += 1
        except Exception as e:
            error_log.append(f"Azure scan error: {str(e)}")

    # ── Normalize findings (batch per account_id) ──────────────────
    normalized: list[NormalizedFinding] = []
    # Group raw findings by account_id for efficient batch normalization
    by_account: dict[str, list[dict]] = {}
    for raw in all_raw_findings:
        acct = raw.pop("account_id", "unknown")
        by_account.setdefault(acct, []).append(raw)
    for acct, raws in by_account.items():
        normalized.extend(normalize_findings(raws, scan_id, acct))

    if normalized:
        await db["findings"].insert_many([f.model_dump() for f in normalized])

    summary = ScanSummary(
        total_findings    = len(normalized),
        critical_count    = sum(1 for f in normalized if f.severity == "CRITICAL"),
        high_count        = sum(1 for f in normalized if f.severity == "HIGH"),
        medium_count      = sum(1 for f in normalized if f.severity == "MEDIUM"),
        low_count         = sum(1 for f in normalized if f.severity == "LOW"),
        info_count        = sum(1 for f in normalized if f.severity == "INFO"),
        resources_scanned = resources_scanned,
    )

    final_status = ScanStatus.PARTIAL if error_log else ScanStatus.COMPLETED

    await db["scan_sessions"].update_one(
        {"scan_id": scan_id},
        {"$set": {
            "status":    final_status,
            "ended_at":  datetime.now(timezone.utc),
            "summary":   summary.model_dump(),
            "error_log": error_log,
        }}
    )

    await create_audit_log(
        action="SCAN_COMPLETED",
        scan_id=scan_id,
        details=summary.model_dump(),
        user_id=user_id,
    )

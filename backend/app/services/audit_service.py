"""
Audit Service — centralizes audit log operations.
All audit logging across the app should go through this module.
"""
from datetime import datetime, timezone
from app.database import get_db


async def get_audit_logs(
    user_id: str,
    action: str = None,
    skip: int = 0,
    limit: int = 100,
) -> dict:
    """Query audit logs with optional action filter and pagination."""
    db = get_db()
    limit = min(limit, 500)
    skip = max(skip, 0)

    query = {"user_id": user_id}
    if action:
        cleaned = action.strip()
        if cleaned:
            query["$or"] = [
                {"action": {"$regex": cleaned.upper(), "$options": "i"}},
                {"user_id": {"$regex": cleaned, "$options": "i"}},
                {"scan_id": {"$regex": cleaned, "$options": "i"}},
            ]

    total = await db["audit_logs"].count_documents(query)
    logs = await db["audit_logs"].find(query).sort(
        "timestamp", -1
    ).skip(skip).limit(limit).to_list(limit)

    for log in logs:
        log["_id"] = str(log["_id"])
        if isinstance(log.get("timestamp"), datetime):
            log["timestamp"] = log["timestamp"].isoformat()

    return {"logs": logs, "total": total, "skip": skip, "limit": limit}


async def create_audit_log(
    action: str,
    details: dict,
    scan_id: str = None,
    user_id: str = "system",
):
    """Insert an audit log entry."""
    db = get_db()
    await db["audit_logs"].insert_one({
        "action": action,
        "scan_id": scan_id,
        "timestamp": datetime.now(timezone.utc),
        "user_id": user_id,
        "details": details,
    })

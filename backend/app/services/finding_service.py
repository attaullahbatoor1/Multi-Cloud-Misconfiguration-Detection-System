"""
Finding Service — centralizes finding query and update operations.
"""
from fastapi import HTTPException

from app.database import get_db
from app.schemas.finding import FindingStatus
from app.auth.user_scope import build_finding_lookup_query, get_user_scan_ids, assert_finding_owned


async def list_findings(
    user_id: str,
    scan_id: str = None,
    severity: str = None,
    provider: str = None,
    category: str = None,
    status: str = None,
    search: str = None,
    skip: int = 0,
    limit: int = 50,
) -> dict:
    db = get_db()
    scan_ids = await get_user_scan_ids(db, user_id)
    if not scan_ids:
        return {"findings": [], "total": 0, "skip": skip, "limit": limit}

    query: dict = {}
    if scan_id:
        if scan_id not in scan_ids:
            raise HTTPException(status_code=404, detail="Scan not found")
        query["scan_id"] = scan_id
    else:
        query["scan_id"] = {"$in": scan_ids}

    if severity: query["severity"] = severity
    if provider: query["provider"] = provider
    if category: query["category"] = category
    if status:
        status_upper = status.upper()
        if status_upper in {"ACK", "ACKNOWLEDGED"}:
            query["status"] = {"$in": ["ACK", "ACKNOWLEDGED"]}
        else:
            query["status"] = status_upper
    if search:
        query["$or"] = [
            {"issue": {"$regex": search, "$options": "i"}},
            {"resource_id": {"$regex": search, "$options": "i"}},
            {"resource_name": {"$regex": search, "$options": "i"}},
        ]

    total = await db["findings"].count_documents(query)
    findings = await db["findings"].find(query).skip(skip).limit(limit).to_list(limit)
    for f in findings:
        f["_id"] = str(f["_id"])
    return {"findings": findings, "total": total, "skip": skip, "limit": limit}


async def get_finding(finding_id: str, user_id: str) -> dict:
    db = get_db()
    finding = await assert_finding_owned(db, finding_id, user_id)
    finding["_id"] = str(finding["_id"])
    return finding


async def update_finding_status(finding_id: str, status: FindingStatus, user_id: str) -> dict:
    db = get_db()
    finding = await assert_finding_owned(db, finding_id, user_id)

    if finding.get("status") == FindingStatus.RESOLVED.value:
        return {"message": "Updated", "finding_id": finding_id}

    result = await db["findings"].update_one(
        build_finding_lookup_query(finding_id),
        {"$set": {"status": status.value}},
    )
    if result.matched_count == 0:
        raise HTTPException(status_code=404, detail="Finding not found")
    return {"message": "Updated", "finding_id": finding_id}

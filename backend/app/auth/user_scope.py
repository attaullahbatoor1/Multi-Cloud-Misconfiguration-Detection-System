"""
Helpers for scoping CSPM data to the authenticated user.
"""
from bson import ObjectId
from fastapi import HTTPException


def get_user_id(user: dict) -> str:
    return str(user["_id"])


def build_finding_lookup_query(finding_id: str) -> dict:
    query = {"$or": [{"finding_id": finding_id}]}
    try:
        query["$or"].append({"_id": ObjectId(finding_id)})
    except Exception:
        query["$or"].append({"_id": finding_id})
    return query


async def get_user_scan_ids(db, user_id: str) -> list[str]:
    cursor = db["scan_sessions"].find({"user_id": user_id}, {"scan_id": 1})
    return [doc["scan_id"] async for doc in cursor]


async def assert_scan_owned(db, scan_id: str, user_id: str) -> dict:
    scan = await db["scan_sessions"].find_one({"scan_id": scan_id, "user_id": user_id})
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    return scan


async def assert_account_owned(db, account_id: str, user_id: str) -> dict:
    account = await db["cloud_accounts"].find_one({"account_id": account_id, "user_id": user_id})
    if not account:
        raise HTTPException(status_code=404, detail="Account not found")
    return account


async def assert_finding_owned(db, finding_id: str, user_id: str) -> dict:
    finding = await db["findings"].find_one(build_finding_lookup_query(finding_id))
    if not finding:
        raise HTTPException(status_code=404, detail="Finding not found")
    scan = await db["scan_sessions"].find_one(
        {"scan_id": finding["scan_id"], "user_id": user_id}
    )
    if not scan:
        raise HTTPException(status_code=404, detail="Finding not found")
    return finding

"""
Dashboard Service — aggregation queries for the risk dashboard.
Uses MongoDB aggregation pipelines for efficient server-side computation.
"""
from app.database import get_db
from app.auth.user_scope import assert_scan_owned


async def get_dashboard_summary(user_id: str, scan_id: str = None) -> dict:
    """
    Return aggregated dashboard metrics scoped to the authenticated user.
    If scan_id is not provided, returns empty finding metrics.
    """
    db = get_db()

    total_accounts = await db["cloud_accounts"].count_documents({"user_id": user_id})
    total_scans = await db["scan_sessions"].count_documents({"user_id": user_id})

    empty = {
        "scan_id": None,
        "total_findings": 0,
        "total_accounts": total_accounts,
        "total_scans": total_scans,
        "severity_distribution": {},
        "provider_distribution": {},
        "category_distribution": {},
        "status_distribution": {},
    }

    if not scan_id:
        return empty

    await assert_scan_owned(db, scan_id, user_id)
    query = {"scan_id": scan_id}

    severity_pipeline = [
        {"$match": query},
        {"$group": {"_id": "$severity", "count": {"$sum": 1}}},
    ]
    severity_dist = {}
    async for doc in db["findings"].aggregate(severity_pipeline):
        severity_dist[doc["_id"]] = doc["count"]

    provider_pipeline = [
        {"$match": query},
        {"$group": {"_id": "$provider", "count": {"$sum": 1}}},
    ]
    provider_dist = {}
    async for doc in db["findings"].aggregate(provider_pipeline):
        provider_dist[doc["_id"]] = doc["count"]

    category_pipeline = [
        {"$match": query},
        {"$group": {"_id": "$category", "count": {"$sum": 1}}},
    ]
    category_dist = {}
    async for doc in db["findings"].aggregate(category_pipeline):
        category_dist[doc["_id"]] = doc["count"]

    status_pipeline = [
        {"$match": query},
        {"$group": {"_id": "$status", "count": {"$sum": 1}}},
    ]
    status_dist = {}
    async for doc in db["findings"].aggregate(status_pipeline):
        status_dist[doc["_id"]] = doc["count"]

    total_findings = await db["findings"].count_documents(query)

    return {
        "scan_id": scan_id,
        "total_findings": total_findings,
        "total_accounts": total_accounts,
        "total_scans": total_scans,
        "severity_distribution": severity_dist,
        "provider_distribution": provider_dist,
        "category_distribution": category_dist,
        "status_distribution": status_dist,
    }

from fastapi import APIRouter, HTTPException, BackgroundTasks, Depends, Query
from datetime import datetime, timezone
from app.database import get_db
from app.schemas.scan import ScanConfig, ScanStatus
from app.services.scan_service import run_scan
from app.services.audit_service import create_audit_log
from app.auth.dependencies import get_current_user
from app.auth.user_scope import get_user_id, assert_scan_owned
import uuid

router = APIRouter()


@router.post("/", summary="Trigger a new scan")
async def trigger_scan(
    config: ScanConfig,
    background_tasks: BackgroundTasks,
    current_user: dict = Depends(get_current_user),
):
    db = get_db()
    user_id = get_user_id(current_user)
    scan_id = str(uuid.uuid4())

    session_doc = {
        "scan_id":      scan_id,
        "user_id":      user_id,
        "config":       config.model_dump(),
        "status":       ScanStatus.RUNNING,
        "started_at":   datetime.now(timezone.utc),
        "ended_at":     None,
        "summary": {
            "total_findings":    0,
            "critical_count":    0,
            "high_count":        0,
            "medium_count":      0,
            "low_count":         0,
            "info_count":        0,
            "resources_scanned": 0,
        },
        "error_log":    [],
        "initiated_by": user_id,
    }

    await db["scan_sessions"].insert_one(session_doc)
    background_tasks.add_task(run_scan, config, scan_id)

    return {
        "message": f"Scan triggered! ID: {scan_id}",
        "scan_id": scan_id,
    }


@router.get("/", summary="List all scan sessions with pagination")
async def list_scans(
    skip: int = Query(0, ge=0, description="Number of records to skip"),
    limit: int = Query(50, ge=1, le=200, description="Max records to return"),
    current_user: dict = Depends(get_current_user),
):
    db = get_db()
    user_id = get_user_id(current_user)
    query = {"user_id": user_id}
    total = await db["scan_sessions"].count_documents(query)
    scans = await db["scan_sessions"].find(query).sort("started_at", -1).skip(skip).limit(limit).to_list(limit)
    for s in scans:
        s["_id"] = str(s["_id"])
        if isinstance(s.get("started_at"), datetime):
            s["started_at"] = s["started_at"].isoformat()
        if isinstance(s.get("ended_at"), datetime):
            s["ended_at"] = s["ended_at"].isoformat()
    return {"scans": scans, "total": total, "skip": skip, "limit": limit}


@router.get("/{scan_id}", summary="Get one scan session")
async def get_scan(
    scan_id: str,
    current_user: dict = Depends(get_current_user),
):
    db = get_db()
    scan = await assert_scan_owned(db, scan_id, get_user_id(current_user))
    scan["_id"] = str(scan["_id"])
    if isinstance(scan.get("started_at"), datetime):
        scan["started_at"] = scan["started_at"].isoformat()
    if isinstance(scan.get("ended_at"), datetime):
        scan["ended_at"] = scan["ended_at"].isoformat()
    return scan


@router.delete("/{scan_id}", summary="Delete a scan session and its findings")
async def delete_scan(
    scan_id: str,
    current_user: dict = Depends(get_current_user),
):
    db = get_db()
    user_id = get_user_id(current_user)
    await assert_scan_owned(db, scan_id, user_id)
    result = await db["scan_sessions"].delete_one({"scan_id": scan_id, "user_id": user_id})
    if result.deleted_count == 0:
        raise HTTPException(status_code=404, detail="Scan not found")
    deleted_findings = await db["findings"].delete_many({"scan_id": scan_id})

    await create_audit_log(
        action="SCAN_DELETED",
        details={"scan_id": scan_id, "findings_removed": deleted_findings.deleted_count},
        user_id=user_id,
    )
    return {"message": "Scan deleted successfully"}

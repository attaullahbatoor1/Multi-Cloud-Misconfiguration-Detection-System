"""
Reports router — generates scan reports in JSON and CSV formats.
"""
from fastapi import APIRouter, Depends, Query
from fastapi.responses import StreamingResponse

from app.services import report_service
from app.auth.dependencies import get_current_user
from app.auth.user_scope import get_user_id

router = APIRouter()


@router.get("/", summary="Generate a scan report (JSON summary)")
async def get_report(
    scan_id: str = Query(..., description="Scan ID to report on"),
    current_user: dict = Depends(get_current_user),
):
    return await report_service.get_report(scan_id, get_user_id(current_user))


@router.get("/export", summary="Export findings as CSV (streaming)")
async def export_findings_csv(
    scan_id: str = Query(..., description="Scan ID to export"),
    current_user: dict = Depends(get_current_user),
):
    user_id = get_user_id(current_user)
    await report_service.validate_scan_for_export(scan_id, user_id)
    filename = f"findings_{scan_id[:8]}.csv"
    return StreamingResponse(
        report_service.csv_stream(scan_id, user_id),
        media_type="text/csv",
        headers={"Content-Disposition": f"attachment; filename={filename}"},
    )

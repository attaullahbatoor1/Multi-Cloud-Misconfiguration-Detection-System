"""
Dashboard router — aggregated metrics for the risk dashboard.
"""
from fastapi import APIRouter, Depends, Query
from app.services.dashboard_service import get_dashboard_summary
from app.auth.dependencies import get_current_user
from app.auth.user_scope import get_user_id

router = APIRouter()


@router.get("/", summary="Get aggregated dashboard metrics")
async def dashboard_metrics(
    scan_id: str = Query(None, description="Scope metrics to a specific scan"),
    current_user: dict = Depends(get_current_user),
):
    return await get_dashboard_summary(get_user_id(current_user), scan_id=scan_id)

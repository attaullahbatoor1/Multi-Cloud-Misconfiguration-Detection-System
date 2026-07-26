from fastapi import APIRouter, Depends, Query
from app.services.audit_service import get_audit_logs as fetch_audit_logs
from app.auth.dependencies import get_current_user
from app.auth.user_scope import get_user_id

router = APIRouter()


@router.get("/", summary="Query audit logs with optional action filter and pagination")
async def get_audit_logs(
    action: str = None,
    skip: int = Query(0, ge=0, description="Number of records to skip"),
    limit: int = Query(100, ge=1, le=500, description="Max records to return"),
    current_user: dict = Depends(get_current_user),
):
    return await fetch_audit_logs(
        user_id=get_user_id(current_user),
        action=action,
        skip=skip,
        limit=limit,
    )

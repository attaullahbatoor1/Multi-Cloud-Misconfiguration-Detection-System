from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel
from app.schemas.finding import FindingStatus
from app.services import finding_service, remediation_service
from app.auth.dependencies import get_current_user
from app.auth.user_scope import get_user_id

router = APIRouter()


class UpdateFindingRequest(BaseModel):
    """Only allow updating the status field — prevents arbitrary field injection."""
    status: FindingStatus


@router.get("/", summary="Get findings with optional filters and pagination")
async def get_findings(
    scan_id: str = None,
    severity: str = None,
    provider: str = None,
    category: str = None,
    status: str = None,
    search: str = None,
    skip: int = Query(0, ge=0, description="Number of records to skip"),
    limit: int = Query(50, ge=1, le=500, description="Max records to return"),
    current_user: dict = Depends(get_current_user),
):
    return await finding_service.list_findings(
        get_user_id(current_user),
        scan_id, severity, provider, category, status, search, skip, limit,
    )


@router.get("/{finding_id}", summary="Get one finding by ID")
async def get_finding(
    finding_id: str,
    current_user: dict = Depends(get_current_user),
):
    return await finding_service.get_finding(finding_id, get_user_id(current_user))


@router.patch("/{finding_id}", summary="Update finding status")
async def update_finding(
    finding_id: str,
    data: UpdateFindingRequest,
    current_user: dict = Depends(get_current_user),
):
    return await finding_service.update_finding_status(
        finding_id, data.status, get_user_id(current_user),
    )


@router.post("/{finding_id}/remediate", summary="Remediate a supported storage finding")
async def remediate_finding(
    finding_id: str,
    current_user: dict = Depends(get_current_user),
):
    try:
        return await remediation_service.remediate_finding(finding_id, get_user_id(current_user))
    except remediation_service.RemediationPreconditionError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

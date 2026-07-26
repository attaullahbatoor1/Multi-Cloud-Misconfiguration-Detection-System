from fastapi import APIRouter, Depends, Query
from app.schemas.account import AccountCreate, AccountListResponse
from app.services import account_service
from app.auth.dependencies import get_current_user
from app.auth.user_scope import get_user_id

router = APIRouter()


@router.get("/", response_model=AccountListResponse, summary="List cloud accounts")
async def get_accounts(
    skip: int = Query(0, ge=0, description="Number of records to skip"),
    limit: int = Query(50, ge=1, le=200, description="Max records to return"),
    current_user: dict = Depends(get_current_user),
):
    return await account_service.list_accounts(get_user_id(current_user), skip, limit)


@router.post("/", response_model=dict, summary="Add a new cloud account")
async def add_account(
    data: AccountCreate,
    current_user: dict = Depends(get_current_user),
):
    return await account_service.add_account(data, get_user_id(current_user))


@router.post("/{account_id}/validate", summary="Validate cloud credentials")
async def validate_account(
    account_id: str,
    current_user: dict = Depends(get_current_user),
):
    return await account_service.validate_account(account_id, get_user_id(current_user))


@router.delete("/{account_id}", summary="Delete a cloud account")
async def delete_account(
    account_id: str,
    current_user: dict = Depends(get_current_user),
):
    return await account_service.delete_account(account_id, get_user_id(current_user))

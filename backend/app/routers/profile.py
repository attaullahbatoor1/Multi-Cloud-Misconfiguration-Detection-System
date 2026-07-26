"""
User profile router - get profile, update profile, change password.
"""
import logging
from datetime import datetime, timezone
from typing import Dict, Any

from fastapi import APIRouter, HTTPException, status, Depends
from bson import ObjectId

from app.auth.dependencies import get_current_user
from app.auth.password import hash_password_async, verify_password_async
from app.auth.rate_limit import clear_rate_limit
from app.models.user import (
    ProfileUpdateRequest,
    PasswordChangeRequest,
    UserResponse,
)
from app.database import get_db

logger = logging.getLogger("multi_cloud_mds")
router = APIRouter(tags=["profile"])


@router.get("/profile", response_model=Dict[str, Any])
async def get_profile(current_user: dict = Depends(get_current_user)):
    """
    Get current user's profile information.
    
    Args:
        current_user: Current authenticated user from dependency
        
    Returns:
        User profile data
    """
    db = get_db()
    
    # Get cloud accounts count for this user
    accounts_count = await db["cloud_accounts"].count_documents(
        {"user_id": str(current_user["_id"])}
    )
    
    return {
        "id": str(current_user["_id"]),
        "full_name": current_user["full_name"],
        "email": current_user["email"],
        "profile_picture": current_user.get("profile_picture"),
        "cover_photo": current_user.get("cover_photo"),
        "role": current_user.get("role", "user"),
        "created_at": (
            current_user["created_at"].isoformat()
            if isinstance(current_user.get("created_at"), datetime)
            else current_user.get("created_at")
        ),
        "last_login": (
            current_user["last_login"].isoformat()
            if isinstance(current_user.get("last_login"), datetime)
            else current_user.get("last_login")
        ),
        "is_verified": current_user.get("is_verified"),
        "connected_accounts": accounts_count,
    }


@router.put("/profile", response_model=Dict[str, Any])
async def update_profile(
    profile_data: ProfileUpdateRequest,
    current_user: dict = Depends(get_current_user),
):
    """
    Update user profile information.
    
    Args:
        profile_data: Updated profile data (full_name, profile_picture)
        current_user: Current authenticated user from dependency
        
    Returns:
        Updated profile data
    """
    db = get_db()
    
    update_fields = {}
    
    # Update full name if provided
    if profile_data.full_name:
        if len(profile_data.full_name.strip()) < 2:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Full name must be at least 2 characters",
            )
        update_fields["full_name"] = profile_data.full_name.strip()
    
    # Update or remove profile picture when the field is included in the request
    if "profile_picture" in profile_data.model_fields_set:
        if profile_data.profile_picture:
            if len(profile_data.profile_picture) > 5 * 1024 * 1024:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="Profile picture must be less than 5MB",
                )
            update_fields["profile_picture"] = profile_data.profile_picture
        else:
            update_fields["profile_picture"] = None
    
    # Update or remove cover photo when the field is included in the request
    if "cover_photo" in profile_data.model_fields_set:
        if profile_data.cover_photo:
            if len(profile_data.cover_photo) > 10 * 1024 * 1024:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="Cover photo must be less than 10MB",
                )
            update_fields["cover_photo"] = profile_data.cover_photo
        else:
            update_fields["cover_photo"] = None

    if not update_fields:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="No fields to update",
        )
    
    # Update user in database
    try:
        result = await db["users"].update_one(
            {"_id": current_user["_id"]},
            {"$set": update_fields},
        )
        
        if result.matched_count == 0:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="User not found",
            )
    except Exception as e:
        logger.error(f"Error updating profile: {str(e)}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Error updating profile",
        )
    
    # Get updated user
    updated_user = await db["users"].find_one({"_id": current_user["_id"]})
    
    # Get cloud accounts count
    accounts_count = await db["cloud_accounts"].count_documents(
        {"user_id": str(updated_user["_id"])}
    )
    
    logger.info(f"Profile updated for user {current_user['email']}")
    
    return {
        "success": True,
        "message": "Profile updated successfully",
        "data": {
            "id": str(updated_user["_id"]),
            "full_name": updated_user["full_name"],
            "email": updated_user["email"],
            "profile_picture": updated_user.get("profile_picture"),
            "cover_photo": updated_user.get("cover_photo"),
            "role": updated_user.get("role", "user"),
            "created_at": updated_user["created_at"],
            "last_login": updated_user.get("last_login"),
            "is_verified": updated_user.get("is_verified"),
            "connected_accounts": accounts_count,
        },
    }


@router.put("/profile/password", response_model=Dict[str, Any])
async def change_password(
    password_data: PasswordChangeRequest,
    current_user: dict = Depends(get_current_user),
):
    """
    Change user password.
    
    Args:
        password_data: Old and new passwords
        current_user: Current authenticated user from dependency
        
    Returns:
        Success message
    """
    db = get_db()
    
    # Validate new password
    if len(password_data.new_password) < 8:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Password must be at least 8 characters long",
        )
    
    # Validate passwords match
    if password_data.new_password != password_data.confirm_password:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="New passwords do not match",
        )
    
    # Verify old password
    if not await verify_password_async(password_data.old_password, current_user["hashed_password"]):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect old password",
        )
    
    # Check if new password is same as old password
    if await verify_password_async(password_data.new_password, current_user["hashed_password"]):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="New password must be different from old password",
        )
    
    # Update password
    try:
        await db["users"].update_one(
            {"_id": current_user["_id"]},
            {
                "$set": {
                    "hashed_password": await hash_password_async(password_data.new_password),
                    "refresh_token": None,  # Invalidate all sessions
                }
            },
        )
    except Exception as e:
        logger.error(f"Error changing password: {str(e)}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Error changing password",
        )
    
    logger.info(f"Password changed for user {current_user['email']}")
    clear_rate_limit(f"login_{current_user['email']}")

    return {
        "success": True,
        "message": "Password changed successfully. Please login again.",
    }

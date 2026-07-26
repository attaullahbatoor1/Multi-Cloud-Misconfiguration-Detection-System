"""
Authentication router - handles signup, login, OTP verification, password reset.
"""
import logging
import random
import string
import asyncio
from datetime import datetime, timedelta, timezone
from typing import Dict, Any

from fastapi import APIRouter, HTTPException, status, Request
from fastapi.responses import JSONResponse
from bson import ObjectId

from app.auth.password import hash_password_async, verify_password_async
from app.utils.datetime_utils import utc_now, as_utc
from app.models.user import (
    UserCreate,
    UserLogin,
    OTPVerificationRequest,
    ResendOTPRequest,
    PasswordResetRequest,
    PasswordResetConfirm,
    TokenResponse,
    RefreshTokenRequest,
)
from app.database import get_db
from app.config import settings
from app.auth.jwt_handler import create_access_token, create_refresh_token, verify_token
from app.auth.rate_limit import is_rate_limited, record_failed_attempt, clear_rate_limit
from app.services.email_service import send_otp_email, send_password_reset_email

logger = logging.getLogger("multi_cloud_mds")
router = APIRouter(tags=["auth"])


def generate_otp() -> str:
    """Generate a 6-digit OTP."""
    return "".join(random.choices(string.digits, k=6))


def generate_reset_token() -> str:
    """Generate a secure reset token."""
    return "".join(random.choices(string.ascii_letters + string.digits, k=32))


@router.post("/signup", response_model=Dict[str, Any])
async def signup(user_data: UserCreate):
    """
    Register a new user and send OTP email.
    
    Args:
        user_data: User signup data (full_name, email, password)
        
    Returns:
        Success message with email confirmation
    """
    db = get_db()
    
    # Validate password length
    if len(user_data.password) < 8:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Password must be at least 8 characters long",
        )
    
    # Check if email already exists
    existing_user = await db["users"].find_one(
        {"email": user_data.email.lower()}
    )
    if existing_user:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Email already registered",
        )
    
    # Generate OTP
    otp = generate_otp()
    otp_expires_at = utc_now() + timedelta(
        minutes=settings.otp_expire_minutes
    )
    
    # Create user document (not verified yet)
    user_doc = {
        "full_name": user_data.full_name,
        "email": user_data.email.lower(),
        "hashed_password": await hash_password_async(user_data.password),
        "is_verified": False,
        "otp": otp,
        "otp_expires_at": otp_expires_at,
        "reset_token": None,
        "reset_token_expires_at": None,
        "profile_picture": None,
        "role": "user",
        "created_at": utc_now(),
        "last_login": None,
        "refresh_token": None,
    }
    
    # Save user to database
    try:
        result = await db["users"].insert_one(user_doc)
        user_doc["_id"] = result.inserted_id
    except Exception as e:
        logger.error(f"Error creating user: {str(e)}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Error creating user account",
        )
    
    # Send OTP email with timeout so signup never hangs indefinitely
    try:
        email_sent = await asyncio.wait_for(
            send_otp_email(
                email=user_data.email,
                full_name=user_data.full_name,
                otp=otp,
            ),
            timeout=15,
        )
    except asyncio.TimeoutError:
        logger.warning("OTP email timed out for %s, user was still created", user_data.email)
        email_sent = False
    
    if not email_sent:
        logger.warning(f"Failed to send OTP email to {user_data.email}, but user was created. User can still verify manually.")
    
    return {
        "success": True,
        "message": "User registered successfully. Check your email for OTP.",
        "email": user_data.email,
    }


@router.post("/verify-otp", response_model=Dict[str, Any])
async def verify_otp(otp_data: OTPVerificationRequest):
    """
    Verify OTP and activate user account.
    
    Args:
        otp_data: Email and OTP code
        
    Returns:
        Success message
    """
    db = get_db()
    
    # Find user by email
    user = await db["users"].find_one(
        {"email": otp_data.email.lower()}
    )
    
    if not user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found",
        )
    
    # Check if already verified
    if user.get("is_verified"):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Email already verified",
        )
    
    # Check OTP expiry
    if not user.get("otp_expires_at") or datetime.now(timezone.utc) > as_utc(user["otp_expires_at"]):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="OTP has expired. Request a new one.",
        )
    
    # Verify OTP
    if user.get("otp") != otp_data.otp:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid OTP",
        )
    
    # Mark user as verified and clear OTP
    await db["users"].update_one(
        {"_id": user["_id"]},
        {
            "$set": {
                "is_verified": True,
                "otp": None,
                "otp_expires_at": None,
            }
        },
    )
    
    logger.info(f"User {otp_data.email} verified successfully")
    
    return {
        "success": True,
        "message": "Email verified successfully. You can now login.",
    }


@router.post("/resend-otp", response_model=Dict[str, Any])
async def resend_otp(otp_request: ResendOTPRequest):
    """
    Resend OTP email to user.
    
    Args:
        otp_request: User email
        
    Returns:
        Success message
    """
    db = get_db()
    
    # Find user by email
    user = await db["users"].find_one(
        {"email": otp_request.email.lower()}
    )
    
    if not user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found",
        )
    
    # Check if already verified
    if user.get("is_verified"):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Email already verified",
        )
    
    # Generate new OTP
    otp = generate_otp()
    otp_expires_at = utc_now() + timedelta(
        minutes=settings.otp_expire_minutes
    )
    
    # Update user OTP
    await db["users"].update_one(
        {"_id": user["_id"]},
        {
            "$set": {
                "otp": otp,
                "otp_expires_at": otp_expires_at,
            }
        },
    )
    
    # Send OTP email
    email_sent = await send_otp_email(
        email=otp_request.email,
        full_name=user["full_name"],
        otp=otp,
    )
    
    if not email_sent:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to send OTP email. Please try again.",
        )
    
    return {
        "success": True,
        "message": "OTP resent to your email",
    }


@router.post("/login", response_model=TokenResponse)
async def login(credentials: UserLogin, request: Request):
    """
    User login with email and password.
    
    Args:
        credentials: Email and password
        request: FastAPI request object for rate limiting
        
    Returns:
        Access token and refresh token
    """
    db = get_db()
    email = credentials.email.strip().lower()
    rate_key = f"login_{email}"

    if is_rate_limited(rate_key):
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many login attempts. Try again in 15 minutes.",
        )

    # Find user by email
    user = await db["users"].find_one({"email": email})

    password_valid = (
        user
        and await verify_password_async(credentials.password, user["hashed_password"])
    )
    if not password_valid:
        record_failed_attempt(rate_key)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password",
        )

    clear_rate_limit(rate_key)
    
    # Check if user is verified
    if not user.get("is_verified"):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Email not verified. Please verify your email first.",
        )
    
    # Create tokens
    user_id_str = str(user["_id"])
    access_token = create_access_token(user_id_str, user["email"])
    refresh_token = create_refresh_token(user_id_str)
    
    # Save refresh token to database
    await db["users"].update_one(
        {"_id": user["_id"]},
        {
            "$set": {
                "refresh_token": refresh_token,
                "last_login": utc_now(),
            }
        },
    )
    
    logger.info(f"User {credentials.email} logged in successfully")
    
    return TokenResponse(
        access_token=access_token,
        refresh_token=refresh_token,
        token_type="bearer",
        expires_in=settings.access_token_expire_minutes * 60,
    )


@router.post("/logout", response_model=Dict[str, Any])
async def logout(refresh_token_request: RefreshTokenRequest):
    """
    User logout - invalidate refresh token.
    
    Args:
        refresh_token_request: Refresh token to invalidate
        
    Returns:
        Success message
    """
    db = get_db()
    
    # Verify refresh token and get user
    payload = verify_token(refresh_token_request.refresh_token)
    if not payload or payload.get("type") != "refresh":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid refresh token",
        )
    
    user_id = payload.get("sub")
    if not user_id:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid token payload",
        )
    
    # Clear refresh token from database
    try:
        await db["users"].update_one(
            {"_id": ObjectId(user_id)},
            {"$set": {"refresh_token": None}},
        )
    except Exception as e:
        logger.error(f"Error during logout: {str(e)}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Error during logout",
        )
    
    logger.info(f"User {user_id} logged out successfully")
    
    return {"success": True, "message": "Logged out successfully"}


@router.post("/refresh", response_model=TokenResponse)
async def refresh_access_token(refresh_token_request: RefreshTokenRequest):
    """
    Refresh access token using refresh token.
    
    Args:
        refresh_token_request: Valid refresh token
        
    Returns:
        New access token and refresh token
    """
    db = get_db()
    
    # Verify refresh token
    payload = verify_token(refresh_token_request.refresh_token)
    if not payload or payload.get("type") != "refresh":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid refresh token",
        )
    
    user_id = payload.get("sub")
    
    # Get user from database
    try:
        user = await db["users"].find_one({"_id": ObjectId(user_id)})
    except Exception:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User not found",
        )
    
    if not user or not user.get("is_verified"):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid user or account not verified",
        )
    
    # Verify refresh token matches database
    if user.get("refresh_token") != refresh_token_request.refresh_token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Refresh token has been revoked",
        )
    
    # Create new access token
    access_token = create_access_token(user_id, user["email"])
    
    # Optionally create new refresh token (rotate)
    new_refresh_token = create_refresh_token(user_id)
    await db["users"].update_one(
        {"_id": user["_id"]},
        {"$set": {"refresh_token": new_refresh_token}},
    )
    
    return TokenResponse(
        access_token=access_token,
        refresh_token=new_refresh_token,
        token_type="bearer",
        expires_in=settings.access_token_expire_minutes * 60,
    )


@router.post("/forgot-password", response_model=Dict[str, Any])
async def forgot_password(password_request: PasswordResetRequest):
    """
    Send password reset email.
    
    Args:
        password_request: User email
        
    Returns:
        Success message
    """
    db = get_db()
    
    # Find user by email
    user = await db["users"].find_one(
        {"email": password_request.email.lower()}
    )
    
    if not user:
        # Don't reveal if email exists (security best practice)
        return {
            "success": True,
            "message": "If email exists, password reset link has been sent",
        }
    
    # Generate reset token
    reset_token = generate_reset_token()
    reset_token_expires_at = utc_now() + timedelta(
        minutes=settings.reset_token_expire_minutes
    )
    
    # Save reset token to database
    await db["users"].update_one(
        {"_id": user["_id"]},
        {
            "$set": {
                "reset_token": reset_token,
                "reset_token_expires_at": reset_token_expires_at,
            }
        },
    )
    
    # Send reset email
    email_sent = await send_password_reset_email(
        email=password_request.email,
        full_name=user["full_name"],
        reset_token=reset_token,
    )
    
    if not email_sent:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to send password reset email",
        )
    
    return {
        "success": True,
        "message": "Password reset email sent successfully",
    }


@router.post("/reset-password", response_model=Dict[str, Any])
async def reset_password(reset_data: PasswordResetConfirm):
    """
    Reset user password.
    
    Args:
        reset_data: Reset token and new password
        
    Returns:
        Success message
    """
    db = get_db()
    
    # Validate passwords match
    if reset_data.new_password != reset_data.confirm_password:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Passwords do not match",
        )
    
    # Validate password length
    if len(reset_data.new_password) < 8:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Password must be at least 8 characters long",
        )
    
    # Find user by reset token
    user = await db["users"].find_one(
        {"reset_token": reset_data.reset_token}
    )
    
    if not user:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid reset token",
        )
    
    # Check token expiry
    if not user.get("reset_token_expires_at") or datetime.now(timezone.utc) > as_utc(user["reset_token_expires_at"]):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Reset token has expired",
        )
    
    # Update password and clear reset token
    await db["users"].update_one(
        {"_id": user["_id"]},
        {
            "$set": {
                "hashed_password": await hash_password_async(reset_data.new_password),
                "reset_token": None,
                "reset_token_expires_at": None,
            }
        },
    )
    
    logger.info(f"Password reset for user {user['email']}")
    clear_rate_limit(f"login_{user['email']}")

    return {
        "success": True,
        "message": "Password reset successfully. You can now login.",
    }

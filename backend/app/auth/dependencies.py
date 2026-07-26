"""
FastAPI dependency injection for protected routes.
"""
import logging
from typing import Optional

from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials

from app.auth.jwt_handler import extract_user_id_from_token
from app.database import get_db
from bson import ObjectId

logger = logging.getLogger("multi_cloud_mds")
security = HTTPBearer()


async def get_current_user(
    credentials: HTTPAuthorizationCredentials = Depends(security),
) -> dict:
    """
    Dependency to extract and validate JWT token from request.
    Raises HTTPException if token is invalid or expired.
    
    Args:
        credentials: HTTP Bearer token from request header
        
    Returns:
        User dict from MongoDB
        
    Raises:
        HTTPException: If token is invalid, expired, or user not found
    """
    token = credentials.credentials
    
    user_id = extract_user_id_from_token(token)
    if not user_id:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired token",
            headers={"WWW-Authenticate": "Bearer"},
        )
    
    # Fetch user from database
    db = get_db()
    try:
        user = await db["users"].find_one({"_id": ObjectId(user_id)})
    except Exception as e:
        logger.error(f"Error fetching user: {str(e)}")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User not found",
        )
    
    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User not found",
        )
    
    # Check if user is verified
    if not user.get("is_verified"):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="User account not verified",
        )
    
    return user


async def get_current_user_optional(
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(security),
) -> Optional[dict]:
    """
    Optional dependency for routes that work both authenticated and unauthenticated.
    
    Args:
        credentials: HTTP Bearer token from request header (optional)
        
    Returns:
        User dict if authenticated, None otherwise
    """
    if not credentials:
        return None
    
    token = credentials.credentials
    user_id = extract_user_id_from_token(token)
    
    if not user_id:
        return None
    
    db = get_db()
    try:
        user = await db["users"].find_one({"_id": ObjectId(user_id)})
        return user if user and user.get("is_verified") else None
    except Exception:
        return None

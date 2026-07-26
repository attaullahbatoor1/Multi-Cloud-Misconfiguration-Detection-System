"""
User model for MongoDB using Motor (async driver).
"""
from datetime import datetime
from typing import Optional
from pydantic import BaseModel, EmailStr, Field, field_validator


class UserBase(BaseModel):
    """Base user schema with common fields."""
    full_name: str
    email: EmailStr


class UserCreate(UserBase):
    """Schema for user signup."""
    password: str
    
    @field_validator('password')
    @classmethod
    def validate_password(cls, v: str) -> str:
        """Validate password length (bcrypt max is 72 bytes)."""
        if len(v.encode('utf-8')) > 72:
            raise ValueError('Password must be 72 bytes or less')
        if len(v) < 8:
            raise ValueError('Password must be at least 8 characters')
        return v


class UserLogin(BaseModel):
    """Schema for login."""
    email: EmailStr
    password: str


class UserResponse(UserBase):
    """Schema for user response (no password)."""
    id: Optional[str] = Field(None, alias="_id")
    is_verified: bool
    role: str
    created_at: datetime
    last_login: Optional[datetime] = None
    profile_picture: Optional[str] = None
    cover_photo: Optional[str] = None

    class Config:
        populate_by_name = True


class UserInDB(UserBase):
    """Internal user schema as stored in MongoDB."""
    id: Optional[str] = Field(None, alias="_id")
    hashed_password: str
    is_verified: bool = False
    otp: Optional[str] = None
    otp_expires_at: Optional[datetime] = None
    reset_token: Optional[str] = None
    reset_token_expires_at: Optional[datetime] = None
    profile_picture: Optional[str] = None
    cover_photo: Optional[str] = None
    role: str = "user"
    created_at: datetime
    last_login: Optional[datetime] = None
    refresh_token: Optional[str] = None

    class Config:
        populate_by_name = True


class ProfileUpdateRequest(BaseModel):
    """Schema for updating user profile."""
    full_name: Optional[str] = None
    profile_picture: Optional[str] = None
    cover_photo: Optional[str] = None


class PasswordChangeRequest(BaseModel):
    """Schema for password change."""
    old_password: str
    new_password: str
    confirm_password: str
    
    @field_validator('new_password')
    @classmethod
    def validate_new_password(cls, v: str) -> str:
        """Validate new password length (bcrypt max is 72 bytes)."""
        if len(v.encode('utf-8')) > 72:
            raise ValueError('Password must be 72 bytes or less')
        if len(v) < 8:
            raise ValueError('Password must be at least 8 characters')
        return v


class PasswordResetRequest(BaseModel):
    """Schema for password reset."""
    email: EmailStr


class PasswordResetConfirm(BaseModel):
    """Schema for confirming password reset."""
    reset_token: str
    new_password: str
    confirm_password: str
    
    @field_validator('new_password')
    @classmethod
    def validate_new_password(cls, v: str) -> str:
        """Validate new password length (bcrypt max is 72 bytes)."""
        if len(v.encode('utf-8')) > 72:
            raise ValueError('Password must be 72 bytes or less')
        if len(v) < 8:
            raise ValueError('Password must be at least 8 characters')
        return v


class OTPVerificationRequest(BaseModel):
    """Schema for OTP verification."""
    email: EmailStr
    otp: str


class ResendOTPRequest(BaseModel):
    """Schema for resending OTP."""
    email: EmailStr


class TokenResponse(BaseModel):
    """Schema for token response."""
    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    expires_in: int


class RefreshTokenRequest(BaseModel):
    """Schema for token refresh."""
    refresh_token: str


class TokenData(BaseModel):
    """Token payload data."""
    sub: str  # user_id
    email: str
    exp: int

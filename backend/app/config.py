from pydantic_settings import BaseSettings, SettingsConfigDict
from pydantic import field_validator


class Settings(BaseSettings):
    """
    Central configuration loaded from environment variables or a .env file.
    Never hardcode secrets — always use this class.
    """
    # MongoDB
    mongodb_uri: str = "mongodb://localhost:27017"
    mongodb_db_name: str = "multi_cloud_mds"

    # AWS (used by aws_connector.py as fallback; prefer IAM roles / env vars)
    aws_access_key_id: str = ""
    aws_secret_access_key: str = ""
    aws_default_region: str = "us-east-1"

    # Azure (Service Principal credentials)
    azure_tenant_id: str = ""
    azure_client_id: str = ""
    azure_client_secret: str = ""
    azure_subscription_id: str = ""

    # App
    app_env: str = "development"
    app_secret_key: str = "dev-secret-key-min-16-characters-change-in-production"

    # CORS — comma-separated origins allowed to call this API
    cors_origins: str = "http://localhost:3000"

    # Encryption — used by utils/encryption.py to encrypt stored credentials
    # Must be exactly 32 characters (AES-256). Set this in your .env file.
    credentials_encryption_key: str = "0123456789abcdef0123456789abcdef"

    # JWT Authentication
    jwt_secret_key: str = "dev-jwt-secret-key-change-in-production-min-16-characters"
    jwt_algorithm: str = "HS256"
    jwt_expire_minutes: int = 60  # Matches .env variable
    access_token_expire_minutes: int = 30
    refresh_token_expire_days: int = 7

    # OTP Configuration
    otp_expire_minutes: int = 10
    reset_token_expire_minutes: int = 15

    # Email Configuration (SMTP)
    mail_server: str = "smtp.gmail.com"
    mail_port: int = 587
    mail_username: str = ""
    mail_password: str = ""
    mail_from: str = ""
    mail_starttls: bool = True
    mail_ssl_tls: bool = False
    use_credentials: bool = True
    validate_certs: bool = True

    # Admin credentials (for initial setup — change in production)
    admin_username: str = "admin"
    admin_password: str = ""

    @field_validator("credentials_encryption_key")
    @classmethod
    def validate_encryption_key(cls, v: str) -> str:
        if len(v) < 32:
            raise ValueError("CREDENTIALS_ENCRYPTION_KEY must be at least 32 characters")
        return v

    @field_validator("app_secret_key", "jwt_secret_key")
    @classmethod
    def validate_secret_keys(cls, v: str) -> str:
        if len(v) < 16:
            raise ValueError("Secret keys must be at least 16 characters")
        return v

    model_config = SettingsConfigDict(env_file=".env", extra="allow")


# Singleton — import this across the app
settings = Settings()

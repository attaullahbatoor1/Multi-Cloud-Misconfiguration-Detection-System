"""
Email service for sending OTP and password reset emails.
Uses fastapi-mail library for SMTP communication.
"""
import logging
from typing import Optional

from fastapi_mail import FastMail, MessageSchema, ConnectionConfig, MessageType
from app.config import settings

logger = logging.getLogger("multi_cloud_mds")


def get_email_config() -> Optional[ConnectionConfig]:
    """
    Create email configuration if settings are complete.
    Returns None if email settings are not configured.
    """
    if not all([settings.mail_server, settings.mail_username, settings.mail_password, settings.mail_from]):
        logger.warning("Email service not configured. Verify MAIL_SERVER, MAIL_USERNAME, MAIL_PASSWORD, MAIL_FROM in .env")
        return None

    try:
        return ConnectionConfig(
            MAIL_SERVER=settings.mail_server,
            MAIL_PORT=settings.mail_port,
            MAIL_USERNAME=settings.mail_username,
            MAIL_PASSWORD=settings.mail_password,
            MAIL_FROM=settings.mail_from,
            MAIL_STARTTLS=settings.mail_starttls,
            MAIL_SSL_TLS=settings.mail_ssl_tls,
            USE_CREDENTIALS=settings.use_credentials,
            VALIDATE_CERTS=settings.validate_certs,
        )
    except Exception as e:
        logger.error("Failed to create email configuration: %s", e)
        return None


async def send_otp_email(
    email: str,
    full_name: str,
    otp: str,
) -> bool:
    """
    Send OTP verification email.
    
    Args:
        email: Recipient email address
        full_name: Recipient's full name
        otp: 6-digit OTP code
        
    Returns:
        True if sent successfully, False otherwise
    """
    conf = get_email_config()
    if not conf:
        logger.warning("Email service not configured, skipping OTP email to %s", email)
        return True  # Return True to not block signup, but email won't be sent
    
    try:
        html_content = f"""
        <!DOCTYPE html>
        <html lang="en">
        <head>
            <meta charset="UTF-8">
            <meta name="viewport" content="width=device-width, initial-scale=1.0">
            <title>Verify Your Email</title>
            <style>
                body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Oxygen, Ubuntu, Cantarell, sans-serif; }}
                .container {{ max-width: 600px; margin: 0 auto; padding: 20px; }}
                .header {{ background: linear-gradient(135deg, #667eea 0%, #764ba2 100%); color: white; padding: 40px 20px; text-align: center; border-radius: 8px 8px 0 0; }}
                .content {{ background: #f9f9f9; padding: 40px 20px; border-radius: 0 0 8px 8px; }}
                .otp-box {{ background: white; border: 3px solid #667eea; padding: 30px; margin: 30px 0; text-align: center; border-radius: 8px; }}
                .otp-code {{ font-size: 32px; font-weight: bold; color: #667eea; letter-spacing: 8px; font-family: 'Courier New', monospace; }}
                .otp-expiry {{ color: #666; font-size: 14px; margin-top: 20px; }}
                .footer {{ color: #666; font-size: 12px; text-align: center; margin-top: 30px; }}
                h1 {{ margin: 0; font-size: 24px; }}
                p {{ color: #333; line-height: 1.6; }}
            </style>
        </head>
        <body>
            <div class="container">
                <div class="header">
                    <h1>Email Verification</h1>
                </div>
                <div class="content">
                    <p>Hi {full_name},</p>
                    <p>Thank you for signing up with Multi-Cloud MDS. Please verify your email address by entering the code below:</p>
                    
                    <div class="otp-box">
                        <div class="otp-code">{otp}</div>
                        <div class="otp-expiry">This code expires in 10 minutes</div>
                    </div>
                    
                    <p>If you didn't create this account, please ignore this email.</p>
                    <p>Never share your OTP with anyone.</p>
                    
                    <div class="footer">
                        <p>© 2026 Multi-Cloud Misconfiguration Detection System. All rights reserved.</p>
                    </div>
                </div>
            </div>
        </body>
        </html>
        """
        
        message = MessageSchema(
            subject="Verify Your Email - Multi-Cloud MDS",
            recipients=[email],
            body=html_content,
            subtype=MessageType.html,
        )
        
        fm = FastMail(conf)
        await fm.send_message(message)
        logger.info(f"OTP email sent successfully to {email}")
        return True
        
    except Exception as e:
        logger.error(f"Failed to send OTP email to {email}: {str(e)}")
        return False


async def send_password_reset_email(
    email: str,
    full_name: str,
    reset_token: str,
) -> bool:
    """
    Send password reset email.
    
    Args:
        email: Recipient email address
        full_name: Recipient's full name
        reset_token: Token for password reset
        
    Returns:
        True if sent successfully, False otherwise
    """
    conf = get_email_config()
    if not conf:
        logger.warning("Email service not configured, skipping password reset email to %s", email)
        return True  # Return True to not block password reset, but email won't be sent
    
    try:
        # In production, this would be your actual frontend URL
        reset_url = f"http://localhost:3000/reset-password?token={reset_token}"
        
        html_content = f"""
        <!DOCTYPE html>
        <html lang="en">
        <head>
            <meta charset="UTF-8">
            <meta name="viewport" content="width=device-width, initial-scale=1.0">
            <title>Reset Your Password</title>
            <style>
                body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Oxygen, Ubuntu, Cantarell, sans-serif; }}
                .container {{ max-width: 600px; margin: 0 auto; padding: 20px; }}
                .header {{ background: linear-gradient(135deg, #f093fb 0%, #f5576c 100%); color: white; padding: 40px 20px; text-align: center; border-radius: 8px 8px 0 0; }}
                .content {{ background: #f9f9f9; padding: 40px 20px; border-radius: 0 0 8px 8px; }}
                .reset-box {{ background: white; border: 2px solid #f5576c; padding: 30px; margin: 30px 0; text-align: center; border-radius: 8px; }}
                .reset-button {{ background: linear-gradient(135deg, #f093fb 0%, #f5576c 100%); color: white; padding: 12px 30px; text-decoration: none; border-radius: 4px; display: inline-block; font-weight: bold; }}
                .reset-expiry {{ color: #666; font-size: 14px; margin-top: 20px; }}
                .footer {{ color: #666; font-size: 12px; text-align: center; margin-top: 30px; }}
                h1 {{ margin: 0; font-size: 24px; }}
                p {{ color: #333; line-height: 1.6; }}
            </style>
        </head>
        <body>
            <div class="container">
                <div class="header">
                    <h1>Password Reset Request</h1>
                </div>
                <div class="content">
                    <p>Hi {full_name},</p>
                    <p>We received a request to reset your password. Click the button below to create a new password:</p>
                    
                    <div class="reset-box">
                        <a href="{reset_url}" class="reset-button">Reset Password</a>
                        <div class="reset-expiry">This link expires in 15 minutes</div>
                    </div>
                    
                    <p>If you didn't request this, please ignore this email.</p>
                    <p>For security reasons, never share this link with anyone.</p>
                    
                    <div class="footer">
                        <p>© 2026 Multi-Cloud Misconfiguration Detection System. All rights reserved.</p>
                    </div>
                </div>
            </div>
        </body>
        </html>
        """
        
        message = MessageSchema(
            subject="Reset Your Password - Multi-Cloud MDS",
            recipients=[email],
            body=html_content,
            subtype=MessageType.html,
        )
        
        fm = FastMail(conf)
        await fm.send_message(message)
        logger.info(f"Password reset email sent successfully to {email}")
        return True
        
    except Exception as e:
        logger.error(f"Failed to send password reset email to {email}: {str(e)}")
        return False

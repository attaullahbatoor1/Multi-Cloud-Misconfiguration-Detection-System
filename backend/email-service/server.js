const express = require('express');
const nodemailer = require('nodemailer');
const cors = require('cors');
require('dotenv').config();

const app = express();
const PORT = process.env.PORT || 3001;

// Middleware
app.use(express.json());
app.use(cors());

// Configure email transporter
const transporter = nodemailer.createTransport({
  host: process.env.MAIL_SERVER || 'smtp.gmail.com',
  port: parseInt(process.env.MAIL_PORT || 587),
  secure: false, // Use TLS (not SSL)
  auth: {
    user: process.env.EMAIL_USER,
    pass: process.env.EMAIL_PASS,
  },
});

// Test email connection
transporter.verify((error, success) => {
  if (error) {
    console.error('Email configuration error:', error);
  } else {
    console.log('Email service ready:', success);
  }
});

/**
 * POST /send-otp
 * Send OTP verification email
 */
app.post('/send-otp', async (req, res) => {
  try {
    const { email, full_name, otp } = req.body;

    if (!email || !full_name || !otp) {
      return res.status(400).json({
        success: false,
        message: 'Missing required fields: email, full_name, otp',
      });
    }

    const htmlContent = `
      <!DOCTYPE html>
      <html lang="en">
      <head>
        <meta charset="UTF-8">
        <meta name="viewport" content="width=device-width, initial-scale=1.0">
        <title>Verify Your Email</title>
        <style>
          body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Oxygen, Ubuntu, Cantarell, sans-serif; }
          .container { max-width: 600px; margin: 0 auto; padding: 20px; }
          .header { background: linear-gradient(135deg, #667eea 0%, #764ba2 100%); color: white; padding: 40px 20px; text-align: center; border-radius: 8px 8px 0 0; }
          .content { background: #f9f9f9; padding: 40px 20px; border-radius: 0 0 8px 8px; }
          .otp-box { background: white; border: 3px solid #667eea; padding: 30px; margin: 30px 0; text-align: center; border-radius: 8px; }
          .otp-code { font-size: 32px; font-weight: bold; color: #667eea; letter-spacing: 8px; font-family: 'Courier New', monospace; }
          .otp-expiry { color: #666; font-size: 14px; margin-top: 20px; }
          .footer { color: #666; font-size: 12px; text-align: center; margin-top: 30px; }
          h1 { margin: 0; font-size: 24px; }
          p { color: #333; line-height: 1.6; }
        </style>
      </head>
      <body>
        <div class="container">
          <div class="header">
            <h1>Email Verification</h1>
          </div>
          <div class="content">
            <p>Hi ${full_name},</p>
            <p>Thank you for signing up with Multi-Cloud MDS. Please verify your email address by entering the code below:</p>
            
            <div class="otp-box">
              <div class="otp-code">${otp}</div>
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
    `;

    const mailOptions = {
      from: process.env.EMAIL_USER,
      to: email,
      subject: 'Verify Your Email - Multi-Cloud MDS',
      html: htmlContent,
    };

    await transporter.sendMail(mailOptions);

    res.json({
      success: true,
      message: 'OTP email sent successfully',
    });
  } catch (error) {
    console.error('Error sending OTP email:', error);
    res.status(500).json({
      success: false,
      message: 'Failed to send OTP email',
      error: error.message,
    });
  }
});

/**
 * POST /send-reset
 * Send password reset email
 */
app.post('/send-reset', async (req, res) => {
  try {
    const { email, full_name, reset_token } = req.body;

    if (!email || !full_name || !reset_token) {
      return res.status(400).json({
        success: false,
        message: 'Missing required fields: email, full_name, reset_token',
      });
    }

    const resetUrl = `http://localhost:3000/reset-password?token=${reset_token}`;

    const htmlContent = `
      <!DOCTYPE html>
      <html lang="en">
      <head>
        <meta charset="UTF-8">
        <meta name="viewport" content="width=device-width, initial-scale=1.0">
        <title>Reset Your Password</title>
        <style>
          body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Oxygen, Ubuntu, Cantarell, sans-serif; }
          .container { max-width: 600px; margin: 0 auto; padding: 20px; }
          .header { background: linear-gradient(135deg, #f093fb 0%, #f5576c 100%); color: white; padding: 40px 20px; text-align: center; border-radius: 8px 8px 0 0; }
          .content { background: #f9f9f9; padding: 40px 20px; border-radius: 0 0 8px 8px; }
          .reset-box { background: white; border: 2px solid #f5576c; padding: 30px; margin: 30px 0; text-align: center; border-radius: 8px; }
          .reset-button { background: linear-gradient(135deg, #f093fb 0%, #f5576c 100%); color: white; padding: 12px 30px; text-decoration: none; border-radius: 4px; display: inline-block; font-weight: bold; }
          .reset-expiry { color: #666; font-size: 14px; margin-top: 20px; }
          .footer { color: #666; font-size: 12px; text-align: center; margin-top: 30px; }
          h1 { margin: 0; font-size: 24px; }
          p { color: #333; line-height: 1.6; }
        </style>
      </head>
      <body>
        <div class="container">
          <div class="header">
            <h1>Password Reset Request</h1>
          </div>
          <div class="content">
            <p>Hi ${full_name},</p>
            <p>We received a request to reset your password. Click the button below to create a new password:</p>
            
            <div class="reset-box">
              <a href="${resetUrl}" class="reset-button">Reset Password</a>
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
    `;

    const mailOptions = {
      from: process.env.EMAIL_USER,
      to: email,
      subject: 'Reset Your Password - Multi-Cloud MDS',
      html: htmlContent,
    };

    await transporter.sendMail(mailOptions);

    res.json({
      success: true,
      message: 'Password reset email sent successfully',
    });
  } catch (error) {
    console.error('Error sending password reset email:', error);
    res.status(500).json({
      success: false,
      message: 'Failed to send password reset email',
      error: error.message,
    });
  }
});

/**
 * GET /health
 * Health check endpoint
 */
app.get('/health', (req, res) => {
  res.json({ status: 'ok', service: 'email-service' });
});

// Start server
app.listen(PORT, () => {
  console.log(`Email service running on port ${PORT}`);
});

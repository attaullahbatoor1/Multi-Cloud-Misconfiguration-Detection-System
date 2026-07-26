import React, { useState } from 'react';
import { useNavigate, Link } from 'react-router-dom';
import { toast } from 'react-toastify';
import { useAuth } from '../../context/AuthContext';
import './AuthPages.css';

const ForgotPasswordPage = () => {
  const [email, setEmail] = useState('');
  const [isLoading, setIsLoading] = useState(false);
  const [isSent, setIsSent] = useState(false);
  const [error, setError] = useState('');

  const { forgotPassword } = useAuth();
  const navigate = useNavigate();

  const validateEmail = () => {
    if (!email.trim()) {
      setError('Email is required');
      return false;
    }
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      setError('Invalid email format');
      return false;
    }
    setError('');
    return true;
  };

  const handleSubmit = async (e) => {
    e.preventDefault();

    if (!validateEmail()) {
      return;
    }

    setIsLoading(true);

    try {
      const result = await forgotPassword(email);

      if (result.success) {
        setIsSent(true);
        toast.success('Password reset email sent! Check your inbox.');
      } else {
        toast.error(result.error || 'Failed to send reset email');
      }
    } catch (error) {
      toast.error('An error occurred. Please try again.');
    } finally {
      setIsLoading(false);
    }
  };

  const handleChange = (e) => {
    setEmail(e.target.value);
    if (error) setError('');
  };

  if (isSent) {
    return (
      <div className="auth-page forgot-password-page">
        <div className="auth-container">
          <div className="auth-branding">
            <div className="branding-content">
              <h1>Password Reset</h1>
              <p>Check your email to reset your password</p>
              <div className="verification-icon">📧</div>
            </div>
          </div>

          <div className="auth-form-section">
            <div className="form-wrapper">
              <div className="success-message">
                <div className="success-icon">✓</div>
                <h2>Email Sent!</h2>
                <p>We've sent a password reset link to:</p>
                <p className="email-highlight">{email}</p>
                <p>Click the link in the email to reset your password. The link expires in 15 minutes.</p>

                <button
                  type="button"
                  className="btn-primary"
                  onClick={() => navigate('/login')}
                >
                  Back to Login
                </button>

                <p className="resend-text">
                  Didn't receive an email?{' '}
                  <button
                    type="button"
                    className="btn-link"
                    onClick={() => {
                      setIsSent(false);
                      setEmail('');
                    }}
                  >
                    Try again
                  </button>
                </p>
              </div>
            </div>
          </div>
        </div>
      </div>
    );
  }

  return (
    <div className="auth-page forgot-password-page">
      <div className="auth-container">
        <div className="auth-branding">
          <div className="branding-content">
            <h1>Reset Password</h1>
            <p>We'll help you get back into your account</p>
            <div className="verification-icon">🔐</div>
          </div>
        </div>

        <div className="auth-form-section">
          <div className="form-wrapper">
            <div className="form-header">
              <h2>Forgot Your Password?</h2>
              <p>Enter your email address and we'll send you a link to reset your password.</p>
            </div>

            <form onSubmit={handleSubmit} className="auth-form">
              <div className="form-group">
                <label htmlFor="email">Email Address</label>
                <input
                  type="email"
                  id="email"
                  value={email}
                  onChange={handleChange}
                  placeholder="you@example.com"
                  disabled={isLoading}
                />
                {error && <span className="error-message">{error}</span>}
              </div>

              <button
                type="submit"
                className="btn-primary btn-submit"
                disabled={isLoading}
              >
                {isLoading ? 'Sending...' : 'Send Reset Link'}
              </button>
            </form>

            <div className="form-footer">
              <p>
                Remember your password?{' '}
                <Link to="/login" className="link">
                  Sign in
                </Link>
              </p>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};

export default ForgotPasswordPage;

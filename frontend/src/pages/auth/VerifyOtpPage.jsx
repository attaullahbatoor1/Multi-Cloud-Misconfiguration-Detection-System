import React, { useState, useEffect, useRef } from 'react';
import { useNavigate, useLocation } from 'react-router-dom';
import { toast } from 'react-toastify';
import { useAuth } from '../../context/AuthContext';
import './AuthPages.css';

const VerifyOtpPage = () => {
  const [otp, setOtp] = useState(['', '', '', '', '', '']);
  const [isLoading, setIsLoading] = useState(false);
  const [timeLeft, setTimeLeft] = useState(600); // 10 minutes in seconds
  const [canResend, setCanResend] = useState(false);
  const [isValid, setIsValid] = useState(false);
  const inputRefs = useRef([]);

  const { verifyOtp, resendOtp } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();
  const email = location.state?.email || '';

  // Check if email is provided, redirect if not
  useEffect(() => {
    if (!email) {
      navigate('/signup');
    } else {
      setIsValid(true);
    }
  }, [email, navigate]);

  // Countdown timer
  useEffect(() => {
    if (!isValid || timeLeft <= 0) {
      setCanResend(true);
      return;
    }

    const timer = setInterval(() => {
      setTimeLeft((prev) => prev - 1);
    }, 1000);

    return () => clearInterval(timer);
  }, [isValid, timeLeft]);

  // Auto-focus next input
  const handleOtpChange = (index, value) => {
    if (!/^\d*$/.test(value)) return;

    const newOtp = [...otp];
    newOtp[index] = value.slice(-1);
    setOtp(newOtp);

    if (value && index < 5) {
      inputRefs.current[index + 1]?.focus();
    }
  };

  const handleKeyDown = (index, e) => {
    if (e.key === 'Backspace' && !otp[index] && index > 0) {
      inputRefs.current[index - 1]?.focus();
    }
  };

  const handlePaste = (e) => {
    e.preventDefault();
    const pastedData = e.clipboardData.getData('text');
    const pastedNumbers = pastedData.replace(/\D/g, '').split('').slice(0, 6);

    if (pastedNumbers.length > 0) {
      const newOtp = [...otp];
      pastedNumbers.forEach((num, idx) => {
        if (idx < 6) newOtp[idx] = num;
      });
      setOtp(newOtp);

      if (pastedNumbers.length === 6) {
        inputRefs.current[5]?.focus();
      } else {
        inputRefs.current[pastedNumbers.length]?.focus();
      }
    }
  };

  const handleSubmit = async (e) => {
    e.preventDefault();

    const otpCode = otp.join('');

    if (otpCode.length !== 6) {
      toast.error('Please enter all 6 digits');
      return;
    }

    setIsLoading(true);

    try {
      const result = await verifyOtp(email, otpCode);

      if (result.success) {
        toast.success('Email verified successfully! Please sign in.');
        navigate('/login', { state: { email, verified: true } });
      } else {
        toast.error(result.error || 'OTP verification failed');
        setOtp(['', '', '', '', '', '']);
        inputRefs.current[0]?.focus();
      }
    } catch (error) {
      toast.error('An error occurred. Please try again.');
    } finally {
      setIsLoading(false);
    }
  };

  const handleResend = async () => {
    setIsLoading(true);

    try {
      const result = await resendOtp(email);

      if (result.success) {
        toast.success('OTP resent to your email');
        setTimeLeft(600); // Reset timer
        setCanResend(false);
        setOtp(['', '', '', '', '', '']);
        inputRefs.current[0]?.focus();
      } else {
        toast.error(result.error || 'Failed to resend OTP');
      }
    } catch (error) {
      toast.error('An error occurred. Please try again.');
    } finally {
      setIsLoading(false);
    }
  };

  const formatTime = (seconds) => {
    const mins = Math.floor(seconds / 60);
    const secs = seconds % 60;
    return `${mins}:${secs.toString().padStart(2, '0')}`;
  };

  // Don't render if email is not provided
  if (!isValid) {
    return null;
  }

  return (
    <div className="auth-page verify-otp-page">
      <div className="auth-container">
        <div className="auth-branding">
          <div className="branding-content">
            <h1>Verify Your Email</h1>
            <p>One last step to secure your Multi-Cloud MDS account</p>
            <div className="verification-icon">✉️</div>
          </div>
        </div>

        <div className="auth-form-section">
          <div className="form-wrapper">
            <div className="form-header">
              <h2>Enter Verification Code</h2>
              <p>We've sent a 6-digit code to {email}</p>
            </div>

            <form onSubmit={handleSubmit} className="auth-form">
              <div className="otp-input-group">
                {otp.map((digit, index) => (
                  <input
                    key={index}
                    ref={(el) => (inputRefs.current[index] = el)}
                    type="text"
                    inputMode="numeric"
                    maxLength="1"
                    value={digit}
                    onChange={(e) => handleOtpChange(index, e.target.value)}
                    onKeyDown={(e) => handleKeyDown(index, e)}
                    onPaste={handlePaste}
                    disabled={isLoading}
                    className="otp-input"
                    placeholder="0"
                  />
                ))}
              </div>

              <button
                type="submit"
                className="btn-primary btn-submit"
                disabled={isLoading || otp.join('').length !== 6}
              >
                {isLoading ? 'Verifying...' : 'Verify Email'}
              </button>
            </form>

            <div className="timer-section">
              {!canResend ? (
                <p className="timer">
                  Code expires in <strong>{formatTime(timeLeft)}</strong>
                </p>
              ) : (
                <p className="timer expired">Code has expired</p>
              )}

              {canResend && (
                <button
                  type="button"
                  className="btn-link"
                  onClick={handleResend}
                  disabled={isLoading}
                >
                  Resend Code
                </button>
              )}
            </div>

            <div className="form-footer">
              <p>
                Need help?{' '}
                <a href="mailto:support@example.com" className="link">
                  Contact support
                </a>
              </p>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};

export default VerifyOtpPage;

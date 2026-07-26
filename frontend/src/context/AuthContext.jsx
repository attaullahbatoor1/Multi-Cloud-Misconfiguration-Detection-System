import React, { createContext, useContext, useState, useCallback, useEffect } from 'react';
import { useNavigate } from 'react-router-dom';
import { authApi } from '../api/authApi';

const AuthContext = createContext();

export const useAuth = () => {
  const context = useContext(AuthContext);
  if (!context) {
    throw new Error('useAuth must be used within AuthProvider');
  }
  return context;
};

export const AuthProvider = ({ children }) => {
  const [user, setUser] = useState(null);
  const [isAuthenticated, setIsAuthenticated] = useState(false);
  const [isLoading, setIsLoading] = useState(true);
  const [tokens, setTokens] = useState({
    accessToken: null,
    refreshToken: null,
  });

  const navigate = useNavigate();

  // Initialize auth state from localStorage
  useEffect(() => {
    const initAuth = async () => {
      const storedTokens = JSON.parse(localStorage.getItem('tokens') || 'null');
      const storedUser = JSON.parse(localStorage.getItem('user') || 'null');

      if (!storedTokens?.accessToken || !storedTokens?.refreshToken) {
        setIsLoading(false);
        return;
      }

      try {
        const response = await authApi.refreshToken(storedTokens.refreshToken);
        const newTokens = {
          accessToken: response.access_token,
          refreshToken: response.refresh_token,
        };
        setTokens(newTokens);
        localStorage.setItem('tokens', JSON.stringify(newTokens));

        const profileResponse = await authApi.getProfile(response.access_token);
        setUser(profileResponse);
        localStorage.setItem('user', JSON.stringify(profileResponse));
        setIsAuthenticated(true);
      } catch {
        localStorage.removeItem('tokens');
        localStorage.removeItem('user');
        setTokens({ accessToken: null, refreshToken: null });
        setUser(null);
        setIsAuthenticated(false);
      } finally {
        setIsLoading(false);
      }
    };

    initAuth();
  }, []);

  // Set up token refresh interval (refresh 1 minute before expiry)
  useEffect(() => {
    if (!tokens.accessToken) return;

    const refreshInterval = setInterval(() => {
      refreshToken();
    }, 25 * 60 * 1000); // 25 minutes (access token expires in 30)

    return () => clearInterval(refreshInterval);
  }, [tokens.accessToken]);

  const login = useCallback(async (email, password) => {
    const normalizedEmail = email.trim().toLowerCase();

    try {
      const response = await authApi.login(normalizedEmail, password);

      const newTokens = {
        accessToken: response.access_token,
        refreshToken: response.refresh_token,
      };

      setTokens(newTokens);
      localStorage.setItem('tokens', JSON.stringify(newTokens));

      const profileResponse = await authApi.getProfile(response.access_token);
      setUser(profileResponse);
      localStorage.setItem('user', JSON.stringify(profileResponse));

      setIsAuthenticated(true);
      return { success: true };
    } catch (error) {
      console.error('Login error:', error);
      const detail = error.response?.data?.detail;
      const message = Array.isArray(detail)
        ? detail.map((item) => item.msg).join(', ')
        : detail || error.message || 'Invalid email or password';
      return {
        success: false,
        error: message,
      };
    }
  }, []);

  const logout = useCallback(async () => {
    try {
      setIsLoading(true);
      
      if (tokens.refreshToken) {
        await authApi.logout(tokens.refreshToken);
      }

      setUser(null);
      setTokens({ accessToken: null, refreshToken: null });
      setIsAuthenticated(false);

      localStorage.removeItem('tokens');
      localStorage.removeItem('user');

      navigate('/login');
      return { success: true };
    } catch (error) {
      console.error('Logout error:', error);
      // Still clear local state even if API call fails
      setUser(null);
      setTokens({ accessToken: null, refreshToken: null });
      setIsAuthenticated(false);
      localStorage.removeItem('tokens');
      localStorage.removeItem('user');
      navigate('/login');
      return { success: true };
    } finally {
      setIsLoading(false);
    }
  }, [tokens.refreshToken, navigate]);

  const refreshToken = useCallback(async () => {
    if (!tokens.refreshToken) return;

    try {
      const response = await authApi.refreshToken(tokens.refreshToken);

      const newTokens = {
        accessToken: response.access_token,
        refreshToken: response.refresh_token,
      };

      setTokens(newTokens);
      localStorage.setItem('tokens', JSON.stringify(newTokens));

      return { success: true };
    } catch (error) {
      console.error('Token refresh failed:', error);
      // If refresh fails, log out the user
      logout();
      return { success: false };
    }
  }, [tokens.refreshToken, logout]);

  const signup = useCallback(async (fullName, email, password) => {
    try {
      const response = await authApi.signup(fullName, email, password);
      return { success: true, data: response };
    } catch (error) {
      return {
        success: false,
        error: error.response?.data?.detail || error.message || 'Signup failed',
      };
    }
  }, []);

  const verifyOtp = useCallback(async (email, otp) => {
    try {
      const response = await authApi.verifyOtp(email, otp);
      return { success: true, data: response };
    } catch (error) {
      return {
        success: false,
        error: error.response?.data?.detail || 'OTP verification failed',
      };
    }
  }, []);

  const resendOtp = useCallback(async (email) => {
    try {
      const response = await authApi.resendOtp(email);
      return { success: true, data: response };
    } catch (error) {
      return {
        success: false,
        error: error.response?.data?.detail || 'Failed to resend OTP',
      };
    }
  }, []);

  const forgotPassword = useCallback(async (email) => {
    try {
      const response = await authApi.forgotPassword(email);
      return { success: true, data: response };
    } catch (error) {
      return {
        success: false,
        error: error.response?.data?.detail || 'Failed to send reset email',
      };
    }
  }, []);

  const resetPassword = useCallback(async (resetToken, newPassword) => {
    try {
      const response = await authApi.resetPassword(resetToken, newPassword);
      return { success: true, data: response };
    } catch (error) {
      return {
        success: false,
        error: error.response?.data?.detail || 'Password reset failed',
      };
    }
  }, []);

  const updateProfile = useCallback(async ({ fullName, profilePicture, coverPhoto } = {}) => {
    try {
      const response = await authApi.updateProfile(tokens.accessToken, {
        fullName,
        profilePicture,
        coverPhoto,
      });
      const updatedProfile = response.data ?? response;
      setUser(updatedProfile);
      localStorage.setItem('user', JSON.stringify(updatedProfile));
      return { success: true, data: updatedProfile };
    } catch (error) {
      return {
        success: false,
        error: error.response?.data?.detail || 'Failed to update profile',
      };
    }
  }, [tokens.accessToken]);

  const changePassword = useCallback(async (oldPassword, newPassword) => {
    try {
      const response = await authApi.changePassword(tokens.accessToken, oldPassword, newPassword);
      return { success: true, data: response };
    } catch (error) {
      return {
        success: false,
        error: error.response?.data?.detail || 'Failed to change password',
      };
    }
  }, [tokens.accessToken]);

  const value = {
    user,
    isAuthenticated,
    isLoading,
    tokens,
    login,
    logout,
    refreshToken,
    signup,
    verifyOtp,
    resendOtp,
    forgotPassword,
    resetPassword,
    updateProfile,
    changePassword,
  };

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
};

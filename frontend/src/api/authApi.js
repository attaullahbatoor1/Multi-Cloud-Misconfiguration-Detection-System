import axios from 'axios';

const API_BASE_URL =
  process.env.REACT_APP_API_URL ||
  process.env.REACT_APP_API_BASE_URL ||
  'http://localhost:8000';

const axiosInstance = axios.create({
  baseURL: API_BASE_URL,
  timeout: 30000,
});

export const authApi = {
  /**
   * POST /api/v1/auth/signup
   * Register a new user and send OTP email
   */
  signup: async (fullName, email, password) => {
    const response = await axiosInstance.post('/api/v1/auth/signup', {
      full_name: fullName,
      email,
      password,
    });
    return response.data;
  },

  /**
   * POST /api/v1/auth/verify-otp
   * Verify OTP and activate user account
   */
  verifyOtp: async (email, otp) => {
    const response = await axiosInstance.post('/api/v1/auth/verify-otp', {
      email,
      otp,
    });
    return response.data;
  },

  /**
   * POST /api/v1/auth/resend-otp
   * Resend OTP email to user
   */
  resendOtp: async (email) => {
    const response = await axiosInstance.post('/api/v1/auth/resend-otp', {
      email,
    });
    return response.data;
  },

  /**
   * POST /api/v1/auth/login
   * User login with email and password
   */
  login: async (email, password) => {
    const response = await axiosInstance.post('/api/v1/auth/login', {
      email,
      password,
    });
    return response.data;
  },

  /**
   * POST /api/v1/auth/logout
   * User logout - invalidate refresh token
   */
  logout: async (refreshToken) => {
    const response = await axiosInstance.post('/api/v1/auth/logout', {
      refresh_token: refreshToken,
    });
    return response.data;
  },

  /**
   * POST /api/v1/auth/refresh
   * Refresh access token using refresh token
   */
  refreshToken: async (refreshToken) => {
    const response = await axiosInstance.post('/api/v1/auth/refresh', {
      refresh_token: refreshToken,
    });
    return response.data;
  },

  /**
   * POST /api/v1/auth/forgot-password
   * Send password reset email
   */
  forgotPassword: async (email) => {
    const response = await axiosInstance.post('/api/v1/auth/forgot-password', {
      email,
    });
    return response.data;
  },

  /**
   * POST /api/v1/auth/reset-password
   * Reset user password
   */
  resetPassword: async (resetToken, newPassword) => {
    const response = await axiosInstance.post('/api/v1/auth/reset-password', {
      reset_token: resetToken,
      new_password: newPassword,
      confirm_password: newPassword,
    });
    return response.data;
  },

  /**
   * GET /api/v1/profile
   * Get current user's profile information
   */
  getProfile: async (accessToken) => {
    const response = await axiosInstance.get('/api/v1/profile', {
      headers: {
        Authorization: `Bearer ${accessToken}`,
      },
    });
    return response.data;
  },

  /**
   * PUT /api/v1/profile
   * Update user profile information
   */
  updateProfile: async (accessToken, { fullName, profilePicture, coverPhoto } = {}) => {
    const payload = {};
    if (fullName !== undefined) {
      payload.full_name = fullName;
    }
    if (profilePicture !== undefined) {
      payload.profile_picture = profilePicture;
    }
    if (coverPhoto !== undefined) {
      payload.cover_photo = coverPhoto;
    }

    const response = await axiosInstance.put(
      '/api/v1/profile',
      payload,
      {
        headers: {
          Authorization: `Bearer ${accessToken}`,
        },
      }
    );
    return response.data;
  },

  /**
   * PUT /api/v1/profile/password
   * Change user password
   */
  changePassword: async (accessToken, oldPassword, newPassword) => {
    const response = await axiosInstance.put(
      '/api/v1/profile/password',
      {
        old_password: oldPassword,
        new_password: newPassword,
        confirm_password: newPassword,
      },
      {
        headers: {
          Authorization: `Bearer ${accessToken}`,
        },
      }
    );
    return response.data;
  },
};

// Add interceptor to attach access token to all requests
axiosInstance.interceptors.request.use(
  (config) => {
    const tokens = JSON.parse(localStorage.getItem('tokens') || 'null');
    if (tokens && tokens.accessToken) {
      config.headers.Authorization = `Bearer ${tokens.accessToken}`;
    }
    return config;
  },
  (error) => Promise.reject(error)
);

axiosInstance.interceptors.response.use(
  (response) => response,
  (error) => {
    if (!error.response) {
      error.message = 'Cannot reach server. Make sure the backend is running on port 8000.';
    }
    return Promise.reject(error);
  }
);

export default axiosInstance;

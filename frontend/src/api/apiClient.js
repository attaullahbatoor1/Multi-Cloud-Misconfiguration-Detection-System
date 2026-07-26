import axios from 'axios';
import { toast } from 'react-toastify';

const API_BASE =
  process.env.REACT_APP_API_BASE_URL ||
  process.env.REACT_APP_API_URL ||
  'http://localhost:8000';

const api = axios.create({
  baseURL: `${API_BASE}/api/v1`,
  timeout: 30000,
  headers: { 'Content-Type': 'application/json' },
});

// Attach JWT to every data API request
api.interceptors.request.use(
  (config) => {
    const tokens = JSON.parse(localStorage.getItem('tokens') || 'null');
    if (tokens?.accessToken) {
      config.headers.Authorization = `Bearer ${tokens.accessToken}`;
    }
    return config;
  },
  (error) => Promise.reject(error)
);

// Global error handler — redirect to login on 401
api.interceptors.response.use(
  (res) => res,
  (err) => {
    if (err.response?.status === 401 || err.response?.status === 403) {
      localStorage.removeItem('tokens');
      localStorage.removeItem('user');
      if (!window.location.pathname.startsWith('/login')) {
        window.location.href = '/login';
      }
      return Promise.reject(err);
    }
    if (!err.config?.skipErrorToast) {
      const msg = err.response?.data?.detail || err.message || 'Request failed';
      toast.error(msg);
    }
    return Promise.reject(err);
  }
);

// ── Scans ──────────────────────────────────────────────────────
export const getScans       = ()           => api.get('/scans/');
export const triggerScan    = (config)     => api.post('/scans/', config);
export const getScanById    = (id)         => api.get(`/scans/${id}`);

// ── Findings ───────────────────────────────────────────────────
export const getFindings    = (params)     => api.get('/findings/', { params });
export const getFindingById = (id)         => api.get(`/findings/${id}`);
export const updateFinding  = (id, data)   => api.patch(`/findings/${id}`, data);
export const remediateFinding = (id)       => api.post(`/findings/${id}/remediate`, null, { skipErrorToast: true });
export const exportFindings = (params)     => api.get('/findings/export', { params, responseType: 'blob' });

// ── Accounts ───────────────────────────────────────────────────
export const getAccounts    = ()           => api.get('/accounts/');
export const addAccount     = (data)       => api.post('/accounts/', data);
export const validateAccount= (id)         => api.post(`/accounts/${id}/validate`);
export const deleteAccount  = (id)         => api.delete(`/accounts/${id}`);

// ── Audit Logs ─────────────────────────────────────────────────
export const getAuditLogs   = (params)     => api.get('/audit/', { params });

// ── Dashboard ──────────────────────────────────────────────────
export const getDashboardMetrics = (scanId) =>
  api.get('/dashboard/', { params: scanId ? { scan_id: scanId } : {} });

// ── Reports ────────────────────────────────────────────────────
export const getReport          = (scanId) => api.get('/reports/', { params: { scan_id: scanId } });
export const exportReportCSV    = (scanId) =>
  api.get('/reports/export', { params: { scan_id: scanId }, responseType: 'blob' });

export default api;

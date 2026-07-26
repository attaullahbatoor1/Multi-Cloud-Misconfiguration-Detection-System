// ── Severity ───────────────────────────────────────────────────
export const SEVERITY_KEYS = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'];

export const SEVERITY_COLORS = {
  CRITICAL: '#FF0000',
  HIGH:     '#cc0000',
  MEDIUM:   '#ff6600',
  LOW:      '#43a047',
  INFO:     '#1e88e5',
};

// ── Status ─────────────────────────────────────────────────────
export const STATUSES = ['OPEN', 'ACK', 'RESOLVED'];

export const STATUS_COLORS = {
  OPEN: '#ef4444',
  ACK:  '#eab308',
  RESOLVED: '#22c55e',
};

export const TERMINAL_SCAN_STATUSES = ['COMPLETED', 'FAILED', 'CANCELLED', 'PARTIAL'];

// ── Providers / Categories / Regions ───────────────────────────
export const PROVIDERS  = ['AWS', 'AZURE'];
export const CATEGORIES = ['STORAGE', 'COMPUTE', 'IAM', 'NETWORKING', 'DATABASE'];
export const REGIONS    = ['us-east-1', 'us-west-2', 'eu-west-1', 'ap-southeast-1'];

// ── Chart palette for category breakdown ───────────────────────
export const CATEGORY_COLORS = [
  '#6366f1', '#ec4899', '#14b8a6', '#f59e0b',
  '#8b5cf6', '#06b6d4', '#f43f5e',
];

// ── Polling ────────────────────────────────────────────────────
export const POLL_INTERVAL_MS = 3000;
export const POLL_TIMEOUT_MS  = 120_000;

// ── Pagination ─────────────────────────────────────────────────
export const PAGE_SIZE = 50;
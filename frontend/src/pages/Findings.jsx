import { useEffect, useState, useCallback } from 'react';
import { useNavigate, useSearchParams } from 'react-router-dom';
import { getFindings, getScanById } from '../api/apiClient';
import SeverityBadge from '../components/SeverityBadge';
import ReportModal from '../components/ReportModal';
import usePolling from '../hooks/usePolling';
import { SEVERITY_KEYS, PROVIDERS, CATEGORIES, STATUSES, PAGE_SIZE, TERMINAL_SCAN_STATUSES } from '../utils/constants';
import { normalizeFinding } from '../utils/status';
import usePageTitle from '../hooks/usePageTitle';

const ReportIcon = () => (
  <svg className="btn-icon" viewBox="0 0 24 24" fill="none" aria-hidden="true">
    <path
      d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8l-6-6z"
      stroke="currentColor"
      strokeWidth="2"
      strokeLinejoin="round"
    />
    <path
      d="M14 2v6h6M16 13H8M16 17H8M10 9H8"
      stroke="currentColor"
      strokeWidth="2"
      strokeLinecap="round"
    />
  </svg>
);

const RefreshIcon = () => (
  <svg className="btn-icon" viewBox="0 0 24 24" fill="none" aria-hidden="true">
    <path
      d="M21 12a9 9 0 1 1-2.64-6.36"
      stroke="currentColor"
      strokeWidth="2"
      strokeLinecap="round"
    />
    <path
      d="M21 3v6h-6"
      stroke="currentColor"
      strokeWidth="2"
      strokeLinecap="round"
      strokeLinejoin="round"
    />
  </svg>
);

const Findings = () => {
  usePageTitle('Findings');
  const navigate = useNavigate();
  const [searchParams] = useSearchParams();

  const [findings, setFindings]     = useState([]);
  const [total, setTotal]           = useState(0);
  const [page, setPage]             = useState(0);
  const [loading, setLoading]       = useState(false);
  const [showReport, setShowReport] = useState(false);

  const [filters, setFilters] = useState({
    scan_id:  searchParams.get('scan_id') || '',
    severity: '',
    provider: '',
    category: '',
    status:   '',
  });

  // ── Core fetch ───────────────────────────────────────────────────
  const fetchFindings = useCallback((silent = false, pageOverride, filtersOverride) => {
    if (!silent) setLoading(true);
    const p = pageOverride ?? page;
    const activeFilters = filtersOverride || filters;
    const params = {
      ...Object.fromEntries(Object.entries(activeFilters).filter(([_, v]) => v)),
      skip: p * PAGE_SIZE,
      limit: PAGE_SIZE,
    };
    const fetchPromises = [getFindings(params)];
    if (activeFilters.scan_id) {
      fetchPromises.push(getScanById(activeFilters.scan_id).catch(() => null));
    }

    Promise.all(fetchPromises)
      .then(([findingsRes, scanRes]) => {
        const raw = findingsRes.data?.findings || findingsRes.data || [];
        const data = raw.map(normalizeFinding);
        setFindings(data);
        setTotal(findingsRes.data?.total ?? data.length);
        
        let shouldStop = false;
        if (scanRes && scanRes.data) {
           const status = scanRes.data.status?.toUpperCase();
           if (TERMINAL_SCAN_STATUSES.includes(status)) {
               shouldStop = true;
           }
        } else if (!activeFilters.scan_id) {
           shouldStop = true;
        } else if (data.length > 0) {
           // Fallback just in case
           shouldStop = true;
        }

        if (shouldStop) stopPolling();
      })
      .catch((err) => console.error('Failed to load findings:', err))
      .finally(() => { if (!silent) setLoading(false); });
  }, [filters, page]);   // eslint-disable-line react-hooks/exhaustive-deps

  const { polling, startPolling, stopPolling } = usePolling(fetchFindings);

  // Initial load + polling when scan_id changes
  useEffect(() => {
    setPage(0);
    fetchFindings(false, 0);
    startPolling();
    return () => stopPolling();
  }, [searchParams.get('scan_id')]); // eslint-disable-line

  // Re-fetch when page changes
  useEffect(() => {
    fetchFindings();
  }, [page]); // eslint-disable-line

  const handleSelectFilterChange = (key, value) => {
    const nextFilters = { ...filters, [key]: value };
    setFilters(nextFilters);
    if (page === 0) {
      fetchFindings(false, 0, nextFilters);
      return;
    }
    setPage(0);
  };

  const filtered = findings;

  const totalPages = Math.max(1, Math.ceil(total / PAGE_SIZE));

  return (
    <div className="findings-page">
      <div className="page-header">
        <div>
          <h1>Findings</h1>
          <p>All normalized misconfigurations across clouds</p>
        </div>
        <div className="findings-toolbar findings-header-actions">
          <button
            type="button"
            className="btn btn-outline findings-toolbar-btn"
            onClick={() => setShowReport(true)}
            disabled={filtered.length === 0}
            title={filtered.length === 0 ? 'No findings to export' : 'Generate PDF report'}
          >
            <ReportIcon />
            Generate Report
          </button>

          <button
            type="button"
            className="btn btn-primary findings-toolbar-btn"
            onClick={() => { fetchFindings(); startPolling(); }}
          >
            <RefreshIcon />
            Refresh
          </button>
        </div>
      </div>

      {/* Filters */}
      <div className="filters-row">
        <select
          value={filters.provider}
          onChange={(e) => handleSelectFilterChange('provider', e.target.value)}
          aria-label="Filter by provider"
        >
          {['', ...PROVIDERS].map((o) => <option key={o} value={o}>{o || 'All providers'}</option>)}
        </select>

        <select
          value={filters.category}
          onChange={(e) => handleSelectFilterChange('category', e.target.value)}
          aria-label="Filter by category"
        >
          {['', ...CATEGORIES].map((o) => <option key={o} value={o}>{o || 'All categories'}</option>)}
        </select>

        <select
          value={filters.severity}
          onChange={(e) => handleSelectFilterChange('severity', e.target.value)}
          aria-label="Filter by severity"
        >
          {['', ...SEVERITY_KEYS].map((o) => <option key={o} value={o}>{o || 'All severities'}</option>)}
        </select>

        <select
          value={filters.status}
          onChange={(e) => handleSelectFilterChange('status', e.target.value)}
          aria-label="Filter by status"
        >
          {['', ...STATUSES].map((o) => <option key={o} value={o}>{o || 'All statuses'}</option>)}
        </select>
      </div>

      {/* Table */}
      <div className="card card-table findings-table-card">
        <div className="card-header">
          <span className="card-title findings-count">
            <span className="findings-count-num">{total}</span>
            {' '}Finding{total !== 1 ? 's' : ''}
            {polling && findings.length === 0 && (
              <span className="findings-scan-hint">(scan in progress…)</span>
            )}
          </span>
        </div>

        {loading ? (
          <div className="loading-state" role="status" aria-label="Loading findings">
            <div className="spinner" aria-hidden="true" />
          </div>
        ) : (
          <div className="table-wrap">
            <div className="table-scroll-inner">
              <table className="findings-table">
              <colgroup>
                <col className="col-resource" />
                <col className="col-provider" />
                <col className="col-category" />
                <col className="col-issue" />
                <col className="col-severity" />
                <col className="col-control" />
                <col className="col-status" />
              </colgroup>
              <caption className="sr-only">
                {total} finding{total !== 1 ? 's' : ''} matching filters. Click a row to view details.
              </caption>
              <thead>
                <tr>
                  <th>Resource</th><th>Provider</th><th>Category</th>
                  <th>Issue</th><th>Severity</th><th>Control</th><th>Status</th>
                </tr>
              </thead>
              <tbody>
                {filtered.length === 0 && (
                  <tr>
                    <td colSpan={7} className="empty-state">
                      {polling
                        ? '⏳ Scan is running, findings will appear automatically…'
                        : 'No findings match your filters.'}
                    </td>
                  </tr>
                )}
                {filtered.map((f, i) => (
                  <tr
                    key={i}
                    onClick={() => navigate(`/findings/${f.finding_id || f._id}`)}
                    onKeyDown={(e) => { if (e.key === 'Enter') navigate(`/findings/${f.finding_id || f._id}`); }}
                    tabIndex={0}
                    role="link"
                    style={{ cursor: 'pointer' }}
                  >
                    <td className="findings-cell-resource">
                      {f.resource_name || f.resource_id}
                    </td>
                    <td className="findings-cell-provider">
                      <SeverityBadge severity={f.provider} type="provider" />
                    </td>
                    <td className="findings-cell-category">
                      {f.category}
                    </td>
                    <td className="findings-cell-issue">
                      {f.issue}
                    </td>
                    <td className="findings-cell-severity">
                      <SeverityBadge severity={f.severity} />
                    </td>
                    <td className="findings-cell-control">
                      {f.control_id || '—'}
                    </td>
                    <td className="findings-cell-status">
                      <SeverityBadge severity={f.status?.toLowerCase()} type="status" />
                    </td>
                  </tr>
                ))}
              </tbody>
              </table>
            </div>
          </div>
        )}

        {/* Pagination */}
        {totalPages > 1 && (
          <nav aria-label="Findings pagination" style={{
            display: 'flex', justifyContent: 'center', alignItems: 'center',
            gap: 12, padding: '12px 0',
          }}>
            <button className="btn btn-outline" disabled={page === 0}
              onClick={() => setPage((p) => p - 1)}
              aria-label="Previous page">← Prev</button>
            <span style={{ fontSize: 13, color: 'var(--text-primary)' }} aria-live="polite">
              Page {page + 1} of {totalPages}
            </span>
            <button className="btn btn-outline" disabled={page >= totalPages - 1}
              onClick={() => setPage((p) => p + 1)}
              aria-label="Next page">Next →</button>
          </nav>
        )}
      </div>

      {/* PDF Report Modal */}
      {showReport && (
        <ReportModal
          findings={filtered}
          scanId={filters.scan_id}
          onClose={() => setShowReport(false)}
        />
      )}
    </div>
  );
};

export default Findings;

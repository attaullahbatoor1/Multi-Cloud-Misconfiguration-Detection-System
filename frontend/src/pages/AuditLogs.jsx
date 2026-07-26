import { useEffect, useState, useCallback } from 'react';
import { getAuditLogs } from '../api/apiClient';
import { PAGE_SIZE } from '../utils/constants';
import usePageTitle from '../hooks/usePageTitle';

const AuditLogs = () => {
  usePageTitle('Audit Logs');
  const [logs, setLogs]       = useState([]);
  const [total, setTotal]     = useState(0);
  const [page, setPage]       = useState(0);
  const [loading, setLoading] = useState(true);
  const [action, setAction]   = useState('');
  const [appliedAction, setAppliedAction] = useState('');

  const fetchLogs = useCallback((p = page) => {
    setLoading(true);
    const params = { skip: p * PAGE_SIZE, limit: PAGE_SIZE };
    if (appliedAction) params.action = appliedAction;
    getAuditLogs(params)
      .then((res) => {
        setLogs(res.data?.logs || res.data || []);
        setTotal(res.data?.total ?? 0);
      })
      .catch((err) => console.error('Failed to load audit logs:', err))
      .finally(() => setLoading(false));
  }, [page, appliedAction]);

  useEffect(() => { fetchLogs(page); }, [fetchLogs, page]);

  const applyFilter = () => {
    setPage(0);
    setAppliedAction(action.trim());
  };
  const totalPages  = Math.max(1, Math.ceil(total / PAGE_SIZE));

  const ACTION_COLOR = {
    SCAN_STARTED:       '#3b82f6',
    SCAN_COMPLETED:     '#22c55e',
    SCAN_DELETED:       '#ef4444',
    ACCOUNT_ADDED:      '#a855f7',
    ACCOUNT_VALIDATED:  '#f59e0b',
    ACCOUNT_DELETED:    '#ef4444',
  };

  return (
    <div>
      <div className="page-header">
        <div>
          <h1>Audit Logs</h1>
          <p>Immutable record of all system actions</p>
        </div>
      </div>

      <div className="filters-row">
        <input
          placeholder="Search by action, user, or scan ID…"
          value={action}
          onChange={(e) => setAction(e.target.value)}
          onKeyDown={(e) => e.key === 'Enter' && applyFilter()}
          aria-label="Search audit logs"
          style={{ minWidth: 340, width: '80%', maxWidth: 480, flex: '0 1 400px' }}
        />
        <button className="btn btn-primary" onClick={applyFilter}>Apply</button>
      </div>

      <div className="card">
        <div className="card-header">
          <span className="card-title">{total} Log Entries</span>
        </div>
        {loading ? (
          <div className="loading-state" role="status" aria-label="Loading audit logs"><div className="spinner" aria-hidden="true" /></div>
        ) : (
          <div className="table-wrap">
            <table>
              <caption className="sr-only">System audit log entries</caption>
              <thead>
                <tr>
                  <th>Timestamp</th>
                  <th>Action</th>
                  <th>User</th>
                  <th>Scan ID</th>
                  <th>Details</th>
                </tr>
              </thead>
              <tbody>
                {logs.length === 0 && (
                  <tr>
                    <td colSpan={5} className="empty-state">No audit logs found.</td>
                  </tr>
                )}
                {logs.map((log, i) => (
                  <tr key={i}>
                    <td style={{ fontSize: 12, whiteSpace: 'nowrap' }}>
                      {log.timestamp ? new Date(log.timestamp).toLocaleString() : '—'}
                    </td>
                    <td>
                      <span style={{
                        fontWeight: 600,
                        fontSize: 12,
                        color: ACTION_COLOR[log.action] || 'var(--text-muted)',
                      }}>
                        {log.action}
                      </span>
                    </td>
                    <td style={{ fontSize: 12, color: 'var(--text-primary)' }}>
                      {log.user_id || 'system'}
                    </td>
                    <td style={{ fontFamily: 'monospace', fontSize: 11 }}>
                      {log.scan_id ? `${log.scan_id.slice(0, 12)}…` : '—'}
                    </td>
                    <td style={{ fontSize: 12 }}>
                      {typeof log.details === 'object'
                        ? JSON.stringify(log.details)
                        : log.details || '—'}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {/* Pagination */}
        {totalPages > 1 && (
          <nav className="pagination" aria-label="Audit log pagination">
            <button disabled={page === 0} onClick={() => setPage(page - 1)} aria-label="Previous page">← Prev</button>
            <span aria-live="polite">Page {page + 1} of {totalPages}</span>
            <button disabled={page >= totalPages - 1} onClick={() => setPage(page + 1)} aria-label="Next page">Next →</button>
          </nav>
        )}
      </div>
    </div>
  );
};

export default AuditLogs;

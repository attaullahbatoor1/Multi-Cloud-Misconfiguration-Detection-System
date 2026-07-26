import { useEffect, useState, useCallback } from 'react';
import { useNavigate } from 'react-router-dom';
import { toast } from 'react-toastify';
import { getScans, triggerScan, getAccounts } from '../api/apiClient';
import SeverityBadge from '../components/SeverityBadge';
import ScanProgressRing from '../components/ScanProgressRing';
import usePolling from '../hooks/usePolling';
import { PROVIDERS, CATEGORIES, TERMINAL_SCAN_STATUSES } from '../utils/constants';
import usePageTitle from '../hooks/usePageTitle';
import '../components/ScanProgressRing.css';
import './Scans.css';

const isTerminal = (status) =>
  TERMINAL_SCAN_STATUSES.includes(status?.toUpperCase());

const getDefaultForm = () => ({
  target_providers: [],
  categories: [],
  severity_threshold: '',
  account_id: null,
  azure_account_id: null,
});

const Scans = () => {
  usePageTitle('Scans');
  const navigate = useNavigate();
  const [scans, setScans]       = useState([]);
  const [accounts, setAccounts] = useState([]);
  const [loading, setLoading]   = useState(false);
  const [scanning, setScanning] = useState(false);
  const [activeScanId, setActiveScanId] = useState(null);
  const [showForm, setShowForm] = useState(false);

  const [form, setForm] = useState(getDefaultForm());

  // ── Fetch scans — returns the list so callers can inspect it ─────
  const fetchScans = useCallback((silent = false) => {
    if (!silent) setLoading(true);
    return getScans()
      .then((res) => {
        const data = res.data?.scans || res.data || [];
        setScans(data);
        const hasRunning = data.some((s) => !isTerminal(s.status));
        if (!hasRunning) stopPolling();
        return data;
      })
      .catch((err) => { console.error('Failed to load scans:', err); return []; })
      .finally(() => { if (!silent) setLoading(false); });
  }, []);  // eslint-disable-line react-hooks/exhaustive-deps

  const { polling, startPolling, stopPolling } = usePolling(fetchScans);

  // ── On mount: load data, start polling if any scan is running ────
  useEffect(() => {
    fetchScans().then((data) => {
      const hasRunning = data.some((s) => !isTerminal(s.status));
      if (hasRunning) startPolling();
    });
    fetchAccounts();
    return () => stopPolling();
  }, []); // eslint-disable-line

  const fetchAccounts = () => {
    getAccounts()
      .then((res) => {
        const list = res.data?.accounts || res.data || [];
        setAccounts(list);
      })
      .catch((err) => { console.error('Failed to load accounts:', err); });
  };

  const toggleCheck = (field, value) => {
    setForm((prev) => ({
      ...prev,
      [field]: prev[field].includes(value)
        ? prev[field].filter((v) => v !== value)
        : [...prev[field], value],
    }));
  };

  const handleRunScan = async () => {
    if (!hasValidatedAccounts) {
      return toast.warn('Connect at least one validated cloud account before starting a scan.');
    }
    if (form.target_providers.length === 0) return toast.warn('Select at least one provider.');
    if (form.categories.length === 0)       return toast.warn('Select at least one category.');
    if (form.target_providers.includes('AWS') && !form.account_id)
      return toast.warn('Connect a validated AWS account or deselect AWS from the scan scope.');
    if (form.target_providers.includes('AZURE') && !form.azure_account_id)
      return toast.warn('Connect a validated Azure account or deselect Azure from the scan scope.');

    setScanning(true);
    try {
      const res = await triggerScan(form);
      const newScanId = res.data.scan_id;
      if (newScanId) setActiveScanId(newScanId);
      toast.success(`Scan triggered! ID: ${newScanId || 'created'}`);
      setShowForm(false);
      await fetchScans();
      startPolling();
    } catch (err) {
      toast.error(err.response?.data?.detail || 'Failed to start scan');
    } finally {
      setScanning(false);
    }
  };

  const validatedAccounts = accounts.filter((a) => a.status === 'VALIDATED');
  const hasValidatedAccounts = validatedAccounts.length > 0;
  const hasRequiredSelections =
    form.target_providers.length > 0 &&
    form.categories.length > 0 &&
    form.severity_threshold &&
    (!form.target_providers.includes('AWS') || !!form.account_id) &&
    (!form.target_providers.includes('AZURE') || !!form.azure_account_id);
  const runningScans = scans.filter((s) => !isTerminal(s.status));
  const hasRunningScans = runningScans.length > 0;
  const primaryRunningScan = runningScans.find(
    (s) => (s.scan_id || s._id) === activeScanId
  ) || runningScans[0];

  // Clear active highlight once that scan finishes
  useEffect(() => {
    if (
      activeScanId
      && !scans.some((s) => (s.scan_id || s._id) === activeScanId && !isTerminal(s.status))
    ) {
      setActiveScanId(null);
    }
  }, [activeScanId, scans]);

  // ── Findings count display helper ─────────────────────────────────
  // Shows live count or a spinner if scan is still running
  const FindingsCell = ({ scan }) => {
    const total = scan.summary?.total_findings;
    const done  = isTerminal(scan.status);

    if (done && (total === undefined || total === null)) return <span>—</span>;
    if (!done && !total) {
      return (
        <span className="scan-progress-cell">
          <ScanProgressRing size="xs" ariaLabel="Scan in progress" />
          <span>Scanning…</span>
        </span>
      );
    }
    return <strong>{total}</strong>;
  };

  return (
    <div className="scans-page">
      <div className="page-header">
        <div>
          <h1>Scan Sessions</h1>
          <p>Trigger and monitor cloud misconfiguration scans</p>
        </div>
        <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
          {(polling || hasRunningScans) && (
            <span className="scan-progress-inline">
              <ScanProgressRing size="sm" ariaLabel="Live updating" />
              Live updating…
            </span>
          )}
          <button
            className="btn btn-primary"
            onClick={() => {
              if (!showForm) {
                setForm(getDefaultForm());
              }
              setShowForm((prev) => !prev);
            }}
          >
            {showForm ? '✕ Cancel' : '+ New Scan'}
          </button>
        </div>
      </div>

      {/* New Scan Form */}
      {showForm && (
        <div className="card scans-config-card" style={{ marginBottom: 24 }}>
          <div className="card-header">
            <span className="card-title">Configure Scan Scope</span>
          </div>

          {!hasValidatedAccounts ? (
            <div style={{ border: '1px solid #dbeafe', borderRadius: 16, padding: 24, background: 'linear-gradient(135deg, #eff6ff 0%, #f8fbff 100%)', display: 'flex', flexDirection: 'column', gap: 16, marginBottom: 20 }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
                <div style={{ width: 44, height: 44, borderRadius: 12, background: '#2563eb', color: '#fff', display: 'flex', alignItems: 'center', justifyContent: 'center', fontSize: 20 }}>
                  ☁️
                </div>
                <div>
                  <h3 style={{ margin: 0, fontSize: 18, color: '#0f172a' }}>Connect a cloud account to start scanning</h3>
                  <p style={{ margin: '4px 0 0', color: '#475569' }}>
                    Scans need at least one validated AWS or Azure account before they can run.
                  </p>
                </div>
              </div>
              <ul style={{ margin: 0, paddingLeft: 18, color: '#334155', lineHeight: 1.7 }}>
                <li>Add your cloud account details securely.</li>
                <li>Wait for the account to finish validation.</li>
                <li>Return here and launch your first scan.</li>
              </ul>
              <div>
                <button className="btn btn-primary" onClick={() => navigate('/accounts')}>
                  Connect cloud account
                </button>
              </div>
            </div>
          ) : (
            <>
              {/* AWS Account Selector */}
              <div className="form-group">
                <label className="form-label">AWS Account</label>
                <select className="scans-select" value={form.account_id || ''}
                  onChange={(e) => setForm({ ...form, account_id: e.target.value || null })}
                  style={{ width: '100%', maxWidth: 320 }}>
                  <option value="">— None (skip AWS) —</option>
                  {accounts.filter(a => a.provider === 'AWS').map((a) => (
                    <option key={a.account_id} value={a.account_id}>
                      {a.account_name} ({a.status})
                    </option>
                  ))}
                </select>
                {form.account_id && (
                  <p style={{ fontSize: 11, color: '#10b981', marginTop: 4 }}>
                    ✅ {accounts.find(a => a.account_id === form.account_id)?.account_name}
                  </p>
                )}
              </div>

              {/* Azure Account Selector */}
              <div className="form-group">
                <label className="form-label">Azure Account</label>
                <select className="scans-select" value={form.azure_account_id || ''}
                  onChange={(e) => setForm({ ...form, azure_account_id: e.target.value || null })}
                  style={{ width: '100%', maxWidth: 320 }}>
                  <option value="">— None (skip Azure) —</option>
                  {accounts.filter(a => a.provider === 'AZURE').map((a) => (
                    <option key={a.account_id} value={a.account_id}>
                      {a.account_name} ({a.status})
                    </option>
                  ))}
                </select>
                {form.azure_account_id && (
                  <p style={{ fontSize: 11, color: '#10b981', marginTop: 4 }}>
                    ✅ {accounts.find(a => a.account_id === form.azure_account_id)?.account_name}
                  </p>
                )}
              </div>

              {/* Target Providers */}
              <div className="form-group">
                <label className="form-label">Target Providers</label>
                <div className="checkbox-group">
                  {PROVIDERS.map((p) => (
                    <label className="checkbox-item" key={p}>
                      <input type="checkbox" checked={form.target_providers.includes(p)}
                        onChange={() => toggleCheck('target_providers', p)} />
                      {p}
                    </label>
                  ))}
                </div>
              </div>

              {/* Service Categories */}
              <div className="form-group">
                <label className="form-label">Service Categories</label>
                <div className="checkbox-group">
                  {CATEGORIES.map((c) => (
                    <label className="checkbox-item" key={c}>
                      <input type="checkbox" checked={form.categories.includes(c)}
                        onChange={() => toggleCheck('categories', c)} />
                      {c}
                    </label>
                  ))}
                </div>
              </div>

              {/* Severity */}
              <div className="form-group">
                <label className="form-label">Minimum Severity to Record</label>
                <select className="scans-select" value={form.severity_threshold}
                  onChange={(e) => setForm({ ...form, severity_threshold: e.target.value })}
                  style={{ width: 180 }}>
                  <option value="">— Select severity —</option>
                  {['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'].map((s) => (
                    <option key={s} value={s}>{s}</option>
                  ))}
                </select>
              </div>

              <button className="btn btn-success scan-run-btn" onClick={handleRunScan} disabled={scanning || !hasRequiredSelections || !hasValidatedAccounts}>
                {scanning ? (
                  <span className="scan-run-btn__loading">
                    <ScanProgressRing size="sm" ariaLabel="Starting scan" />
                    Starting scan…
                  </span>
                ) : (
                  '▶ Run Scan'
                )}
              </button>
            </>
          )}

        </div>
      )}

      {/* Active scan progress banner */}
      {(scanning || hasRunningScans) && (
        <div className="scan-progress-banner" role="status" aria-live="polite">
          <ScanProgressRing
            size="lg"
            label={scanning ? 'Starting…' : 'Scanning…'}
            ariaLabel={scanning ? 'Starting scan' : 'Scan in progress'}
          />
          <div className="scan-progress-banner__text">
            <h3>{scanning ? 'Launching scan…' : 'Scan in progress'}</h3>
            <p>
              {scanning
                ? 'Sending scan request to your cloud accounts.'
                : 'Checking your cloud resources for misconfigurations. Results will appear automatically.'}
            </p>
            {primaryRunningScan && !scanning && (
              <div className="scan-progress-banner__meta">
                ID: {(primaryRunningScan.scan_id || primaryRunningScan._id)?.slice(0, 20)}…
                {' · '}
                Status: {primaryRunningScan.status}
              </div>
            )}
          </div>
        </div>
      )}

      {/* Scans Table */}
      <div className="card">
        <div className="card-header">
          <span className="card-title">All Scan Sessions</span>
          <button
            type="button"
            className="btn btn-outline"
            onClick={() => fetchScans()}
          >
            ↻ Refresh
          </button>
        </div>
        {loading ? (
          <div className="loading-state" role="status" aria-label="Loading scans">
            <div className="spinner" aria-hidden="true" />
          </div>
        ) : (
          <div className="table-wrap">
            <table>
              <caption className="sr-only">Scan sessions. Click a row to view findings.</caption>
              <thead>
                <tr>
                  <th>Scan ID</th><th>Providers</th><th>Categories</th>
                  <th>Status</th><th>Findings</th><th>Started</th>
                </tr>
              </thead>
              <tbody>
                {scans.length === 0 && (
                  <tr>
                    <td colSpan={6} className="empty-state">
                      No scans yet. Click "+ New Scan" to start.
                    </td>
                  </tr>
                )}
                {scans.map((s) => {
                  const scanId = s.scan_id || s._id;
                  const isActive = !isTerminal(s.status) && (
                    scanId === activeScanId || (!activeScanId && hasRunningScans)
                  );
                  return (
                  <tr
                    key={scanId}
                    className={isActive ? 'scan-row--active' : ''}
                    onClick={() => navigate(`/findings?scan_id=${scanId}`)}
                    onKeyDown={(e) => { if (e.key === 'Enter') navigate(`/findings?scan_id=${scanId}`); }}
                    tabIndex={0}
                    role="link"
                    style={{ cursor: 'pointer' }}
                  >
                    <td style={{ fontFamily: 'monospace', fontSize: 12 }}>
                      {(s.scan_id || s._id)?.slice(0, 16)}…
                    </td>
                    <td>
                      {(s.config?.target_providers || []).map((p) => (
                        <SeverityBadge key={p} severity={p} type="provider" />
                      ))}
                    </td>
                    <td style={{ fontSize: 12 }}>
                      {(s.config?.categories || []).join(', ')}
                    </td>
                    <td>
                      {!isTerminal(s.status) ? (
                        <span className="scan-progress-cell">
                          <ScanProgressRing size="xs" ariaLabel="Running" />
                          <SeverityBadge severity={s.status?.toLowerCase()} type="status" />
                        </span>
                      ) : (
                        <SeverityBadge severity={s.status?.toLowerCase()} type="status" />
                      )}
                    </td>
                    {/* ── Live findings count cell ── */}
                    <td><FindingsCell scan={s} /></td>
                    <td style={{ fontSize: 12 }}>
                      {s.started_at ? new Date(s.started_at).toLocaleString() : '—'}
                    </td>
                  </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
};

export default Scans;

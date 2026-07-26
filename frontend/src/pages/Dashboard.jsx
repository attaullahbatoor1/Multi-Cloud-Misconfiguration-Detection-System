import { useEffect, useState, useMemo } from 'react';
import {
  Chart as ChartJS, ArcElement, Tooltip, Legend,
  CategoryScale, LinearScale, BarElement, Title,
} from 'chart.js';
import { Doughnut, Bar } from 'react-chartjs-2';
import { getScans, getDashboardMetrics, getFindings } from '../api/apiClient';
import { useTheme } from '../context/ThemeContext';
import SeverityBadge from '../components/SeverityBadge';
import { SEVERITY_KEYS, SEVERITY_COLORS, CATEGORY_COLORS } from '../utils/constants';
import usePageTitle from '../hooks/usePageTitle';

const DASHBOARD_SCAN_KEY = 'mds-dashboard-scan-id';

const readStoredScanId = () => {
  try {
    return localStorage.getItem(DASHBOARD_SCAN_KEY) || '';
  } catch {
    return '';
  }
};

// Register Chart.js pieces and a small plugin to draw center text in doughnuts
ChartJS.register(ArcElement, Tooltip, Legend, CategoryScale, LinearScale, BarElement, Title);

// Small plugin: draw a central label inside doughnuts (e.g. total findings)
const centerTextPlugin = {
  id: 'centerText',
  afterDraw(chart) {
    if (chart.config.options.plugins && chart.config.options.plugins.centerText) {
      const opts = chart.config.options.plugins.centerText;
      const { text, font = { size: 20, weight: '700', family: 'Inter, sans-serif' }, color } = opts;
      const ctx = chart.ctx;
      const { width } = chart;
      const height = chart._metasets ? chart._metasets[0]?.data[0]?.height : chart.height;
      ctx.save();
      // Use provided color or fall back to white (the color passed from React will be theme-aware)
      const textColor = color || '#ffffff';
      ctx.fillStyle = textColor;
      ctx.font = `${font.weight} ${font.size}px ${font.family}`;
      ctx.textAlign = 'center';
      ctx.textBaseline = 'middle';
      ctx.fillText(text, width / 2, chart._metasets ? chart._metasets[0].data[0].y : height);
      ctx.restore();
    }
  },
};

const chromeHubPlugin = {
  id: 'chromeHub',
  afterDatasetsDraw(chart, args, opts) {
    if (!opts?.enabled) return;

    const ctx = chart.ctx;
    const area = chart.chartArea;
    if (!area) return;

    const width = area.right - area.left;
    const height = area.bottom - area.top;
    const radius = Math.min(width, height) * 0.12;
    const ringRadius = radius * 1.6;
    const centerX = area.left + width / 2;
    const centerY = area.top + height / 2;

    ctx.save();

    // Modern soft glow shadow
    ctx.shadowColor = 'rgba(59, 130, 246, 0.25)';
    ctx.shadowBlur = 15;
    ctx.shadowOffsetY = 4;
    
    // Core hub
    const gradient = ctx.createLinearGradient(centerX - radius, centerY - radius, centerX + radius, centerY + radius);
    gradient.addColorStop(0, '#60a5fa');
    gradient.addColorStop(1, '#3b82f6');
    ctx.fillStyle = gradient;
    ctx.beginPath();
    ctx.arc(centerX, centerY, radius, 0, Math.PI * 2);
    ctx.fill();

    // Outer subtle ring
    ctx.shadowColor = 'transparent';
    ctx.lineWidth = Math.max(3, radius * 0.15);
    ctx.strokeStyle = 'rgba(255, 255, 255, 0.8)';
    ctx.beginPath();
    ctx.arc(centerX, centerY, ringRadius, 0, Math.PI * 2);
    ctx.stroke();

    ctx.restore();
  },
};

ChartJS.register(centerTextPlugin);
ChartJS.register(chromeHubPlugin);

  const Dashboard = () => {
  usePageTitle('Dashboard');
  const { theme } = useTheme();
  const [scans, setScans]               = useState([]);
  const [selectedScan, setSelectedScan] = useState(readStoredScanId);
  const [metrics, setMetrics]           = useState(null);
  const [topFindings, setTopFindings]   = useState([]);
  const [loading, setLoading]           = useState(false);

  // Theme-aware text colors - direct mapping for maximum reliability
  const themeColors = useMemo(() => ({
    textPrimary: theme === 'dark' ? '#ffffff' : '#0b1220',
    borderRow: theme === 'dark' ? '#222228' : '#ebebef',
  }), [theme]);

  // Load scan list once; drop stored selection if that scan no longer exists
  useEffect(() => {
    getScans()
      .then((res) => {
        const data = res.data?.scans || res.data || [];
        setScans(data);
        setSelectedScan((current) => {
          if (!current) return current;
          const exists = data.some((s) => (s.scan_id || s._id) === current);
          return exists ? current : '';
        });
      })
      .catch((err) => console.error('Failed to load scans:', err));
  }, []);

  useEffect(() => {
    try {
      if (selectedScan) {
        localStorage.setItem(DASHBOARD_SCAN_KEY, selectedScan);
      } else {
        localStorage.removeItem(DASHBOARD_SCAN_KEY);
      }
    } catch {
      // ignore storage errors (private browsing, quota, etc.)
    }
  }, [selectedScan]);

  // Fetch aggregated metrics + top critical/high findings when scan changes
  useEffect(() => {
    if (!selectedScan) {
      setMetrics(null);
      setTopFindings([]);
      return;
    }
    setLoading(true);
    Promise.all([
      getDashboardMetrics(selectedScan),
      getFindings({ scan_id: selectedScan, severity: 'CRITICAL', limit: 5 }),
      getFindings({ scan_id: selectedScan, severity: 'HIGH', limit: 5 }),
    ])
      .then(([metricRes, critRes, highRes]) => {
        setMetrics(metricRes.data);
        const crits = critRes.data?.findings || critRes.data || [];
        const highs = highRes.data?.findings || highRes.data || [];
        setTopFindings([...crits, ...highs].slice(0, 10));
      })
      .catch((err) => console.error('Failed to load dashboard metrics:', err))
      .finally(() => setLoading(false));
  }, [selectedScan]);

  // ── Derived values from server-side aggregated metrics ──────
  const sevDist  = metrics?.severity_distribution || {};
  const provDist = metrics?.provider_distribution || {};
  const catDist  = metrics?.category_distribution || {};
  const statDist = metrics?.status_distribution   || {};

  const sevCounts  = SEVERITY_KEYS.map((k) => sevDist[k] || 0);
  const categories = Object.keys(catDist);
  const catCounts  = categories.map((k) => catDist[k] || 0);
  const awsCount   = provDist['AWS']   || 0;
  const azureCount = provDist['AZURE'] || 0;
  const openCount  = statDist['OPEN']  || 0;
  const totalFindings = metrics?.total_findings || 0;
  const donutArcStyle = {
    borderRadius: 0,
    borderWidth: 0,
    spacing: 0,
    hoverOffset: 4,
  };

  // ── Memoised chart data (only recomputes when metrics change) ──
  const severityChart = useMemo(() => ({
    labels: ['Critical','High','Medium','Low','Info'],
    datasets: [{
      data: sevCounts,
      backgroundColor: Object.values(SEVERITY_COLORS).map((c) => c + '99'),
      borderColor: Object.values(SEVERITY_COLORS),
      ...donutArcStyle,
    }],
  }), [sevCounts]);   // eslint-disable-line react-hooks/exhaustive-deps

  const categoryChart = useMemo(() => ({
    labels: categories,
    datasets: [{
      label: 'Findings',
      data: catCounts,
      backgroundColor: CATEGORY_COLORS.slice(0, categories.length).map((c) => c + 'cc'),
      borderColor: CATEGORY_COLORS.slice(0, categories.length),
      borderWidth: 2,
      borderRadius: 8,
      borderSkipped: false,
    }],
  }), [categories, catCounts]);   // eslint-disable-line react-hooks/exhaustive-deps

  const providerChart = useMemo(() => ({
    labels: ['AWS', 'AZURE'],
    datasets: [{
      data: [awsCount, azureCount],
      backgroundColor: ['rgba(255,153,0,0.6)', 'rgba(0,114,206,0.6)'],
      borderColor:     ['#ff9900', '#0072ce'],
      ...donutArcStyle,
    }],
  }), [awsCount, azureCount]);

  // Chart options with theme-aware text colors - recalculates when theme changes
  const chartOpts = useMemo(() => ({
    responsive: true,
    maintainAspectRatio: false,
    plugins: {
      legend: {
        position: 'top',
        labels: {
          usePointStyle: true,
          pointStyle: 'circle',
          color: themeColors.textPrimary,
          font: { size: 12, weight: '600' },
        },
      },
      tooltip: {
        backgroundColor: theme === 'dark' ? 'rgba(30, 41, 59, 0.95)' : 'rgba(255, 255, 255, 0.95)',
        titleColor: theme === 'dark' ? '#f8fafc' : '#0f172a',
        bodyColor: theme === 'dark' ? '#cbd5e1' : '#334155',
        borderColor: theme === 'dark' ? 'rgba(255,255,255,0.1)' : 'rgba(0,0,0,0.05)',
        borderWidth: 1,
        padding: 12,
        cornerRadius: 8,
        boxPadding: 4,
        titleFont: { size: 14, weight: '600', family: 'Inter, sans-serif' },
        bodyFont: { size: 13, family: 'Inter, sans-serif' },
        callbacks: {
          label: (ctx) => {
            const v = ctx.raw || 0;
            const total = ctx.chart._metasets?.[0]?.total || ctx.chart.data.datasets?.[0]?.data?.reduce((a,b)=>a+(b||0),0) || 0;
            const pct = total ? Math.round((v/total)*100) : 0;
            return ` ${ctx.label || ''}: ${v} (${pct}%)`;
          },
        },
      },
    },
    animation: { animateScale: true },
  }), [themeColors, theme]);

  const barOpts = useMemo(() => ({
    ...chartOpts,
    scales: {
      x: {
        ticks: { color: themeColors.textPrimary, font: { weight: '600' } },
        grid:  { color: themeColors.borderRow },
      },
      y: {
        ticks: { color: themeColors.textPrimary, font: { weight: '600' } },
        grid:  { color: themeColors.borderRow },
      },
    },
  }), [chartOpts, themeColors, theme]);

  // Doughnut-specific options (show total in center) - recalculates when theme changes
  const donutOpts = useMemo(() => ({
    ...chartOpts,
    cutout: '80%',
    radius: '95%',
    rotation: -90,
    circumference: 360,
    layout: {
      padding: 10,
    },
    elements: {
      arc: {
        borderRadius: 4,
        borderWidth: 2,
        borderColor: theme === 'dark' ? '#1e293b' : '#ffffff',
        spacing: 2,
      },
    },
    plugins: {
      ...chartOpts.plugins,
      chromeHub: {
        enabled: true,
      },
      centerText: {
        text: `${totalFindings}`,
        font: { size: 28, weight: '800' },
        color: themeColors.textPrimary,
      },
    },
  }), [chartOpts, totalFindings, themeColors, theme]);

  return (
    <div>
      <div className="page-header">
        <div>
          <h1>Risk Dashboard</h1>
          <p>Aggregated security posture across AWS and Azure</p>
        </div>
        <div className="page-header-actions">
          <label htmlFor="scan-selector" className="sr-only">Select scan</label>
          <select
            id="scan-selector"
            className="dashboard-scan-select"
            value={selectedScan}
            onChange={(e) => setSelectedScan(e.target.value)}
            aria-label="Select scan to display metrics"
          >
            <option value="">Select Scan</option>
            {scans.map((s) => (
              <option key={s.scan_id || s._id} value={s.scan_id || s._id}>
                {s.scan_id || s._id} — {s.status}
              </option>
            ))}
          </select>
        </div>
      </div>

      {/* Stats */}
      <div className="stats-grid">
        {[
          { label: 'Total Findings', value: totalFindings, color: 'var(--text-primary)' },
          { label: 'Critical',       value: sevCounts[0],  color: 'var(--sev-critical)' },
          { label: 'High',           value: sevCounts[1],  color: 'var(--sev-high)' },
          { label: 'Open Issues',    value: openCount,     color: 'var(--sev-medium)' },
          { label: 'AWS',            value: awsCount,      color: 'var(--provider-aws)' },
          { label: 'Azure',          value: azureCount,    color: 'var(--provider-azure)' },
        ].map((s) => (
          <div className="stat-card" key={s.label}>
            <div className="stat-value" style={{ color: s.color }}>{s.value}</div>
            <div className="stat-label">{s.label}</div>
          </div>
        ))}
      </div>

      {loading ? (
        <div className="loading-state" role="status" aria-label="Loading metrics">
          <div className="spinner" aria-hidden="true" /><p>Loading metrics…</p>
        </div>
      ) : (
        <>
          {/* Charts */}
          <div className="charts-grid">
            <div className="card">
              <div className="card-header">
                <span className="card-title">Findings by Severity</span>
              </div>
              <div className="chart-canvas">
                <Doughnut data={severityChart} options={donutOpts} />
              </div>
            </div>
            <div className="card">
              <div className="card-header">
                <span className="card-title">By Cloud Provider</span>
              </div>
              <div className="chart-canvas">
                <Doughnut data={providerChart} options={donutOpts} />
              </div>
            </div>
            <div className="card" style={{ gridColumn: 'span 2' }}>
              <div className="card-header">
                <span className="card-title">Findings by Service Category</span>
              </div>
              <div style={{ height: 'var(--chart-canvas-height)' }}>
                <Bar data={categoryChart} options={barOpts} />
              </div>
            </div>
          </div>

          {/* Recent Critical/High Findings */}
          <div className="card">
            <div className="card-header">
              <span className="card-title">⚠️ Critical & High Findings</span>
            </div>
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Resource</th><th>Provider</th><th>Category</th>
                    <th>Issue</th><th>Severity</th><th>Control</th>
                  </tr>
                </thead>
                <tbody>
                  {topFindings.map((f, i) => (
                    <tr key={i}>
                      <td style={{ fontFamily: 'monospace', fontSize: 12 }}>
                        {f.resource_name || f.resource_id}
                      </td>
                      <td><SeverityBadge severity={f.provider} type="provider" /></td>
                      <td>{f.category}</td>
                      <td style={{ maxWidth: 260 }}>{f.issue}</td>
                      <td><SeverityBadge severity={f.severity} /></td>
                      <td style={{ fontSize: 11 }}>
                        {f.control_id || '—'}
                      </td>
                    </tr>
                  ))}
                  {topFindings.length === 0 && (
                    <tr>
                      <td colSpan={6} style={{ textAlign: 'center', color: 'var(--sev-low)', padding: 20 }}>
                        ✅ No critical or high findings
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </>
      )}
    </div>
  );
};

export default Dashboard;

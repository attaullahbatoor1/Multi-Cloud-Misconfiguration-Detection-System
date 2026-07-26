import { useEffect, useState } from 'react';
import { useParams, useNavigate } from 'react-router-dom';
import { toast } from 'react-toastify';
import { getFindingById, remediateFinding, updateFinding } from '../api/apiClient';
import SeverityBadge from '../components/SeverityBadge';
import { normalizeStatus } from '../utils/status';
import usePageTitle from '../hooks/usePageTitle';

const FindingDetail = () => {
  usePageTitle('Finding Detail');
  const { id }       = useParams();
  const navigate     = useNavigate();
  const [finding, setFinding] = useState(null);
  const [loading, setLoading] = useState(true);
  const [remediating, setRemediating] = useState(false);
  const [remediationMessage, setRemediationMessage] = useState('');
  const [remediationError, setRemediationError] = useState('');

  useEffect(() => {
    getFindingById(id)
        .then((res) => setFinding({ ...res.data, status: normalizeStatus(res.data?.status) }))
      .catch((err) => console.error('Failed to load finding:', err))
      .finally(() => setLoading(false));
  }, [id]);

  const handleStatusChange = async (status) => {
    try {
      await updateFinding(id, { status });
      setFinding((prev) => ({ ...prev, status }));
      toast.success(`Status updated to ${status}`);
    } catch (err) {
      console.error('Failed to update finding status:', err);
    }
  };

  const handleRemediation = async () => {
    if (!finding) return;
    setRemediating(true);
    setRemediationMessage('');
    setRemediationError('');
    try {
      const res = await remediateFinding(id);
      const data = res?.data || {};
      const nextStatus = data.updated_status || 'RESOLVED';
      if (!data.success && nextStatus !== 'RESOLVED') {
        throw new Error(data.message || 'Remediation failed');
      }
      setFinding((prev) => ({ ...prev, status: nextStatus }));
      setRemediationMessage(data.message || 'The recommended remediation was applied successfully.');
      setRemediationError('');
      toast.success(data.message || 'Remediation completed successfully');
      await getFindingById(id).then((res) => setFinding({ ...res.data, status: normalizeStatus(res.data?.status) }));
    } catch (err) {
      const message = err?.response?.data?.detail || err?.message || 'Remediation failed';
      const isBootstrapIssue = /no alternate admin user|cannot automatically remediate the last subscription rbac admin/i.test(message);
      const isPermissionIssue = err?.response?.status === 409 || /permission denied/i.test(message);
      const showGuidanceBanner = isPermissionIssue || isBootstrapIssue;
      setRemediationMessage('');
      setRemediationError(showGuidanceBanner ? message : '');
      if (showGuidanceBanner) {
        toast.warning(
          isBootstrapIssue
            ? 'Add your Azure user Object ID in Cloud Accounts, then click Remediate again.'
            : 'Azure permissions are required before remediation can run.',
        );
      } else {
        toast.error(message);
        console.error('Failed to remediate finding:', err);
      }
      await getFindingById(id)
        .then((res) => setFinding({ ...res.data, status: normalizeStatus(res.data?.status) }))
        .catch(() => {});
    } finally {
      setRemediating(false);
    }
  };

  const normalizedStatus = normalizeStatus(finding?.status);
  const ruleId = finding?.rule_id || finding?.ruleId;
  const extractAzCliCommand = (text) => {
    if (!text) return '';
    if (text.includes('az role assignment create')) {
      return text.slice(text.indexOf('az role assignment create')).trim();
    }
    if (text.includes('az role assignment delete')) {
      return text.slice(text.indexOf('az role assignment delete')).trim();
    }
    return '';
  };
  const azCliCommand = extractAzCliCommand(remediationError);
  const remediationErrorSummary = azCliCommand
    ? remediationError.slice(0, remediationError.indexOf(azCliCommand)).trim()
    : remediationError;
  const remediationErrorTitle = /no alternate admin user|cannot automatically remediate the last subscription rbac admin/i.test(remediationError)
    ? 'One-time Azure setup required'
    : 'Azure permissions required';
  const supportedRemediationRules = [
    'AWS-S3-001',
    'AZ-STOR-001',
    'AZ-STOR-002',
    'AZ-STOR-003',
    'AZ-STOR-004',
    'AWS-IAM-001',
    'AWS-IAM-002',
    'AWS-IAM-003',
    'AWS-IAM-004',
    'AWS-SG-001',
    'AZ-NSG-001',
    'AZ-IAM-001',
    'AZ-IAM-002',
    'AZ-DB-001',
    'AZ-DB-002',
    'AZ-DB-003',
    'AZ-DB-004',
    'AZ-COMP-001',
  ];
  const canRemediate = supportedRemediationRules.includes(ruleId);
  const requiresRootCredentials = ruleId === 'AWS-IAM-002' || ruleId === 'AWS-IAM-001';
  const isRemediated = normalizedStatus === 'RESOLVED';
  const canChangeStatus = !isRemediated;

  if (loading) return <div className="loading-state" role="status" aria-label="Loading finding"><div className="spinner" aria-hidden="true" /></div>;
  if (!finding) return <div className="empty-state">Finding not found.</div>;

  const rows = [
    ['Finding ID',        finding.finding_id || finding._id],
    ['Scan ID',           finding.scan_id],
    ['Provider',          <SeverityBadge severity={finding.provider} type="provider" />],
    ['Account ID',        finding.account_id],
    ['Region',            finding.region || '—'],
    ['Resource ID',       finding.resource_id],
    ['Resource Name',     finding.resource_name || '—'],
    ['Category',          finding.category],
    ['Severity',          <SeverityBadge severity={finding.severity} />],
    ['Status',            <SeverityBadge severity={finding.status} type="status" />],
    ['CIS/OWASP Control', finding.control_id ? `${finding.control_id} — ${finding.control_name || ''}` : '—'],
    ['Detected At',       finding.detected_at ? new Date(finding.detected_at).toLocaleString() : '—'],
  ];

  return (
    <div>
      <button className="back-btn" onClick={() => navigate(-1)}>
        ← Back to Findings
      </button>

      <div className="page-header">
        <div>
          <h1>Finding Detail</h1>
          {/* ✅ uses CSS var via .page-header p rule in App.css */}
          <p>{finding.issue}</p>
        </div>
        <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
          {canRemediate && (
            <button
              className="btn btn-outline"
              onClick={handleRemediation}
              disabled={remediating || isRemediated}
              style={{
                fontSize: 12,
                minWidth: 112,
                ...(isRemediated && {
                  background: 'var(--success-bg, #ecfdf3)',
                  borderColor: 'var(--success, #16a34a)',
                  color: 'var(--success, #16a34a)',
                }),
              }}
            >
              {remediating ? 'Remediating…' : isRemediated ? 'Remediated' : 'Remediate'}
            </button>
          )}
          {canChangeStatus && ['OPEN', 'ACK', 'RESOLVED'].map((s) => (
            <button
              key={s}
              className="btn btn-outline"
              aria-pressed={normalizeStatus(finding.status) === s}
              style={{
                fontSize: 12,
                ...(normalizeStatus(finding.status) === s && {
                  borderColor: 'var(--accent)',
                  color:       'var(--accent)',
                }),
              }}
              onClick={() => handleStatusChange(s)}
            >
              Mark {s}
            </button>
          ))}
        </div>
      </div>

      {(ruleId === 'AZ-IAM-001' || ruleId === 'AZ-IAM-002') && !isRemediated && (
        <div className="card" style={{ borderLeft: '4px solid var(--accent)', marginBottom: 16 }}>
          <div className="card-header">
            <span className="card-title">One-time setup for IAM remediation</span>
          </div>
          <div className="detail-val" style={{ lineHeight: 1.6 }}>
            If Remediate fails because Azure blocks deleting the last subscription admin, add your Azure user
            Object ID in <strong>Cloud Accounts</strong> under <strong>IAM Remediation User Object ID</strong>,
            then click Validate and Remediate again. Get it with:{' '}
            <code>az ad signed-in-user show --query id -o tsv</code>
          </div>
        </div>
      )}

      {requiresRootCredentials && !isRemediated && (
        <div className="card" style={{ borderLeft: '4px solid var(--accent)', marginBottom: 16 }}>
          <div className="card-header">
            <span className="card-title">Root credentials required</span>
          </div>
          <div className="detail-val" style={{ lineHeight: 1.6 }}>
            This IAM finding affects the AWS root account. Auto-remediation needs root account access keys
            configured in <strong>Cloud Accounts</strong> (optional Root Access Key fields), or you can fix it
            manually in the AWS Console under <strong>Security Credentials → MFA</strong>.
          </div>
        </div>
      )}

      {remediationError && (
        <div className="card" style={{ borderLeft: '4px solid var(--danger, #dc2626)', marginBottom: 16 }}>
          <div className="card-header">
            <span className="card-title">{remediationErrorTitle}</span>
          </div>
          <div className="detail-val" style={{ lineHeight: 1.6 }}>
            {remediationErrorSummary}
            {azCliCommand && (
              <>
                <div style={{ marginTop: 12, marginBottom: 8, fontWeight: 600 }}>
                  Run in Azure Cloud Shell or Azure CLI:
                </div>
                <pre
                  className="evidence-box"
                  style={{ margin: 0, whiteSpace: 'pre-wrap', wordBreak: 'break-word' }}
                >
                  {azCliCommand}
                </pre>
              </>
            )}
          </div>
        </div>
      )}

      {remediationMessage && isRemediated && (
        <div className="card" style={{ borderLeft: '4px solid var(--success, #16a34a)', background: 'var(--success-bg, #ecfdf3)' }}>
          <div className="card-header">
            <span className="card-title">✅ Remediation Applied</span>
          </div>
          <div className="detail-val" style={{ lineHeight: 1.6 }}>{remediationMessage}</div>
        </div>
      )}

      <div className="card">
        <div className="card-header">
          <span className="card-title">📋 Finding Information</span>
        </div>
        {rows.map(([key, val]) => (
          <div className="detail-row" key={key}>
            <div className="detail-key">{key}</div>
            {/* ✅ color comes from .detail-val in App.css → var(--text-primary) */}
            <div className="detail-val">{val}</div>
          </div>
        ))}
        {finding.description && (
          <div className="detail-row">
            <div className="detail-key">Description</div>
            <div className="detail-val" style={{ lineHeight: 1.6 }}>
              {finding.description}
            </div>
          </div>
        )}
      </div>

      {finding.evidence && (
        <div className="card">
          <div className="card-header">
            <span className="card-title">🔎 Evidence</span>
          </div>
          {/* ✅ color comes from .evidence-box → var(--evidence-text) */}
          <div className="evidence-box">{finding.evidence}</div>
        </div>
      )}

      <div className="card">
        <div className="card-header">
          <span className="card-title">✅ Remediation Guidance</span>
        </div>
        {/* ✅ color comes from .remediation-box → var(--remediation-text) */}
        <div className="remediation-box">{finding.remediation}</div>
      </div>
    </div>
  );
};

export default FindingDetail;

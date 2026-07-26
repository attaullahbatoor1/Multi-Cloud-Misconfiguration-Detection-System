import { useEffect, useState } from 'react';
import { toast } from 'react-toastify';
import SeverityBadge from '../components/SeverityBadge';
import { getAccounts, addAccount, validateAccount, deleteAccount } from '../api/apiClient';

const PROVIDERS = ['AWS', 'AZURE'];

const EMPTY_FORM = {
  provider: '', account_name: '',
  access_key_id: '', secret_access_key: '', region: '',
  root_access_key_id: '', root_secret_access_key: '',
  tenant_id: '', client_id: '', client_secret: '', subscription_id: '',
  remediation_bootstrap_object_id: '',
};

const EMPTY_AWS = { ...EMPTY_FORM, provider: 'AWS' };
const EMPTY_AZURE = { ...EMPTY_FORM, provider: 'AZURE' };

const isValidatedAccount = (status) => String(status || '').toUpperCase() === 'VALIDATED';

const validateProvider = (provider) => {
  if (!provider || !PROVIDERS.includes(provider)) {
    return 'Please select a provider';
  }
  return '';
};

const AWS_REGIONS = ['us-east-1', 'us-west-2', 'eu-west-1', 'ap-southeast-1', 'ap-south-1'];

const Accounts = () => {
  const [accounts, setAccounts]       = useState([]);
  const [showForm, setShowForm]       = useState(false);
  const [saving, setSaving]           = useState(false);
  const [showSecrets, setShowSecrets] = useState({});
  const [form, setForm]               = useState(EMPTY_FORM);
  const [errors, setErrors]         = useState({});
  const [deleteTarget, setDeleteTarget] = useState(null);

  const closeForm = () => {
    setShowForm(false);
    setForm(EMPTY_FORM);
    setShowSecrets({});
    setErrors({});
  };

  const openForm = () => {
    setForm(EMPTY_FORM);
    setShowSecrets({});
    setErrors({});
    setShowForm(true);
  };

  const fetchAccounts = async () => {
    try {
      const res = await getAccounts();
      setAccounts(res.data?.accounts || []);
    } catch {
      toast.error('Failed to load accounts');
    }
  };

  useEffect(() => { fetchAccounts(); }, []);

  const handleProviderChange = (provider) => {
    if (provider === 'AWS') {
      setForm({ ...EMPTY_AWS });
    } else if (provider === 'AZURE') {
      setForm({ ...EMPTY_AZURE });
    } else {
      setForm({ ...EMPTY_FORM });
    }
    setShowSecrets({});
    if (errors.provider) {
      setErrors((prev) => ({ ...prev, provider: '' }));
    }
  };

  const toggleSecret = (field) => {
    setShowSecrets((prev) => ({ ...prev, [field]: !prev[field] }));
  };

  // ✅ FIXED — removed invalid `'var(--text-muted)'` bare string from style object
  const SecretInput = ({ field, placeholder, label }) => (
    <div className="form-group">
      <label className="form-label">{label}</label>
      <div style={{ position: 'relative', display: 'flex', alignItems: 'center' }}>
        <input
          type={showSecrets[field] ? 'text' : 'password'}
          placeholder={placeholder}
          value={form[field]}
          onChange={(e) => setForm({ ...form, [field]: e.target.value })}
          autoComplete="new-password"
          style={{ paddingRight: 36, width: '100%' }}
        />
        <button
          type="button"
          onClick={() => toggleSecret(field)}
          style={{
            position: 'absolute', right: 8,
            background: 'none', border: 'none',
            cursor: 'pointer', fontSize: 14,
            color: 'var(--text-primary)',        // ✅ FIXED
          }}>
          {showSecrets[field] ? '🙈' : '👁'}
        </button>
      </div>
    </div>
  );

  const handleAdd = async () => {
    const providerError = validateProvider(form.provider);
    if (providerError) {
      setErrors({ provider: providerError });
      document.getElementById('account-provider')?.focus();
      return;
    }
    setErrors({});
    if (!form.account_name.trim()) return toast.warn('Account name is required.');
    if (form.provider === 'AWS') {
      if (!form.access_key_id.trim())     return toast.warn('AWS Access Key ID is required.');
      if (!form.secret_access_key.trim()) return toast.warn('AWS Secret Access Key is required.');
    }
    if (form.provider === 'AZURE') {
      if (!form.tenant_id.trim())       return toast.warn('Azure Tenant ID is required.');
      if (!form.client_id.trim())       return toast.warn('Azure Client ID is required.');
      if (!form.client_secret.trim())   return toast.warn('Azure Client Secret is required.');
      if (!form.subscription_id.trim()) return toast.warn('Azure Subscription ID is required.');
    }

    setSaving(true);
    const accountName = form.account_name.trim();
    try {
      const payload = {
        ...form,
        region: form.region || (form.provider === 'AWS' ? 'us-east-1' : 'eastus'),
      };
      if (form.provider === 'AWS') {
        if (!payload.root_access_key_id?.trim()) delete payload.root_access_key_id;
        if (!payload.root_secret_access_key?.trim()) delete payload.root_secret_access_key;
      }
      await addAccount(payload);
      toast.success(`Account "${accountName}" added and credentials encrypted!`);
      closeForm();
      const refreshed = await getAccounts();
      setAccounts(refreshed.data?.accounts || []);
      const created = (refreshed.data?.accounts || []).find(
        (a) => a.account_name === accountName
      );
      if (created?.account_id) {
        const valRes = await validateAccount(created.account_id);
        const { status, message } = valRes.data || {};
        if (status === 'VALIDATED') {
          toast.success(`${accountName}: ${message}`);
        } else {
          toast.error(`${accountName}: ${message || 'Validation failed'}`);
        }
        const latest = await getAccounts();
        setAccounts(latest.data?.accounts || []);
      }
    } catch (e) {
      toast.error(e.response?.data?.detail || 'Failed to add account');
    } finally {
      setSaving(false);
    }
  };

  const handleValidate = async (account_id, name) => {
    try {
      const res = await validateAccount(account_id);
      const { status, message, root_remediation_status: rootStatus } = res.data || {};
      if (status === 'VALIDATED') {
        if (rootStatus === 'INVALID') {
          toast.warn(`${name}: ${message}`);
        } else {
          toast.success(`${name}: ${message}`);
        }
      } else {
        toast.error(`${name}: ${message || 'Validation failed'}`);
      }
      fetchAccounts();
    } catch (err) {
      toast.error(err.response?.data?.detail || 'Validation failed');
    }
  };

  const handleDeleteRequest = (account_id, name) => {
    setDeleteTarget({ account_id, name });
  };

  const handleDeleteConfirm = async () => {
    if (!deleteTarget?.account_id) return;
    try {
      await deleteAccount(deleteTarget.account_id);
      toast.success('Account removed.');
      setDeleteTarget(null);
      fetchAccounts();
    } catch {
      toast.error('Failed to delete account');
    }
  };

  const closeDeleteModal = () => setDeleteTarget(null);

  return (
    <div>
      <div className="page-header">
        <div>
          <h1>Cloud Accounts</h1>
          <p>Manage AWS and Azure connections for scanning</p>
        </div>
        {!showForm && (
          <button type="button" className="btn btn-primary" onClick={openForm}>
            + Add Account
          </button>
        )}
      </div>

      {/* ── Add Account Form ── */}
      {showForm && (
        <div className="card accounts-form-card">
          <div className="card-header">
            <span className="card-title">Connect Cloud Account</span>
            <button
              type="button"
              className="accounts-form-close"
              onClick={closeForm}
              disabled={saving}
              aria-label="Close form"
            >
              <svg viewBox="0 0 24 24" fill="none" aria-hidden="true">
                <path
                  d="M6 6l12 12M18 6L6 18"
                  stroke="currentColor"
                  strokeWidth="2.25"
                  strokeLinecap="round"
                />
              </svg>
            </button>
          </div>

          <form
            className="accounts-form"
            autoComplete="off"
            onSubmit={(e) => { e.preventDefault(); handleAdd(); }}
          >

            {/* Provider */}
            <div className={`form-group${errors.provider ? ' form-group--has-error' : ''}`}>
              <label className="form-label" htmlFor="account-provider">Provider *</label>
              <select
                id="account-provider"
                value={form.provider}
                onChange={(e) => handleProviderChange(e.target.value)}
                className={[
                  !form.provider ? 'select-placeholder' : '',
                  errors.provider ? 'field-invalid' : '',
                ].filter(Boolean).join(' ')}
                aria-invalid={!!errors.provider}
                aria-required="true"
                aria-describedby={errors.provider ? 'provider-error' : undefined}
              >
                <option value="" disabled hidden>Select a provider</option>
                <option value="AWS">AWS</option>
                <option value="AZURE">Azure</option>
              </select>
              {errors.provider && (
                <span id="provider-error" className="error-message" role="alert">
                  {errors.provider}
                </span>
              )}
            </div>

            {/* Account Name */}
            <div className="form-group">
              <label className="form-label">Account Name / Alias *</label>
              <input
                placeholder="e.g. Production AWS Account"
                value={form.account_name}
                onChange={(e) => setForm({ ...form, account_name: e.target.value })}
                autoComplete="off"
              />
            </div>

            {/* ── AWS Fields ── */}
            {form.provider === 'AWS' && (
              <>
                <div className="form-group">
                  <label className="form-label">Access Key ID *</label>
                  <input
                    placeholder="Enter your 20-character AWS access key ID"
                    value={form.access_key_id}
                    onChange={(e) => setForm({ ...form, access_key_id: e.target.value })}
                    autoComplete="off"
                  />
                </div>
                <SecretInput
                  field="secret_access_key"
                  label="Secret Access Key *"
                  placeholder="Enter your AWS secret access key"
                />
                <div className="form-group">
                  <label className="form-label">Default Region</label>
                  <select value={form.region}
                    onChange={(e) => setForm({ ...form, region: e.target.value })}>
                    <option value="">Select default region</option>
                    {AWS_REGIONS.map((r) => (
                      <option key={r} value={r}>{r}</option>
                    ))}
                  </select>
                </div>
                <div className="accounts-form-notice" role="note" style={{ marginBottom: 12 }}>
                  <span className="accounts-form-notice__icon" aria-hidden="true">ℹ️</span>
                  <span>
                    Use an IAM user for scanning. For root IAM remediations (root MFA / root access keys),
                    optionally add root account keys below. Remove root keys from AWS after remediation.
                  </span>
                </div>
                <div className="form-group">
                  <label className="form-label">Root Access Key ID (optional, for IAM remediation)</label>
                  <input
                    placeholder="Root account access key ID"
                    value={form.root_access_key_id}
                    onChange={(e) => setForm({ ...form, root_access_key_id: e.target.value })}
                    autoComplete="off"
                  />
                </div>
                <SecretInput
                  field="root_secret_access_key"
                  label="Root Secret Access Key (optional, for IAM remediation)"
                  placeholder="Root account secret access key"
                />
              </>
            )}

            {/* ── Azure Fields ── */}
            {form.provider === 'AZURE' && (
              <>
                <div className="form-group">
                  <label className="form-label">Tenant ID *</label>
                  <input
                    placeholder="Enter your Azure tenant ID (GUID)"
                    value={form.tenant_id}
                    onChange={(e) => setForm({ ...form, tenant_id: e.target.value })}
                    autoComplete="off"
                  />
                </div>
                <div className="form-group">
                  <label className="form-label">Client ID *</label>
                  <input
                    placeholder="Enter your Azure application client ID"
                    value={form.client_id}
                    onChange={(e) => setForm({ ...form, client_id: e.target.value })}
                    autoComplete="off"
                  />
                </div>
                <SecretInput
                  field="client_secret"
                  label="Client Secret *"
                  placeholder="Enter your Azure client secret"
                />
                <div className="form-group">
                  <label className="form-label">Subscription ID *</label>
                  <input
                    placeholder="Enter your Azure subscription ID (GUID)"
                    value={form.subscription_id}
                    onChange={(e) => setForm({ ...form, subscription_id: e.target.value })}
                    autoComplete="off"
                  />
                </div>
                <div className="form-group">
                  <label className="form-label">IAM Remediation User Object ID (optional)</label>
                  <input
                    placeholder="Your Azure user Object ID for one-click IAM remediation"
                    value={form.remediation_bootstrap_object_id}
                    onChange={(e) => setForm({ ...form, remediation_bootstrap_object_id: e.target.value })}
                    autoComplete="off"
                  />
                </div>
              </>
            )}

            <div className="accounts-form-notice" role="note">
              <span className="accounts-form-notice__icon" aria-hidden="true">🔒</span>
              <span>Credentials are encrypted with AES-256-GCM before storage.</span>
            </div>

            <div className="accounts-form-actions">
              <button
                type="button"
                className="btn btn-secondary"
                onClick={closeForm}
                disabled={saving}
              >
                Cancel
              </button>
              <button
                type="submit"
                className="btn btn-primary"
                disabled={saving}
              >
                {saving ? 'Saving…' : 'Save Account'}
              </button>
            </div>
          </form>
        </div>
      )}

      {deleteTarget && (
        <div className="accounts-delete-modal-backdrop" role="presentation" onClick={closeDeleteModal}>
          <div
            className="accounts-delete-modal"
            role="dialog"
            aria-modal="true"
            aria-labelledby="delete-account-title"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="accounts-delete-modal__icon" aria-hidden="true">
              <span>!</span>
            </div>
            <h3 id="delete-account-title">Remove account?</h3>
            <p>
              This will permanently remove <strong>{deleteTarget.name}</strong> from your connected accounts.
              This action cannot be undone.
            </p>
            <div className="accounts-delete-modal__actions">
              <button type="button" className="btn btn-secondary" onClick={closeDeleteModal}>
                Cancel
              </button>
              <button type="button" className="btn btn-danger" onClick={handleDeleteConfirm}>
                Remove Account
              </button>
            </div>
          </div>
        </div>
      )}

      {/* ── Accounts Table ── */}
      <div className="card">
        <div className="card-header">
          <span className="card-title">Connected Accounts ({accounts.length})</span>
          <button type="button" className="btn btn-outline" onClick={fetchAccounts}>
            ↻ Refresh
          </button>
        </div>
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Name</th><th>Provider</th><th>Region</th>
                <th>Status</th><th>Added</th><th>Actions</th>
              </tr>
            </thead>
            <tbody>
              {accounts.length === 0 && (
                <tr>
                  <td colSpan={6} className="empty-state">
                    No cloud accounts connected yet. Click "+ Add Account" to start.
                  </td>
                </tr>
              )}
              {accounts.map((a) => {
                const validated = isValidatedAccount(a.status);
                return (
                <tr key={a.account_id} onClick={(e) => e.stopPropagation()}>
                  <td style={{ fontWeight: 600, color: 'var(--text-primary)' }}>
                    {a.account_name}
                  </td>
                  <td><SeverityBadge severity={a.provider} type="provider" /></td>
                  {/* ✅ FIXED — added color: */}
                  <td style={{ fontSize: 12 }}>
                    {a.region || '—'}
                  </td>
                  <td>
                    <span className={`badge badge-${(a.status || 'pending').toLowerCase()}`}>
                      {a.status || 'PENDING'}
                    </span>
                    {a.provider === 'AWS' && a.status === 'VALIDATED' && a.root_remediation_status === 'INVALID' && (
                      <div style={{ fontSize: 11, color: 'var(--text-muted)', marginTop: 4 }}>
                        Root remediation keys invalid
                      </div>
                    )}
                  </td>
                  {/* ✅ FIXED — added color: */}
                  <td style={{ fontSize: 12 }}>
                    {a.created_at ? new Date(a.created_at).toLocaleDateString() : '—'}
                  </td>
                  <td>
                    <div className="table-action-btns">
                      <button
                        type="button"
                        className="btn btn-outline"
                        onClick={() => handleValidate(a.account_id, a.account_name)}
                        disabled={validated}
                        title={validated ? 'This account is already validated' : 'Validate this account'}
                      >
                        {validated ? '✓ Validated' : '✓ Validate'}
                      </button>
                      <button
                        type="button"
                        className="btn btn-danger"
                        onClick={() => handleDeleteRequest(a.account_id, a.account_name)}
                      >
                        Delete
                      </button>
                    </div>
                  </td>
                </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};

export default Accounts;

import { useState, useEffect, useRef } from 'react';
import { pdf } from '@react-pdf/renderer';
import FindingsReportPDF from './FindingsReportPDF';

const ReportModal = ({ findings, scanId, onClose }) => {
  const [blobUrl, setBlobUrl]   = useState(null);
  const [loading, setLoading]   = useState(true);
  const [error, setError]       = useState(false);
  const modalRef = useRef(null);

  // ── Generate PDF Blob on mount ───────────────────────────────
  useEffect(() => {
    const generate = async () => {
      try {
        const doc  = <FindingsReportPDF findings={findings} scanId={scanId} />;
        const blob = await pdf(doc).toBlob();               // ← renders to Blob
        const url  = URL.createObjectURL(blob);             // ← secure Blob URL
        setBlobUrl(url);
      } catch (e) {
        console.error(e);
        setError(true);
      } finally {
        setLoading(false);
      }
    };
    generate();

    // Cleanup Blob URL on unmount to free memory
    return () => { if (blobUrl) URL.revokeObjectURL(blobUrl); };
  }, []);

  // ── Close on Escape key ──────────────────────────────────────
  useEffect(() => {
    const handleKey = (e) => { if (e.key === 'Escape') onClose(); };
    window.addEventListener('keydown', handleKey);
    // Move focus into modal on open
    modalRef.current?.focus();
    return () => window.removeEventListener('keydown', handleKey);
  }, [onClose]);

  // ── Download handler ─────────────────────────────────────────
  const handleDownload = () => {
    const a        = document.createElement('a');
    a.href         = blobUrl;
    a.download     = `MDS-Report-${scanId?.slice(0, 8) || 'export'}-${Date.now()}.pdf`;
    a.click();
  };

  return (
    <>
      {/* Backdrop */}
      <div
        onClick={onClose}
        role="presentation"
        style={{
          position: 'fixed', inset: 0,
          background: 'var(--bg-overlay)',
          zIndex: 998,
        }}
      />

      {/* Modal */}
      <div
        ref={modalRef}
        role="dialog"
        aria-modal="true"
        aria-labelledby="report-modal-title"
        tabIndex={-1}
        style={{
        position:        'fixed',
        top:             '50%',
        left:            '50%',
        transform:       'translate(-50%, -50%)',
        width:           'min(90vw, 1100px)',
        height:          '88vh',
        background:      'var(--bg-surface)',
        border:          '1px solid var(--border-base)',
        borderRadius:    12,
        zIndex:          999,
        display:         'flex',
        flexDirection:   'column',
        overflow:        'hidden',
        boxShadow:       '0 25px 60px rgba(0,0,0,0.4)',
      }}>

        {/* ── Modal Header ── */}
        <div style={{
          display:         'flex',
          alignItems:      'center',
          justifyContent:  'space-between',
          padding:         '14px 20px',
          borderBottom:    '1px solid var(--border-base)',
          background:      'var(--bg-surface)',
          flexShrink:      0,
        }}>
          <div>
            <span id="report-modal-title" style={{ fontWeight: 700, fontSize: 15, color: 'var(--text-primary)' }}>
              📄 PDF Report Preview
            </span>
            <span style={{ fontSize: 12, color: 'var(--text-primary)', marginLeft: 10 }}>
              {findings.length} findings · Scan {scanId?.slice(0, 12)}…
            </span>
          </div>
          <div style={{ display: 'flex', gap: 8 }}>
            {/* Download Button */}
            <button
              className="btn btn-primary"
              onClick={handleDownload}
              disabled={!blobUrl}
              style={{ gap: 6 }}
            >
              ⬇️ Download PDF
            </button>
            {/* Close Button */}
            <button className="btn btn-outline" onClick={onClose}>
              ✕ Close
            </button>
          </div>
        </div>

        {/* ── PDF Preview Area ── */}
        <div style={{ flex: 1, overflow: 'hidden', background: '#525659' }}>
          {loading && (
            <div className="loading-state" style={{ paddingTop: 80 }}>
              <div className="spinner" />
              <p style={{ marginTop: 12, color: 'var(--text-primary)' }}>
                Generating PDF report…
              </p>
            </div>
          )}
          {error && (
            <div className="empty-state" style={{ paddingTop: 80 }}>
              <p style={{ color: 'var(--sev-critical)' }}>
                ❌ Failed to generate PDF. Please try again.
              </p>
            </div>
          )}
          {blobUrl && !loading && (
            <iframe
              src={blobUrl}
              title="PDF Preview"
              style={{
                width:  '100%',
                height: '100%',
                border: 'none',
              }}
            />
          )}
        </div>
      </div>
    </>
  );
};

export default ReportModal;

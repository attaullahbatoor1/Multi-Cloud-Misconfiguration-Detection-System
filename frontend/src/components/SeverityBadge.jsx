import { normalizeStatus } from '../utils/status';

const SeverityBadge = ({ severity, type = 'severity' }) => {
  if (!severity) return null;
  const value = type === 'status' ? normalizeStatus(severity) : severity;
  const cls = type === 'severity'
    ? `badge badge-severity badge-${value.toLowerCase()}`
    : `badge badge-${type}-${value.toLowerCase()}`;
  return (
    <span className={cls} role="status" aria-label={`${type}: ${value}`}>
      {value}
    </span>
  );
};

export default SeverityBadge;

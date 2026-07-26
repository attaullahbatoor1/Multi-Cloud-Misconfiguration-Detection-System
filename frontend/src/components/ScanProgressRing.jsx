import './ScanProgressRing.css';

const SIZES = {
  xs: 20,
  sm: 28,
  md: 48,
  lg: 88,
};

/**
 * Modern gradient progress ring — used while scans are running.
 */
const ScanProgressRing = ({
  size = 'md',
  label,
  className = '',
  ariaLabel = 'Loading',
}) => {
  const px = typeof size === 'number' ? size : SIZES[size] || SIZES.md;
  const showLabel = label && px >= 48;

  return (
    <div
      className={`scan-progress-ring ${className}`}
      style={{ width: px, height: px }}
      role="status"
      aria-label={ariaLabel}
    >
      <div className="scan-progress-ring__glow" aria-hidden="true" />
      <div className="scan-progress-ring__arc" aria-hidden="true" />
      {showLabel && (
        <span className="scan-progress-ring__label">{label}</span>
      )}
    </div>
  );
};

export default ScanProgressRing;

export const normalizeStatus = (value) => {
  if (!value) return value;
  const upper = String(value).trim().toUpperCase();
  return upper === 'ACKNOWLEDGED' ? 'ACK' : upper;
};

export const normalizeFinding = (finding) => {
  if (!finding) return finding;
  return {
    ...finding,
    status: normalizeStatus(finding.status),
  };
};

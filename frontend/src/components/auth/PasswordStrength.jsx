import React from 'react';
import './PasswordStrength.css';

const PasswordStrength = ({ password }) => {
  const getStrength = () => {
    let strength = 0;

    if (!password) return { level: 0, label: 'None', color: '#ccc' };

    if (password.length >= 8) strength++;
    if (password.length >= 12) strength++;
    if (/[a-z]/.test(password) && /[A-Z]/.test(password)) strength++;
    if (/\d/.test(password)) strength++;
    if (/[^a-zA-Z\d]/.test(password)) strength++;

    const levels = [
      { level: 0, label: 'None', color: '#ccc' },
      { level: 1, label: 'Weak', color: '#f5576c' },
      { level: 2, label: 'Fair', color: '#f5a623' },
      { level: 3, label: 'Good', color: '#ffd700' },
      { level: 4, label: 'Strong', color: '#7ed321' },
      { level: 5, label: 'Very Strong', color: '#50c878' },
    ];

    return levels[strength];
  };

  const strength = getStrength();

  const requirements = [
    { label: 'At least 8 characters', met: password.length >= 8 },
    { label: 'Uppercase & lowercase letters', met: /[a-z]/.test(password) && /[A-Z]/.test(password) },
    { label: 'Numbers', met: /\d/.test(password) },
    { label: 'Special characters', met: /[^a-zA-Z\d]/.test(password) },
  ];

  if (!password) return null;

  return (
    <div className="password-strength">
      <div className="strength-bar">
        <div
          className="strength-fill"
          style={{
            width: `${(strength.level / 5) * 100}%`,
            backgroundColor: strength.color,
          }}
        />
      </div>
      <span className="strength-label" style={{ color: strength.color }}>
        {strength.label}
      </span>

      <div className="requirements">
        {requirements.map((req, idx) => (
          <div
            key={idx}
            className={`requirement ${req.met ? 'met' : 'unmet'}`}
          >
            <span className="check">{req.met ? '✓' : '✗'}</span>
            <span>{req.label}</span>
          </div>
        ))}
      </div>
    </div>
  );
};

export default PasswordStrength;

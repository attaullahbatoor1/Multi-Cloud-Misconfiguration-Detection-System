import { render, screen } from '@testing-library/react';
import SeverityBadge from '../components/SeverityBadge';

describe('SeverityBadge', () => {
  test('renders severity text', () => {
    render(<SeverityBadge severity="HIGH" />);
    expect(screen.getByText('HIGH')).toBeInTheDocument();
  });

  test('applies severity CSS class', () => {
    render(<SeverityBadge severity="CRITICAL" />);
    const badge = screen.getByText('CRITICAL');
    expect(badge).toHaveClass('badge', 'badge-severity', 'badge-critical');
  });

  test('applies type-based CSS class', () => {
    render(<SeverityBadge severity="AWS" type="provider" />);
    const badge = screen.getByText('AWS');
    expect(badge).toHaveClass('badge', 'badge-provider-aws');
  });

  test('has role="status" and aria-label', () => {
    render(<SeverityBadge severity="MEDIUM" type="severity" />);
    const badge = screen.getByRole('status');
    expect(badge).toHaveAttribute('aria-label', 'severity: MEDIUM');
  });

  test('returns null for falsy severity', () => {
    const { container } = render(<SeverityBadge severity={null} />);
    expect(container.firstChild).toBeNull();
  });

  test('returns null for undefined severity', () => {
    const { container } = render(<SeverityBadge />);
    expect(container.firstChild).toBeNull();
  });
});

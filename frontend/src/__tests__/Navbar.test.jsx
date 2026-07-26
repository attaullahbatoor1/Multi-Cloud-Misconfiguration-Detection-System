import { render, screen, fireEvent } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { ThemeProvider } from '../context/ThemeContext';
import Navbar from '../components/Navbar';

const renderNavbar = (onNavigate = jest.fn()) =>
  render(
    <ThemeProvider>
      <MemoryRouter initialEntries={['/']}>
        <Navbar onNavigate={onNavigate} />
      </MemoryRouter>
    </ThemeProvider>
  );

describe('Navbar', () => {
  test('renders all navigation items', () => {
    renderNavbar();
    expect(screen.getByText('Dashboard')).toBeInTheDocument();
    expect(screen.getByText('Scans')).toBeInTheDocument();
    expect(screen.getByText('Findings')).toBeInTheDocument();
    expect(screen.getByText('Cloud Accounts')).toBeInTheDocument();
    expect(screen.getByText('Audit Logs')).toBeInTheDocument();
  });

  test('nav items are buttons', () => {
    renderNavbar();
    const navButtons = screen.getAllByRole('button').filter(
      (btn) => btn.classList.contains('nav-item')
    );
    expect(navButtons.length).toBe(5);
  });

  test('active route has aria-current="page"', () => {
    renderNavbar();
    const dashboardBtn = screen.getByText('Dashboard').closest('button');
    expect(dashboardBtn).toHaveAttribute('aria-current', 'page');
  });

  test('inactive routes do not have aria-current', () => {
    renderNavbar();
    const scansBtn = screen.getByText('Scans').closest('button');
    expect(scansBtn).not.toHaveAttribute('aria-current');
  });

  test('has main navigation aria-label', () => {
    renderNavbar();
    const nav = screen.getByRole('navigation');
    expect(nav).toHaveAttribute('aria-label', 'Main navigation');
  });

  test('theme toggle button exists with aria-label', () => {
    renderNavbar();
    const toggle = screen.getByRole('button', { name: /switch to .* mode/i });
    expect(toggle).toBeInTheDocument();
  });

  test('calls onNavigate when a nav item is clicked', () => {
    const onNavigate = jest.fn();
    renderNavbar(onNavigate);
    fireEvent.click(screen.getByText('Scans'));
    expect(onNavigate).toHaveBeenCalledTimes(1);
  });

  test('renders brand name', () => {
    renderNavbar();
    expect(screen.getByText(/Multi-Cloud MDS/)).toBeInTheDocument();
  });
});

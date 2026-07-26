import { useLocation, useNavigate } from 'react-router-dom';
import { useTheme } from '../context/ThemeContext';
import { useAuth } from '../context/AuthContext';
import { LayoutDashboard, ShieldAlert, ListChecks, Cloud, FileText, Sun, Moon, LogOut } from 'lucide-react';
import SidebarProfile from './SidebarProfile';

const NAV_ITEMS = [
  { path: '/',         label: 'Dashboard',      icon: LayoutDashboard },
  { path: '/scans',    label: 'Scans',          icon: ShieldAlert },
  { path: '/findings', label: 'Findings',       icon: ListChecks },
  { path: '/accounts', label: 'Cloud Accounts', icon: Cloud },
  { path: '/audit',    label: 'Audit Logs',     icon: FileText },
];

const Navbar = ({ onNavigate }) => {
  const location               = useLocation();
  const navigate               = useNavigate();
  const { theme, toggleTheme } = useTheme();
  const { logout }             = useAuth();

  const handleNav = (path) => {
    navigate(path);
    if (onNavigate) onNavigate();
  };

  return (
    <aside className="sidebar" id="sidebar">
      <div className="sidebar-brand">
        <h2>☁️ Multi-Cloud MDS</h2>
        <p>Misconfiguration Detection</p>
      </div>

      <nav className="sidebar-nav" aria-label="Main navigation">
        {NAV_ITEMS.map((item) => {
          const Icon = item.icon;
          return (
            <button
              key={item.path}
              className={`nav-item ${location.pathname === item.path ? 'active' : ''}`}
              onClick={() => handleNav(item.path)}
              aria-current={location.pathname === item.path ? 'page' : undefined}
            >
              <Icon className="nav-icon" size={20} strokeWidth={2.25} />
              <span className="nav-label">{item.label}</span>
            </button>
          );
        })}
      </nav>

      {/* ── Theme Toggle ───────────────────────────────────────── */}
      <div className="sidebar-footer">
        <button
          className="theme-toggle-modern"
          onClick={toggleTheme}
          aria-label={`Switch to ${theme === 'dark' ? 'light' : 'dark'} mode`}
        >
          <div className={`theme-toggle-pill ${theme === 'dark' ? 'is-dark' : 'is-light'}`}>
            <div className="theme-toggle-slider" />
            <Sun className="theme-toggle-icon sun" size={14} strokeWidth={2.5} />
            <Moon className="theme-toggle-icon moon" size={14} strokeWidth={2.5} />
          </div>
          <span className="theme-toggle-label">{theme === 'dark' ? 'Dark Mode' : 'Light Mode'}</span>
        </button>

        <SidebarProfile onNavigate={onNavigate} />

        <button 
          className="nav-item logout-btn" 
          onClick={logout}
          style={{ marginTop: '0.25rem', color: 'var(--danger)' }}
        >
          <LogOut className="nav-icon" size={20} strokeWidth={2.25} />
          <span className="nav-label">Logout</span>
        </button>
      </div>
    </aside>
  );
};

export default Navbar;

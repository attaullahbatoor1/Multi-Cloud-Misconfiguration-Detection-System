import { useNavigate } from 'react-router-dom';
import { useAuth } from '../context/AuthContext';
import './SidebarProfile.css';

const getInitials = (name = '') =>
  name
    .split(' ')
    .filter(Boolean)
    .map((part) => part[0])
    .join('')
    .slice(0, 2)
    .toUpperCase() || '?';

const SidebarProfile = ({ onNavigate }) => {
  const { user } = useAuth();
  const navigate = useNavigate();

  if (!user) return null;

  const handleOpenProfile = () => {
    navigate('/profile');
    if (onNavigate) onNavigate();
  };

  return (
    <button
      type="button"
      className="sidebar-profile-trigger"
      onClick={handleOpenProfile}
      aria-label="Open profile page"
    >
      {user.profile_picture ? (
        <img
          src={user.profile_picture}
          alt={user.full_name}
          className="sidebar-profile-avatar sidebar-profile-avatar--sm"
        />
      ) : (
        <div
          className="sidebar-profile-avatar sidebar-profile-avatar--sm sidebar-profile-avatar--placeholder"
          aria-hidden="true"
        >
          {getInitials(user.full_name)}
        </div>
      )}
      <div className="sidebar-profile-trigger-text">
        <span className="sidebar-profile-trigger-name">{user.full_name}</span>
        <span className="sidebar-profile-trigger-email">{user.email}</span>
      </div>
      <span className="sidebar-profile-chevron" aria-hidden="true">›</span>
    </button>
  );
};

export default SidebarProfile;

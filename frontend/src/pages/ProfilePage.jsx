import React, { useState, useEffect, useRef, useCallback } from 'react';
import { createPortal } from 'react-dom';
import { useNavigate } from 'react-router-dom';
import { toast } from 'react-toastify';
import { useAuth } from '../context/AuthContext';
import { authApi } from '../api/authApi';
import usePageTitle from '../hooks/usePageTitle';
import './ProfilePage.css';

const getInitials = (name = '') =>
  name
    .split(' ')
    .filter(Boolean)
    .map((part) => part[0])
    .join('')
    .slice(0, 2)
    .toUpperCase() || '?';

const formatDate = (date) => {
  if (!date) return '—';
  return new Date(date).toLocaleDateString('en-US', {
    year: 'numeric',
    month: 'long',
    day: 'numeric',
  });
};

const IMAGE_ZOOM_OPTIONS = [
  { label: '100%', value: 1 },
  { label: '125%', value: 1.25 },
  { label: '150%', value: 1.5 },
  { label: '175%', value: 1.75 },
  { label: '200%', value: 2 },
];

const PHOTO_CONFIG = {
  profile: {
    maxBytes: 5 * 1024 * 1024,
    maxLabel: '5MB',
    cropWidth: 300,
    cropHeight: 300,
    shape: 'circle',
    modalTitle: 'Profile photo',
    editorTitle: 'Edit profile photo',
    updateField: 'profilePicture',
    dataKey: 'profile_picture',
  },
  cover: {
    maxBytes: 10 * 1024 * 1024,
    maxLabel: '10MB',
    cropWidth: 900,
    cropHeight: 280,
    shape: 'rect',
    modalTitle: 'Cover photo',
    editorTitle: 'Edit cover photo',
    updateField: 'coverPhoto',
    dataKey: 'cover_photo',
  },
};

const getPhotoUrl = (profileData, type) => profileData?.[PHOTO_CONFIG[type].dataKey] ?? null;

const renderCroppedImage = (
  imageSrc,
  offset,
  frameWidth,
  frameHeight,
  zoomScale = 1,
  shape = 'circle'
) =>
  new Promise((resolve, reject) => {
    const img = new Image();
    img.onload = () => {
      const canvas = document.createElement('canvas');
      canvas.width = frameWidth;
      canvas.height = frameHeight;
      const ctx = canvas.getContext('2d');

      const baseScale = Math.max(frameWidth / img.width, frameHeight / img.height);
      const scale = baseScale * zoomScale;
      const scaledWidth = img.width * scale;
      const scaledHeight = img.height * scale;
      const x = (frameWidth - scaledWidth) / 2 + offset.x;
      const y = (frameHeight - scaledHeight) / 2 + offset.y;

      if (shape === 'circle') {
        ctx.beginPath();
        ctx.arc(frameWidth / 2, frameHeight / 2, frameWidth / 2, 0, Math.PI * 2);
        ctx.closePath();
        ctx.clip();
      }

      ctx.drawImage(img, x, y, scaledWidth, scaledHeight);
      resolve(canvas.toDataURL('image/jpeg', 0.92));
    };
    img.onerror = reject;
    img.src = imageSrc;
  });

const ProfilePage = () => {
  usePageTitle('Profile');

  const [profile, setProfile] = useState(null);
  const [isEditingName, setIsEditingName] = useState(false);
  const [editedName, setEditedName] = useState('');
  const [showPasswordChange, setShowPasswordChange] = useState(false);
  const [passwordData, setPasswordData] = useState({
    oldPassword: '',
    newPassword: '',
    confirmPassword: '',
  });
  const [showPasswords, setShowPasswords] = useState({
    old: false,
    new: false,
    confirm: false,
  });
  const [isLoading, setIsLoading] = useState(true);
  const [isSaving, setIsSaving] = useState(false);
  const [passwordErrors, setPasswordErrors] = useState({});
  const [showPhotoModal, setShowPhotoModal] = useState(null);
  const [showImageEditor, setShowImageEditor] = useState(false);
  const [imageEditorType, setImageEditorType] = useState(null);
  const [editingImage, setEditingImage] = useState(null);
  const [imageOffset, setImageOffset] = useState({ x: 0, y: 0 });
  const [imageScale, setImageScale] = useState(1);
  const [isDragging, setIsDragging] = useState(false);
  const [dragStart, setDragStart] = useState({ x: 0, y: 0 });
  const fileInputRef = useRef(null);
  const updateImageInputRef = useRef(null);
  const photoPickerTypeRef = useRef('profile');
  const imageEditorRef = useRef(null);

  const { user, tokens, updateProfile, changePassword, logout } = useAuth();
  const navigate = useNavigate();

  const loadProfile = useCallback(async () => {
    if (!tokens?.accessToken) {
      setIsLoading(false);
      return;
    }

    try {
      const data = await authApi.getProfile(tokens.accessToken);
      setProfile(data);
      setEditedName(data.full_name || '');
    } catch {
      toast.error('Failed to load profile');
    } finally {
      setIsLoading(false);
    }
  }, [tokens?.accessToken]);

  useEffect(() => {
    loadProfile();
  }, [loadProfile]);

  const handleSaveName = async () => {
    if (!editedName.trim() || editedName.trim().length < 2) {
      toast.error('Name must be at least 2 characters');
      return;
    }

    if (editedName === profile.full_name) {
      setIsEditingName(false);
      return;
    }

    setIsSaving(true);
    try {
      const result = await updateProfile({ fullName: editedName.trim() });
      if (result.success) {
        setProfile((prev) => ({ ...prev, ...result.data }));
        setIsEditingName(false);
        toast.success('Profile updated successfully');
      } else {
        toast.error(result.error || 'Failed to update profile');
        setEditedName(profile.full_name);
      }
    } catch {
      toast.error('An error occurred');
      setEditedName(profile.full_name);
    } finally {
      setIsSaving(false);
    }
  };

  const validateImageFile = (file, type) => {
    const config = PHOTO_CONFIG[type];
    if (file.size > config.maxBytes) {
      toast.error(`Image must be less than ${config.maxLabel}`);
      return false;
    }
    if (!file.type.startsWith('image/')) {
      toast.error('Please select an image file');
      return false;
    }
    return true;
  };

  const readImageFile = (file) =>
    new Promise((resolve, reject) => {
      const reader = new FileReader();
      reader.onload = (event) => resolve(event.target?.result);
      reader.onerror = reject;
      reader.readAsDataURL(file);
    });

  const resetImageEditorState = () => {
    setShowImageEditor(false);
    setImageEditorType(null);
    setEditingImage(null);
    setImageOffset({ x: 0, y: 0 });
    setImageScale(1);
  };

  const openPhotoPicker = (type) => {
    photoPickerTypeRef.current = type;
    updateImageInputRef.current?.click();
  };

  const handleProfilePictureChange = async (e) => {
    const file = e.target.files?.[0];
    if (!file) return;
    if (!validateImageFile(file, 'profile')) return;

    setIsSaving(true);
    try {
      const base64 = await readImageFile(file);
      const result = await updateProfile({ profilePicture: base64 });
      if (result.success) {
        setProfile((prev) => ({ ...prev, ...result.data }));
        toast.success('Profile picture updated');
      } else {
        toast.error(result.error || 'Failed to update profile picture');
      }
    } catch {
      toast.error('An error occurred');
    } finally {
      setIsSaving(false);
      e.target.value = '';
    }
  };

  const handleDeletePhoto = async (type) => {
    const config = PHOTO_CONFIG[type];
    setIsSaving(true);
    try {
      const result = await updateProfile({ [config.updateField]: null });
      if (result.success) {
        setProfile((prev) => ({ ...prev, ...result.data }));
        setShowPhotoModal(null);
        toast.success(`${config.modalTitle} deleted`);
      } else {
        toast.error(result.error || `Failed to delete ${config.modalTitle.toLowerCase()}`);
      }
    } catch (error) {
      console.error('Delete error:', error);
      toast.error('An error occurred while deleting');
    } finally {
      setIsSaving(false);
    }
  };

  const handleOpenImageEditor = (type) => {
    const photoUrl = getPhotoUrl(profile, type);
    if (!photoUrl) {
      toast.error(`Upload a ${PHOTO_CONFIG[type].modalTitle.toLowerCase()} first`);
      return;
    }

    setImageEditorType(type);
    setEditingImage(photoUrl);
    setImageOffset({ x: 0, y: 0 });
    setImageScale(1);
    setShowPhotoModal(null);
    setShowImageEditor(true);
  };

  const handleNewImageForEditor = async (e) => {
    const file = e.target.files?.[0];
    const type = photoPickerTypeRef.current;
    if (!file || !type) return;
    if (!validateImageFile(file, type)) return;

    try {
      const base64 = await readImageFile(file);
      setImageEditorType(type);
      setEditingImage(base64);
      setImageOffset({ x: 0, y: 0 });
      setImageScale(1);
      setShowPhotoModal(null);
      setShowImageEditor(true);
    } catch {
      toast.error('Failed to read image file');
    } finally {
      e.target.value = '';
    }
  };

  const handleImageDragStart = (e) => {
    if (e.button !== 0) return; // Only left mouse button
    setIsDragging(true);
    setDragStart({ x: e.clientX, y: e.clientY });
  };

  useEffect(() => {
    if (!isDragging) return;

    const handleMouseMove = (e) => {
      const deltaX = e.clientX - dragStart.x;
      const deltaY = e.clientY - dragStart.y;

      setImageOffset((prev) => ({
        x: prev.x + deltaX,
        y: prev.y + deltaY,
      }));

      setDragStart({ x: e.clientX, y: e.clientY });
    };

    const handleMouseUp = () => {
      setIsDragging(false);
    };

    document.addEventListener('mousemove', handleMouseMove);
    document.addEventListener('mouseup', handleMouseUp);

    return () => {
      document.removeEventListener('mousemove', handleMouseMove);
      document.removeEventListener('mouseup', handleMouseUp);
    };
  }, [isDragging, dragStart]);

  const handleApplyImageEdit = async () => {
    if (!imageEditorType) return;

    const config = PHOTO_CONFIG[imageEditorType];
    setIsSaving(true);
    try {
      const croppedImage = await renderCroppedImage(
        editingImage,
        imageOffset,
        config.cropWidth,
        config.cropHeight,
        imageScale,
        config.shape
      );
      const result = await updateProfile({ [config.updateField]: croppedImage });
      if (result.success) {
        setProfile((prev) => ({ ...prev, ...result.data }));
        resetImageEditorState();
        toast.success(`${config.modalTitle} updated`);
      } else {
        toast.error(result.error || `Failed to update ${config.modalTitle.toLowerCase()}`);
      }
    } catch {
      toast.error('An error occurred');
    } finally {
      setIsSaving(false);
    }
  };

  const handleCancelImageEdit = () => {
    resetImageEditorState();
  };

  const handlePasswordChange = (e) => {
    const { name, value } = e.target;
    setPasswordData((prev) => ({ ...prev, [name]: value }));
    if (passwordErrors[name]) {
      setPasswordErrors((prev) => ({ ...prev, [name]: '' }));
    }
  };

  const validatePasswordForm = () => {
    const errors = {};
    if (!passwordData.oldPassword) errors.oldPassword = 'Current password is required';
    if (!passwordData.newPassword) {
      errors.newPassword = 'New password is required';
    } else if (passwordData.newPassword.length < 8) {
      errors.newPassword = 'Password must be at least 8 characters';
    }
    if (passwordData.newPassword !== passwordData.confirmPassword) {
      errors.confirmPassword = 'Passwords do not match';
    }
    setPasswordErrors(errors);
    return Object.keys(errors).length === 0;
  };

  const handleChangePassword = async (e) => {
    e.preventDefault();
    if (!validatePasswordForm()) return;

    setIsSaving(true);
    try {
      const result = await changePassword(
        passwordData.oldPassword.trim(),
        passwordData.newPassword.trim()
      );
      if (result.success) {
        localStorage.removeItem('tokens');
        localStorage.removeItem('user');
        toast.success('Password changed. Please sign in with your new password.');
        navigate('/login', {
          state: { email: profile.email, passwordChanged: true },
        });
      } else {
        toast.error(result.error || 'Failed to change password');
      }
    } catch {
      toast.error('An error occurred');
    } finally {
      setIsSaving(false);
    }
  };

  if (isLoading) {
    return (
      <div className="profile-page profile-page--loading">
        <div className="spinner" />
      </div>
    );
  }

  if (!profile) {
    return (
      <div className="profile-page">
        <div className="profile-error">Failed to load profile</div>
      </div>
    );
  }

  return (
    <div className="profile-page">
      <section className="profile-hero">
        <div
          className="profile-cover"
          role="button"
          tabIndex={0}
          aria-label="Edit cover photo"
          onClick={() => setShowPhotoModal('cover')}
          onKeyDown={(e) => e.key === 'Enter' && setShowPhotoModal('cover')}
          style={profile.cover_photo ? { backgroundImage: `url(${profile.cover_photo})` } : undefined}
        />
        <button
          type="button"
          className="profile-cover-edit"
          onClick={(e) => {
            e.stopPropagation();
            setShowPhotoModal('cover');
          }}
          disabled={isSaving}
          aria-label="Edit cover photo"
          title="Edit cover photo"
        >
          ✏️
        </button>

        <div className="profile-hero-content">
          <div className="profile-hero-main">
            <div className="profile-hero-avatar">
              <div
                className="profile-hero-avatar-media"
                onClick={() => setShowPhotoModal('profile')}
                onKeyDown={(e) => e.key === 'Enter' && setShowPhotoModal('profile')}
                role="button"
                tabIndex={0}
                aria-label="Open profile photo options"
              >
                {profile.profile_picture ? (
                  <img src={profile.profile_picture} alt={profile.full_name} />
                ) : (
                  <span className="profile-hero-initials">{getInitials(profile.full_name)}</span>
                )}
              </div>
              <button
                type="button"
                className="profile-avatar-edit"
                onMouseDown={(e) => e.stopPropagation()}
                onClick={(e) => {
                  e.preventDefault();
                  e.stopPropagation();
                  fileInputRef.current?.click();
                }}
                disabled={isSaving}
                aria-label="Upload profile photo"
              >
                📷
              </button>
              <input
                ref={fileInputRef}
                type="file"
                accept="image/*"
                onChange={handleProfilePictureChange}
                hidden
              />
            </div>

            <div className="profile-hero-info">
              <h1>{profile.full_name}</h1>
              <p className="profile-hero-email">{profile.email}</p>
            </div>
          </div>
        </div>
      </section>

      <section className="profile-stats">
        <div className="profile-stat-card">
          <span className="profile-stat-label">Member since</span>
          <span className="profile-stat-value">{formatDate(profile.created_at)}</span>
        </div>
        <div className="profile-stat-card">
          <span className="profile-stat-label">Last login</span>
          <span className="profile-stat-value">{formatDate(profile.last_login)}</span>
        </div>
        <div className="profile-stat-card">
          <span className="profile-stat-label">Cloud accounts</span>
          <span className="profile-stat-value">{profile.connected_accounts ?? 0}</span>
        </div>
        <div className="profile-stat-card">
          <span className="profile-stat-label">Status</span>
          <span className="profile-stat-value profile-stat-value--verified">
            {profile.is_verified ? '✓ Verified' : 'Pending'}
          </span>
        </div>
      </section>

      <div className="profile-grid">
        <section className="profile-panel profile-panel--account">
          <div className="profile-panel-header">
            <h2>Account Information</h2>
          </div>
          <div className="profile-panel-body">
            <div className="profile-field">
              <label>Full name</label>
              {isEditingName ? (
                <div className="profile-field-edit">
                  <input
                    type="text"
                    value={editedName}
                    onChange={(e) => setEditedName(e.target.value)}
                    disabled={isSaving}
                  />
                  <div className="profile-field-actions">
                    <button type="button" className="profile-btn profile-btn--primary" onClick={handleSaveName} disabled={isSaving}>
                      Save
                    </button>
                    <button
                      type="button"
                      className="profile-btn profile-btn--ghost"
                      onClick={() => {
                        setIsEditingName(false);
                        setEditedName(profile.full_name);
                      }}
                      disabled={isSaving}
                    >
                      Cancel
                    </button>
                  </div>
                </div>
              ) : (
                <div className="profile-field-value">
                  <span>{profile.full_name}</span>
                  <button type="button" className="profile-link-btn" onClick={() => setIsEditingName(true)} disabled={isSaving}>
                    Edit
                  </button>
                </div>
              )}
            </div>

            <div className="profile-field">
              <label>Email</label>
              <div className="profile-field-value">
                <span>{profile.email}</span>
                <span className="profile-verified-tag">Verified</span>
              </div>
            </div>
          </div>
        </section>

        <section className="profile-panel profile-panel--security">
          <div className="profile-panel-header">
            <h2>Security</h2>
            {!showPasswordChange && (
              <button type="button" className="profile-link-btn" onClick={() => setShowPasswordChange(true)}>
                Change password
              </button>
            )}
          </div>
          <div className="profile-panel-body profile-panel-body--security">
            <div className={`profile-security-view${showPasswordChange ? ' is-hidden' : ''}`}>
              <p className="profile-panel-hint">
                Keep your account secure with a strong, unique password.
              </p>
            </div>
            <div className={`profile-security-view${showPasswordChange ? '' : ' is-hidden'}`}>
              <form onSubmit={handleChangePassword} className="profile-password-form">
                <div className="profile-form-group">
                  <label htmlFor="oldPassword">Current password</label>
                  <input
                    type={showPasswords.old ? 'text' : 'password'}
                    id="oldPassword"
                    name="oldPassword"
                    value={passwordData.oldPassword}
                    onChange={handlePasswordChange}
                    disabled={isSaving}
                  />
                  {passwordErrors.oldPassword && <span className="profile-field-error">{passwordErrors.oldPassword}</span>}
                </div>
                <div className="profile-form-group">
                  <label htmlFor="newPassword">New password</label>
                  <input
                    type={showPasswords.new ? 'text' : 'password'}
                    id="newPassword"
                    name="newPassword"
                    value={passwordData.newPassword}
                    onChange={handlePasswordChange}
                    disabled={isSaving}
                  />
                  {passwordErrors.newPassword && <span className="profile-field-error">{passwordErrors.newPassword}</span>}
                </div>
                <div className="profile-form-group">
                  <label htmlFor="confirmPassword">Confirm new password</label>
                  <input
                    type={showPasswords.confirm ? 'text' : 'password'}
                    id="confirmPassword"
                    name="confirmPassword"
                    value={passwordData.confirmPassword}
                    onChange={handlePasswordChange}
                    disabled={isSaving}
                  />
                  {passwordErrors.confirmPassword && <span className="profile-field-error">{passwordErrors.confirmPassword}</span>}
                </div>
                <div className="profile-field-actions">
                  <button type="submit" className="profile-btn profile-btn--primary" disabled={isSaving}>
                    {isSaving ? 'Updating…' : 'Update password'}
                  </button>
                  <button
                    type="button"
                    className="profile-btn profile-btn--ghost"
                    onClick={() => {
                      setShowPasswordChange(false);
                      setPasswordData({ oldPassword: '', newPassword: '', confirmPassword: '' });
                      setPasswordErrors({});
                    }}
                    disabled={isSaving}
                  >
                    Cancel
                  </button>
                </div>
              </form>
            </div>
          </div>
        </section>
      </div>

      {showPhotoModal &&
        createPortal(
          <div className="profile-photo-modal-overlay" onClick={() => setShowPhotoModal(null)}>
            <div
              className={`profile-photo-modal${
                showPhotoModal === 'cover' ? ' profile-photo-modal--cover' : ''
              }`}
              onClick={(e) => e.stopPropagation()}
            >
              <div className="profile-photo-modal-header">
                <h2>{PHOTO_CONFIG[showPhotoModal].modalTitle}</h2>
                <button
                  className="profile-photo-modal-close"
                  onClick={() => setShowPhotoModal(null)}
                  aria-label="Close"
                >
                  ✕
                </button>
              </div>

              <div className="profile-photo-modal-content">
                {showPhotoModal === 'profile' ? (
                  <div className="profile-photo-display">
                    {profile.profile_picture ? (
                      <img src={profile.profile_picture} alt={profile.full_name} />
                    ) : (
                      <div className="profile-photo-placeholder">
                        {getInitials(profile.full_name)}
                      </div>
                    )}
                  </div>
                ) : (
                  <div className="profile-cover-display">
                    {profile.cover_photo ? (
                      <img src={profile.cover_photo} alt="Cover" />
                    ) : (
                      <div className="profile-cover-placeholder">
                        <span>No cover photo</span>
                      </div>
                    )}
                  </div>
                )}
              </div>

              <div className="profile-photo-modal-actions">
                <button
                  className="profile-photo-action-btn"
                  onClick={() => handleOpenImageEditor(showPhotoModal)}
                  disabled={isSaving || !getPhotoUrl(profile, showPhotoModal)}
                >
                  ✏️<br/>Edit
                </button>
                <button
                  className="profile-photo-action-btn"
                  onClick={() => openPhotoPicker(showPhotoModal)}
                  disabled={isSaving}
                >
                  📷<br/>Update
                </button>
                <button
                  className="profile-photo-action-btn profile-photo-action-btn--delete"
                  onClick={() => handleDeletePhoto(showPhotoModal)}
                  disabled={isSaving || !getPhotoUrl(profile, showPhotoModal)}
                >
                  🗑️<br/>Delete
                </button>
              </div>
            </div>
          </div>,
          document.body
        )}

      <input
        ref={updateImageInputRef}
        type="file"
        accept="image/*"
        onChange={handleNewImageForEditor}
        hidden
      />

      {showImageEditor &&
        editingImage &&
        imageEditorType &&
        createPortal(
          <div className="profile-image-editor-overlay" onClick={handleCancelImageEdit}>
            <div
              className={`profile-image-editor${
                imageEditorType === 'cover' ? ' profile-image-editor--cover' : ''
              }`}
              onClick={(e) => e.stopPropagation()}
            >
              <div className="profile-image-editor-header">
                <h2>{PHOTO_CONFIG[imageEditorType].editorTitle}</h2>
                <p className="profile-image-editor-hint">Drag to reposition your photo</p>
                <button
                  className="profile-photo-modal-close"
                  onClick={handleCancelImageEdit}
                  aria-label="Close"
                >
                  ✕
                </button>
              </div>

              <div className="profile-image-editor-toolbar">
                <label htmlFor="profile-image-zoom">Zoom</label>
                <select
                  id="profile-image-zoom"
                  className="profile-image-editor-zoom"
                  value={imageScale}
                  onChange={(e) => setImageScale(Number(e.target.value))}
                  disabled={isSaving}
                >
                  {IMAGE_ZOOM_OPTIONS.map((option) => (
                    <option key={option.value} value={option.value}>
                      {option.label}
                    </option>
                  ))}
                </select>
              </div>

              <div className="profile-image-editor-container">
                <div
                  className={`profile-image-editor-frame${
                    imageEditorType === 'cover' ? ' profile-image-editor-frame--cover' : ''
                  }`}
                >
                  <div
                    ref={imageEditorRef}
                    className="profile-image-editor-image"
                    onMouseDown={handleImageDragStart}
                    style={{
                      transform: `translate(calc(-50% + ${imageOffset.x}px), calc(-50% + ${imageOffset.y}px)) scale(${imageScale})`,
                      cursor: isDragging ? 'grabbing' : 'grab',
                    }}
                  >
                    <img src={editingImage} alt="Editing" />
                  </div>
                  {imageEditorType === 'profile' && (
                    <div className="profile-image-editor-circle" />
                  )}
                </div>
              </div>

              <div className="profile-image-editor-actions">
                <button
                  type="button"
                  className="profile-btn profile-btn--ghost"
                  onClick={handleCancelImageEdit}
                  disabled={isSaving}
                >
                  Cancel
                </button>
                <button
                  type="button"
                  className="profile-btn profile-btn--primary"
                  onClick={handleApplyImageEdit}
                  disabled={isSaving}
                >
                  {isSaving ? 'Saving...' : 'Apply'}
                </button>
              </div>
            </div>
          </div>,
          document.body
        )}
    </div>
  );
};

export default ProfilePage;

import { useState } from 'react';
import { BrowserRouter, Routes, Route, Navigate } from 'react-router-dom';
import { ToastContainer } from 'react-toastify';
import 'react-toastify/dist/ReactToastify.css';

import { ThemeProvider, useTheme } from './context/ThemeContext';
import { AuthProvider } from './context/AuthContext';
import Navbar        from './components/Navbar';
import PrivateRoute  from './components/PrivateRoute';

// Dashboard Pages
import Dashboard     from './pages/Dashboard';
import Scans         from './pages/Scans';
import Findings      from './pages/Findings';
import FindingDetail from './pages/FindingDetail';
import Accounts      from './pages/Accounts';
import AuditLogs     from './pages/AuditLogs';
import ProfilePage   from './pages/ProfilePage';

// Auth Pages
import LoginPage       from './pages/auth/LoginPage';
import SignupPage      from './pages/auth/SignupPage';
import VerifyOtpPage   from './pages/auth/VerifyOtpPage';
import ForgotPasswordPage from './pages/auth/ForgotPasswordPage';
import ResetPasswordPage from './pages/auth/ResetPasswordPage';

const AppContent = () => {
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const { theme } = useTheme();

  return (
    <Routes>
      {/* Auth Routes (No Sidebar) */}
      <Route path="/login" element={<LoginPage />} />
      <Route path="/signup" element={<SignupPage />} />
      <Route path="/verify-otp" element={<VerifyOtpPage />} />
      <Route path="/forgot-password" element={<ForgotPasswordPage />} />
      <Route path="/reset-password" element={<ResetPasswordPage />} />

        {/* Protected Dashboard Routes (With Sidebar) */}
        <Route
          path="/*"
          element={
            <PrivateRoute>
              <a href="#main-content" className="skip-link">Skip to main content</a>
              <div className={`app-layout ${sidebarOpen ? 'sidebar-open' : ''}`}>
                <button
                  className="sidebar-toggle"
                  onClick={() => setSidebarOpen((prev) => !prev)}
                  aria-label={sidebarOpen ? 'Close navigation menu' : 'Open navigation menu'}
                  aria-expanded={sidebarOpen}
                  aria-controls="sidebar"
                >
                  {sidebarOpen ? '✕' : '☰'}
                </button>

                {sidebarOpen && (
                  <div
                    className="sidebar-overlay"
                    onClick={() => setSidebarOpen(false)}
                    role="presentation"
                  />
                )}

                <Navbar onNavigate={() => setSidebarOpen(false)} />

                <main className="main-content" id="main-content">
                  <Routes>
                    <Route path="/" element={<Dashboard />} />
                    <Route path="/dashboard" element={<Dashboard />} />
                    <Route path="/scans" element={<Scans />} />
                    <Route path="/findings" element={<Findings />} />
                    <Route path="/findings/:id" element={<FindingDetail />} />
                    <Route path="/accounts" element={<Accounts />} />
                    <Route path="/audit" element={<AuditLogs />} />
                    <Route path="/profile" element={<ProfilePage />} />
                  </Routes>
                </main>
              </div>

              <ToastContainer
                position="top-center"
                theme={theme}
                autoClose={3500}
                hideProgressBar={false}
                newestOnTop
                closeOnClick
                pauseOnFocusLoss={false}
                draggable
                pauseOnHover
              />
            </PrivateRoute>
          }
        />
      </Routes>
    );
};

const App = () => (
  <BrowserRouter>
    <ThemeProvider>
      <AuthProvider>
        <AppContent />
      </AuthProvider>
    </ThemeProvider>
  </BrowserRouter>
);

export default App;

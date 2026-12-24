import React, { useState, useEffect } from 'react';
import { Card, CardHeader, CardBody } from '../components/common/Card';
import { Badge } from '../components/common/Badge';
import { Button } from '../components/common/Button';
import {
  User,
  Shield,
  Key,
  Laptop,
  Smartphone,
  MapPin,
  Clock,
  LogOut,
  AlertTriangle,
  CheckCircle2,
  Activity,
  Save,
  RotateCw
} from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { AuthSessionItem, AuthAuditLogItem, NavigationItemKey } from '../types';
import {
  updateUserProfile,
  changeUserPassword,
  fetchActiveSessions,
  revokeSession,
  revokeAllSessions,
  fetchUserAuditLogs
} from '../services/api';

interface AccountSettingsViewProps {
  onNavigate: (view: NavigationItemKey) => void;
}

export const AccountSettingsView: React.FC<AccountSettingsViewProps> = ({ onNavigate }) => {
  const { user, isAuthenticated, refreshUser } = useAuth();
  const [activeTab, setActiveTab] = useState<'profile' | 'password' | 'sessions' | 'audit'>('profile');

  // Profile Form state
  const [fullName, setFullName] = useState<string>(user?.full_name || '');
  const [isSavingProfile, setIsSavingProfile] = useState<boolean>(false);
  const [profileMsg, setProfileMsg] = useState<{ type: 'success' | 'error'; text: string } | null>(null);

  // Password Form state
  const [currentPassword, setCurrentPassword] = useState<string>('');
  const [newPassword, setNewPassword] = useState<string>('');
  const [confirmPassword, setConfirmPassword] = useState<string>('');
  const [isChangingPassword, setIsChangingPassword] = useState<boolean>(false);
  const [passwordMsg, setPasswordMsg] = useState<{ type: 'success' | 'error'; text: string } | null>(null);

  // Sessions state
  const [sessions, setSessions] = useState<AuthSessionItem[]>([]);
  const [isLoadingSessions, setIsLoadingSessions] = useState<boolean>(false);
  const [sessionActionMsg, setSessionActionMsg] = useState<string | null>(null);

  // Audit Logs state
  const [auditLogs, setAuditLogs] = useState<AuthAuditLogItem[]>([]);
  const [isLoadingAudit, setIsLoadingAudit] = useState<boolean>(false);

  useEffect(() => {
    if (user) {
      setFullName(user.full_name);
    }
  }, [user]);

  const loadSessions = async () => {
    setIsLoadingSessions(true);
    const res = await fetchActiveSessions();
    setIsLoadingSessions(false);
    if (res.data) {
      setSessions(res.data);
    }
  };

  const loadAuditLogs = async () => {
    setIsLoadingAudit(true);
    const res = await fetchUserAuditLogs();
    setIsLoadingAudit(false);
    if (res.data) {
      setAuditLogs(res.data);
    }
  };

  useEffect(() => {
    if (isAuthenticated) {
      if (activeTab === 'sessions') {
        loadSessions();
      } else if (activeTab === 'audit') {
        loadAuditLogs();
      }
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [activeTab, isAuthenticated]);

  const handleSaveProfile = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!fullName.trim() || fullName.trim().length < 2) {
      setProfileMsg({ type: 'error', text: 'Name must be at least 2 characters.' });
      return;
    }
    setProfileMsg(null);
    setIsSavingProfile(true);

    const res = await updateUserProfile(fullName);
    setIsSavingProfile(false);

    if (res.error) {
      setProfileMsg({ type: 'error', text: res.error });
    } else {
      setProfileMsg({ type: 'success', text: 'Profile updated successfully.' });
      refreshUser();
      setTimeout(() => setProfileMsg(null), 3000);
    }
  };

  const handleChangePassword = async (e: React.FormEvent) => {
    e.preventDefault();
    if (newPassword !== confirmPassword) {
      setPasswordMsg({ type: 'error', text: 'New password and confirmation do not match.' });
      return;
    }
    if (newPassword.length < 8) {
      setPasswordMsg({ type: 'error', text: 'Password must be at least 8 characters with upper, number, and symbol.' });
      return;
    }
    setPasswordMsg(null);
    setIsChangingPassword(true);

    const res = await changeUserPassword(currentPassword, newPassword, confirmPassword);
    setIsChangingPassword(false);

    if (res.error) {
      setPasswordMsg({ type: 'error', text: res.error });
    } else {
      setPasswordMsg({ type: 'success', text: 'Password changed successfully! Other sessions invalidated.' });
      setCurrentPassword('');
      setNewPassword('');
      setConfirmPassword('');
      setTimeout(() => setPasswordMsg(null), 4000);
    }
  };

  const handleRevokeSession = async (sessionId: number) => {
    const res = await revokeSession(sessionId);
    if (res.error) {
      setSessionActionMsg(res.error);
    } else {
      setSessionActionMsg('Session successfully terminated.');
      loadSessions();
      setTimeout(() => setSessionActionMsg(null), 3000);
    }
  };

  const handleRevokeAll = async () => {
    const res = await revokeAllSessions();
    if (res.error) {
      setSessionActionMsg(res.error);
    } else {
      setSessionActionMsg('All other active sessions have been terminated.');
      loadSessions();
      setTimeout(() => setSessionActionMsg(null), 3000);
    }
  };

  const getDeviceIcon = (type: string) => {
    switch (type) {
      case 'mobile':
        return <Smartphone size={18} className="icon-blue" />;
      default:
        return <Laptop size={18} className="icon-blue" />;
    }
  };

  if (!isAuthenticated) {
    return (
      <div className="module-page-container">
        <div className="module-banner-header">
          <Badge variant="warning" size="md">Authentication Required</Badge>
          <h1 className="page-heading">Account Settings & Security</h1>
          <p className="page-subheading">
            Please log in with your verified account credentials to manage your profile and security settings.
          </p>
        </div>
        <Card style={{ maxWidth: '480px', margin: '40px auto', textAlign: 'center' }}>
          <CardBody>
            <Shield size={36} className="text-primary-blue" style={{ margin: '0 auto 12px' }} />
            <h3 style={{ fontSize: '1.125rem', fontWeight: 600, color: '#142B49', marginBottom: '8px' }}>
              Sign In to View Account Settings
            </h3>
            <p style={{ fontSize: '0.8125rem', color: '#64748B', marginBottom: '18px' }}>
              Authentication is required to view active sessions, update passwords, and manage personal data.
            </p>
            <div style={{ display: 'flex', gap: '10px', justifyContent: 'center' }}>
              <Button variant="primary" size="md" onClick={() => onNavigate('login')}>
                Sign In
              </Button>
              <Button variant="outline" size="md" onClick={() => onNavigate('register')}>
                Register Account
              </Button>
            </div>
          </CardBody>
        </Card>
      </div>
    );
  }

  return (
    <div className="module-page-container">
      {/* Module Title Banner */}
      <div className="module-banner-header header-gradient-settings">
        <div className="module-meta-group">
          <Badge variant="primary" size="md">Settings</Badge>
          <Badge variant="safe" size="md">{user?.role.toUpperCase()}</Badge>
          <span className="module-status-tag">Connected to MySQL 8</span>
        </div>
        <h1 className="page-heading">Account Profile & Access Control</h1>
        <p className="page-subheading">
          Manage your verified administrator credentials, active session tokens, and security activity audit logs.
        </p>
      </div>

      {/* Tabs Header */}
      <div className="settings-tabs-header">
        <button
          className={`settings-tab-btn ${activeTab === 'profile' ? 'active' : ''}`}
          onClick={() => setActiveTab('profile')}
        >
          <User size={15} />
          <span>Profile Details</span>
        </button>
        <button
          className={`settings-tab-btn ${activeTab === 'password' ? 'active' : ''}`}
          onClick={() => setActiveTab('password')}
        >
          <Key size={15} />
          <span>Security & Password</span>
        </button>
        <button
          className={`settings-tab-btn ${activeTab === 'sessions' ? 'active' : ''}`}
          onClick={() => setActiveTab('sessions')}
        >
          <Laptop size={15} />
          <span>Active Sessions</span>
        </button>
        <button
          className={`settings-tab-btn ${activeTab === 'audit' ? 'active' : ''}`}
          onClick={() => setActiveTab('audit')}
        >
          <Activity size={15} />
          <span>Audit History</span>
        </button>
      </div>

      {/* TAB 1: PROFILE DETAILS */}
      {activeTab === 'profile' && (
        <div className="module-two-col-layout">
          <div className="col-controls">
            <Card>
              <CardHeader
                icon={<User size={20} className="icon-blue" />}
                title="Identity Profile Details"
                subtitle="Primary account identifiers stored in MySQL"
              />
              <CardBody>
                <form onSubmit={handleSaveProfile} className="settings-form-stack">
                  {profileMsg && (
                    <div
                      className={profileMsg.type === 'success' ? 'analysis-callout callout-safe' : 'scan-validation-error'}
                      style={{ marginBottom: '12px' }}
                    >
                      {profileMsg.type === 'success' ? <CheckCircle2 size={16} /> : <AlertTriangle size={16} />}
                      <span>{profileMsg.text}</span>
                    </div>
                  )}

                  <div className="ds-form-group">
                    <label className="ds-label">Full Name:</label>
                    <input
                      type="text"
                      className="ds-input"
                      value={fullName}
                      onChange={(e) => setFullName(e.target.value)}
                      required
                    />
                  </div>

                  <div className="ds-form-group">
                    <label className="ds-label">Email Address (Read-Only):</label>
                    <input
                      type="email"
                      className="ds-input"
                      value={user?.email || ''}
                      disabled
                    />
                  </div>

                  <div className="ds-form-group">
                    <label className="ds-label">Assigned Role:</label>
                    <input
                      type="text"
                      className="ds-input"
                      value={user?.role.toUpperCase() || 'USER'}
                      disabled
                    />
                  </div>

                  <div className="ds-form-group">
                    <label className="ds-label">Member Since:</label>
                    <input
                      type="text"
                      className="ds-input"
                      value={user?.created_at ? new Date(user.created_at).toLocaleDateString() : 'Active'}
                      disabled
                    />
                  </div>

                  <div style={{ marginTop: '10px' }}>
                    <Button
                      type="submit"
                      variant="primary"
                      size="md"
                      loading={isSavingProfile}
                      icon={<Save size={16} />}
                    >
                      Save Profile Updates
                    </Button>
                  </div>
                </form>
              </CardBody>
            </Card>
          </div>

          <div className="col-results">
            <Card>
              <CardHeader
                icon={<Shield size={20} className="icon-blue" />}
                title="Security Safeguards & MFA"
                subtitle="Zero-trust authentication policies"
              />
              <CardBody>
                <div className="security-controls-stack">
                  <div className="control-row">
                    <div className="control-info">
                      <strong>Argon2id Hash Protection</strong>
                      <p>Passwords are protected with high-memory resistant Argon2id parameters.</p>
                    </div>
                    <Badge variant="safe" size="sm">ACTIVE</Badge>
                  </div>

                  <div className="control-row">
                    <div className="control-info">
                      <strong>HttpOnly Opaque Session Cookies</strong>
                      <p>Session tokens are cryptographically randomized and shielded from script access.</p>
                    </div>
                    <Badge variant="safe" size="sm">ENFORCED</Badge>
                  </div>

                  <div className="control-row">
                    <div className="control-info">
                      <strong>Automated Account Lockout</strong>
                      <p>5 consecutive failed attempts lock the account for 15 minutes.</p>
                    </div>
                    <Badge variant="primary" size="sm">ENABLED</Badge>
                  </div>
                </div>
              </CardBody>
            </Card>
          </div>
        </div>
      )}

      {/* TAB 2: CHANGE PASSWORD */}
      {activeTab === 'password' && (
        <Card style={{ maxWidth: '580px' }}>
          <CardHeader
            icon={<Key size={20} className="icon-blue" />}
            title="Change Account Password"
            subtitle="Updates password using Argon2id and terminates other active sessions"
          />
          <CardBody>
            <form onSubmit={handleChangePassword} className="settings-form-stack">
              {passwordMsg && (
                <div
                  className={passwordMsg.type === 'success' ? 'analysis-callout callout-safe' : 'scan-validation-error'}
                  style={{ marginBottom: '14px' }}
                >
                  {passwordMsg.type === 'success' ? <CheckCircle2 size={16} /> : <AlertTriangle size={16} />}
                  <span>{passwordMsg.text}</span>
                </div>
              )}

              <div className="ds-form-group">
                <label className="ds-label">Current Password:</label>
                <input
                  type="password"
                  className="ds-input"
                  placeholder="Enter current password"
                  value={currentPassword}
                  onChange={(e) => setCurrentPassword(e.target.value)}
                  required
                />
              </div>

              <div className="ds-form-group">
                <label className="ds-label">New Password:</label>
                <input
                  type="password"
                  className="ds-input"
                  placeholder="Minimum 8 chars with upper, number, symbol"
                  value={newPassword}
                  onChange={(e) => setNewPassword(e.target.value)}
                  required
                />
              </div>

              <div className="ds-form-group">
                <label className="ds-label">Confirm New Password:</label>
                <input
                  type="password"
                  className="ds-input"
                  placeholder="Re-enter new password"
                  value={confirmPassword}
                  onChange={(e) => setConfirmPassword(e.target.value)}
                  required
                />
              </div>

              <div style={{ marginTop: '14px' }}>
                <Button
                  type="submit"
                  variant="primary"
                  size="md"
                  loading={isChangingPassword}
                  icon={<Key size={16} />}
                >
                  {isChangingPassword ? 'Hashing & Updating...' : 'Update Password & Invalidate Sessions'}
                </Button>
              </div>
            </form>
          </CardBody>
        </Card>
      )}

      {/* TAB 3: ACTIVE SESSIONS */}
      {activeTab === 'sessions' && (
        <Card>
          <CardHeader
            icon={<Laptop size={20} className="icon-blue" />}
            title="Active Authenticated Sessions"
            subtitle="Live session records tracked in MySQL user_sessions table"
            action={
              <div style={{ display: 'flex', gap: '8px' }}>
                <Button
                  variant="outline"
                  size="sm"
                  onClick={loadSessions}
                  loading={isLoadingSessions}
                  icon={<RotateCw size={14} />}
                >
                  Refresh
                </Button>
                <Button
                  variant="danger"
                  size="sm"
                  onClick={handleRevokeAll}
                  icon={<LogOut size={14} />}
                >
                  Terminate All Other Sessions
                </Button>
              </div>
            }
          />
          <CardBody>
            {sessionActionMsg && (
              <div className="analysis-callout callout-safe" style={{ marginBottom: '14px' }}>
                <CheckCircle2 size={16} />
                <span>{sessionActionMsg}</span>
              </div>
            )}

            <div className="sessions-list-stack">
              {sessions.map((ses) => (
                <div
                  key={ses.id}
                  className={`session-item-card ${ses.is_suspicious ? 'session-item-suspicious' : ''}`}
                >
                  <div className="session-icon-box">{getDeviceIcon(ses.device_type)}</div>
                  <div className="session-details-group">
                    <div className="session-title-row">
                      <span className="session-browser-name">{ses.browser} on {ses.os}</span>
                      {ses.is_current && <Badge variant="primary" size="sm">Current Session</Badge>}
                      {ses.is_suspicious && <Badge variant="critical" size="sm">Suspicious Access</Badge>}
                    </div>
                    <div className="session-meta-row">
                      <span><MapPin size={12} /> {ses.location}</span>
                      <span>· {ses.ip_address}</span>
                      <span>· <Clock size={12} /> Last active: {new Date(ses.last_active_at).toLocaleTimeString()}</span>
                    </div>
                  </div>

                  {!ses.is_current && (
                    <Button
                      variant="outline"
                      size="sm"
                      onClick={() => handleRevokeSession(ses.id)}
                    >
                      Revoke
                    </Button>
                  )}
                </div>
              ))}
            </div>
          </CardBody>
        </Card>
      )}

      {/* TAB 4: AUDIT LOGS */}
      {activeTab === 'audit' && (
        <Card>
          <CardHeader
            icon={<Activity size={20} className="icon-blue" />}
            title="Security Audit History"
            subtitle="Immutable security events recorded in MySQL audit_logs table"
            action={
              <Button
                variant="outline"
                size="sm"
                onClick={loadAuditLogs}
                loading={isLoadingAudit}
                icon={<RotateCw size={14} />}
              >
                Refresh
              </Button>
            }
          />
          <CardBody>
            {auditLogs.length === 0 ? (
              <div style={{ padding: '24px', textAlign: 'center', color: '#64748B' }}>
                <Activity size={24} style={{ margin: '0 auto 8px', opacity: 0.5 }} />
                <p>No audit events recorded yet.</p>
              </div>
            ) : (
              <div style={{ overflowX: 'auto' }}>
                <table className="history-mini-table">
                  <thead>
                    <tr>
                      <th>Action</th>
                      <th>Resource</th>
                      <th>Client IP</th>
                      <th>Timestamp</th>
                      <th>Details</th>
                    </tr>
                  </thead>
                  <tbody>
                    {auditLogs.map((log) => (
                      <tr key={log.id}>
                        <td>
                          <Badge
                            variant={
                              log.action.includes('FAILED') || log.action.includes('LOCKED')
                                ? 'critical'
                                : log.action.includes('SUCCESS')
                                ? 'safe'
                                : 'primary'
                            }
                            size="sm"
                          >
                            {log.action}
                          </Badge>
                        </td>
                        <td>{log.resource_type}</td>
                        <td>{log.ip_address || '—'}</td>
                        <td>{new Date(log.created_at).toLocaleString()}</td>
                        <td style={{ maxWidth: '200px' }} className="text-truncate">
                          {JSON.stringify(log.details)}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </CardBody>
        </Card>
      )}
    </div>
  );
};

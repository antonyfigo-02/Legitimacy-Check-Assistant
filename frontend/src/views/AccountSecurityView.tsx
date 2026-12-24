import React, { useState, useEffect, useCallback } from 'react';
import { Card, CardHeader, CardBody } from '../components/common/Card';
import { Badge } from '../components/common/Badge';
import {
  ShieldCheck,
  ShieldAlert,
  Shield,
  Laptop,
  Smartphone,
  Tablet,
  AlertTriangle,
  CheckCircle2,
  Lock,
  LogOut,
  MapPin,
  Clock,
  Key,
  RefreshCw,
  AlertCircle,
  X,
  Check,
  Activity,
  Filter,
  Info,
  Calendar,
  Eye,
  EyeOff,
  Globe,
  KeyRound,
  Trash2
} from 'lucide-react';
import {
  AccountSecurityOverviewData,
  AccountActiveSessionRecord,
  UserKnownDeviceRecord,
  UserDeviceIdentifierRecord,
  AccountSecurityEventRecord,
  AccountSecurityAlertRecord,
  AccountSecurityIndicator,
  AccountSecurityRecommendation,
  SeverityLevel
} from '../types';
import * as api from '../services/api';
import PageTransition from '../components/common/PageTransition';
import SpotlightCard from '../components/SpotlightCard';
import AnimatedList from '../components/AnimatedList';

export const AccountSecurityView: React.FC = () => {
  // Navigation Sub-Tabs
  const [activeTab, setActiveTab] = useState<'overview' | 'sessions' | 'devices' | 'activity' | 'alerts'>('overview');

  // Core State
  const [overview, setOverview] = useState<AccountSecurityOverviewData | null>(null);
  const [sessions, setSessions] = useState<AccountActiveSessionRecord[]>([]);
  const [devices, setDevices] = useState<UserKnownDeviceRecord[]>([]);
  const [deviceTokens, setDeviceTokens] = useState<UserDeviceIdentifierRecord[]>([]);
  const [events, setEvents] = useState<AccountSecurityEventRecord[]>([]);
  const [alerts, setAlerts] = useState<AccountSecurityAlertRecord[]>([]);

  // Telemetry Privacy & Timezone State
  const [unmaskIps, setUnmaskIps] = useState<boolean>(false);
  const [currentTimezone, setCurrentTimezone] = useState<string>('UTC');
  const [savingTimezone, setSavingTimezone] = useState<boolean>(false);

  // Filters & Controls
  const [activityFilter, setActivityFilter] = useState<string>('all');
  const [loading, setLoading] = useState<boolean>(true);
  const [actionLoading, setActionLoading] = useState<boolean>(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [successMsg, setSuccessMsg] = useState<string | null>(null);

  // ----------------------------------------------------------------------------
  // Data Fetching
  // ----------------------------------------------------------------------------

  const loadData = useCallback(async (currentUnmask: boolean = unmaskIps) => {
    setLoading(true);
    setErrorMsg(null);
    try {
      const [res, tokenRes] = await Promise.all([
        api.fetchAccountSecurityOverview(currentUnmask),
        api.fetchAccountDeviceTokens()
      ]);

      if (res.data) {
        setOverview(res.data);
        setSessions(res.data.sessions || []);
        setDevices(res.data.devices || []);
        setEvents(res.data.recent_activity || []);
        setAlerts(res.data.alerts || []);
        if (res.data.configured_timezone) {
          setCurrentTimezone(res.data.configured_timezone);
        }
      } else {
        setErrorMsg(res.error || 'Failed to initialize Account Security overview.');
      }

      if (tokenRes.data) {
        setDeviceTokens(tokenRes.data);
      }
    } catch {
      setErrorMsg('Network error communicating with Account Security service.');
    } finally {
      setLoading(false);
    }
  }, [unmaskIps]);

  useEffect(() => {
    loadData();
  }, [loadData]);

  const handleToggleUnmask = async () => {
    const nextUnmask = !unmaskIps;
    setUnmaskIps(nextUnmask);
    await loadData(nextUnmask);
  };

  const handleUpdateTimezone = async (newTz: string) => {
    if (newTz === currentTimezone) return;
    setSavingTimezone(true);
    try {
      const res = await api.updateAccountTimezone(newTz);
      if (res.data) {
        setCurrentTimezone(newTz);
        setSuccessMsg(`Account timezone updated to ${newTz}. Unusual login time checks calibrated.`);
        await loadData();
      } else {
        setErrorMsg(res.error || 'Failed to update timezone.');
      }
    } catch {
      setErrorMsg('Error communicating with timezone configuration service.');
    } finally {
      setSavingTimezone(false);
    }
  };

  const handleRevokeDeviceToken = async (tokenId: number) => {
    if (!window.confirm('Are you sure you want to revoke this recognized device token? The device will be issued a fresh token on next authentication.')) {
      return;
    }
    setActionLoading(true);
    try {
      const res = await api.revokeAccountDeviceToken(tokenId);
      if (res.data) {
        setSuccessMsg(res.data.message || 'Recognized device token revoked.');
        const tokRes = await api.fetchAccountDeviceTokens();
        if (tokRes.data) setDeviceTokens(tokRes.data);
      } else {
        setErrorMsg(res.error || 'Failed to revoke device token.');
      }
    } catch {
      setErrorMsg('Error communicating with device token service.');
    } finally {
      setActionLoading(false);
    }
  };

  // ----------------------------------------------------------------------------
  // Actions: Session Management
  // ----------------------------------------------------------------------------

  const handleRevokeSession = async (sessionId: number) => {
    if (!window.confirm('Are you sure you want to terminate this remote session?')) {
      return;
    }
    setActionLoading(true);
    setErrorMsg(null);
    try {
      const res = await api.revokeAccountSession(sessionId);
      if (res.data) {
        setSuccessMsg(res.data.message || 'Remote session revoked successfully.');
        await loadData();
      } else {
        setErrorMsg(res.error || 'Failed to revoke remote session.');
      }
    } catch {
      setErrorMsg('Network error revoking session.');
    } finally {
      setActionLoading(false);
    }
  };

  const handleRevokeAllOtherSessions = async () => {
    if (!window.confirm('Revoke all other active sessions? Your current session will remain active.')) {
      return;
    }
    setActionLoading(true);
    setErrorMsg(null);
    try {
      const res = await api.revokeAllOtherAccountSessions();
      if (res.data) {
        setSuccessMsg(res.data.message || 'All other active sessions have been revoked.');
        await loadData();
      } else {
        setErrorMsg(res.error || 'Failed to revoke other sessions.');
      }
    } catch {
      setErrorMsg('Network error executing bulk session revocation.');
    } finally {
      setActionLoading(false);
    }
  };

  const handleMarkAlertRead = async (alertId: number) => {
    setActionLoading(true);
    try {
      const res = await api.markAccountSecurityAlertRead(alertId);
      if (res.data) {
        setAlerts((prev) => prev.map((a) => (a.id === alertId ? { ...a, is_read: true } : a)));
        setSuccessMsg('Security alert marked as read.');
      } else {
        setErrorMsg(res.error || 'Failed to mark alert as read.');
      }
    } catch {
      setErrorMsg('Network error updating alert.');
    } finally {
      setActionLoading(false);
    }
  };

  // ----------------------------------------------------------------------------
  // Helpers: Visual Badges & Icons
  // ----------------------------------------------------------------------------

  const getDeviceIcon = (category: string) => {
    switch (category) {
      case 'mobile':
        return <Smartphone size={18} className="text-blue" />;
      case 'tablet':
        return <Tablet size={18} className="text-purple" />;
      default:
        return <Laptop size={18} className="text-blue" />;
    }
  };

  const getRiskScoreBadge = (score: number | null, tier: string, isInconclusive: boolean) => {
    if (isInconclusive || score === null || tier === 'insufficient_data') {
      return (
        <Badge variant="info" size="md">
          INSUFFICIENT DATA (--/100)
        </Badge>
      );
    }

    let variant: SeverityLevel = 'safe';
    if (tier === 'critical' || score >= 75) variant = 'critical';
    else if (tier === 'high' || score >= 50) variant = 'warning';
    else if (tier === 'moderate' || score >= 25) variant = 'info';

    return (
      <Badge variant={variant} size="md">
        {tier.toUpperCase()} RISK ({score}/100)
      </Badge>
    );
  };

  const getEventBadge = (type: string, severity: string) => {
    let variant: SeverityLevel = 'safe';
    if (severity === 'critical') variant = 'critical';
    else if (severity === 'high') variant = 'warning';
    else if (severity === 'medium') variant = 'info';

    let label = type.replace(/_/g, ' ').toUpperCase();
    if (type === 'login_success') label = 'LOGIN SUCCESS';
    else if (type === 'login_failed') label = 'LOGIN FAILED';
    else if (type === 'new_device_login') label = 'NEW DEVICE';
    else if (type === 'password_changed') label = 'PASSWORD CHANGED';
    else if (type === 'session_revoked') label = 'SESSION REVOKED';
    else if (type === 'all_sessions_revoked') label = 'SESSIONS PURGED';

    return (
      <Badge variant={variant} size="sm">
        {label}
      </Badge>
    );
  };

  const formatApproxAge = (dateStr: string) => {
    try {
      const dt = new Date(dateStr);
      const diffMs = Date.now() - dt.getTime();
      const mins = Math.max(1, Math.floor(diffMs / 60000));
      if (mins < 60) return `${mins}m ago`;
      const hours = Math.floor(mins / 60);
      if (hours < 24) return `${hours}h ago`;
      const days = Math.floor(hours / 24);
      return `${days}d ago`;
    } catch {
      return dateStr;
    }
  };

  const filteredEvents = events.filter((ev) => {
    if (activityFilter === 'all') return true;
    return ev.event_type === activityFilter;
  });

  // ----------------------------------------------------------------------------
  // Render Component
  // ----------------------------------------------------------------------------

  return (
    <PageTransition className="module-page-container">
      {/* 1. Header Banner */}
      <div className="module-banner-header header-gradient-ice-blue">
        <div className="module-meta-group">
          <Badge variant="safe" size="md">Module 07</Badge>
          <span className="module-workflow-tag">PROTECT & AUDIT</span>
          <span className="module-status-tag">Real-Time Telemetry & ATO Defense</span>
        </div>
        <div className="banner-title-action-row">
          <div>
            <h1 className="page-heading">Account Security Monitoring & Session Telemetry</h1>
            <p className="page-subheading">
              Event-driven account security monitoring evaluated synchronously upon lifecycle triggers.
              Coarse browser profile detection, cryptographic first-party device tokens, and explainable rule-based risk evaluation.
            </p>
            {loading && (
              <span className="text-xs text-muted mt-1 inline-flex items-center gap-1">
                <RefreshCw size={11} className="animate-spin" /> Synchronizing account telemetry...
              </span>
            )}
          </div>
          <div className="banner-action-buttons">
            <button
              className="btn btn-secondary btn-sm"
              onClick={() => loadData()}
              disabled={loading || actionLoading}
              title="Refresh account telemetry"
            >
              <RefreshCw size={14} className={`mr-1 ${loading ? 'animate-spin' : ''}`} />
              Refresh
            </button>
            <button
              className="btn btn-warning btn-sm"
              onClick={handleRevokeAllOtherSessions}
              disabled={actionLoading || sessions.length <= 1}
              title="Terminate all remote sessions except current"
            >
              <LogOut size={14} className="mr-1" />
              Revoke Other Sessions
            </button>
          </div>
        </div>

        {/* Security & Safeguards Policy Card */}
        <div className="privacy-mandate-card">
          <div className="mandate-header">
            <Lock size={16} className="text-safe" />
            <span className="mandate-title">Deterministic ATO Guardrails & Zero-Invasive Fingerprinting</span>
          </div>
          <p className="mandate-text">
            IDGuard issues cryptographically random first-party device identifier cookies (stored server-side as SHA-256 hashes)
            and utilizes coarse User-Agent metadata (browser family, OS family, device category) without invasive canvas, audio, or WebGL probing.
            Changing IP alone or an unseen device alone is recorded as an observation and never triggers automatic account lockout.
          </p>
        </div>
      </div>

      {/* Global Alerts */}
      {errorMsg && (
        <div className="alert-banner alert-critical mb-4">
          <AlertCircle size={18} />
          <span>{errorMsg}</span>
          <button className="btn-icon-subtle ml-auto" onClick={() => setErrorMsg(null)}>
            <X size={14} />
          </button>
        </div>
      )}
      {successMsg && (
        <div className="alert-banner alert-safe mb-4">
          <CheckCircle2 size={18} />
          <span>{successMsg}</span>
          <button className="btn-icon-subtle ml-auto" onClick={() => setSuccessMsg(null)}>
            <X size={14} />
          </button>
        </div>
      )}

      {/* 2. Top Metric Strip */}
      <div className="privacy-metrics-strip">
        <div className="privacy-metric-card">
          <div className="metric-header-row">
            <span className="metric-label">Screening Score</span>
            <Shield size={16} className="text-blue" />
          </div>
          <div className="metric-value-row">
            <span className="metric-huge-value">
              {overview && overview.risk_score !== null && !overview.is_inconclusive
                ? overview.risk_score
                : '--'}
            </span>
            <span className="metric-sublabel">/100</span>
          </div>
          <div className="mt-2">
            {overview
              ? getRiskScoreBadge(overview.risk_score, overview.risk_tier, overview.is_inconclusive)
              : <Badge variant="info" size="sm">CALCULATING...</Badge>}
          </div>
        </div>

        <div className="privacy-metric-card">
          <div className="metric-header-row">
            <span className="metric-label">Active Sessions</span>
            <Laptop size={16} className="text-teal" />
          </div>
          <div className="metric-value-row">
            <span className="metric-huge-value">
              {overview ? overview.total_active_sessions : sessions.length}
            </span>
            <span className="metric-sublabel">active</span>
          </div>
          <p className="metric-caption">
            {sessions.filter((s) => s.is_current).length > 0 ? 'Current session active' : '1 current session'}
          </p>
        </div>

        <div className="privacy-metric-card">
          <div className="metric-header-row">
            <span className="metric-label">Recognized Devices</span>
            <Smartphone size={16} className="text-purple" />
          </div>
          <div className="metric-value-row">
            <span className="metric-huge-value">
              {deviceTokens.length > 0 ? deviceTokens.length : (overview ? overview.total_recognized_devices : devices.length)}
            </span>
            <span className="metric-sublabel">recognized</span>
          </div>
          <p className="metric-caption">
            {deviceTokens.filter((t) => !t.is_revoked).length} token(s) · {devices.length} profile(s)
          </p>
        </div>

        <div className="privacy-metric-card">
          <div className="metric-header-row">
            <span className="metric-label">Suspicious Detections</span>
            <AlertTriangle size={16} className="text-warning" />
          </div>
          <div className="metric-value-row">
            <span className="metric-huge-value">
              {overview ? overview.total_suspicious_events : 0}
            </span>
            <span className="metric-sublabel">events</span>
          </div>
          <p className="metric-caption">
            {overview?.unread_alerts_count || 0} unresolved security alert(s)
          </p>
        </div>
      </div>

      {/* 3. Sub-Navigation Tabs */}
      <div className="privacy-nav-tabs">
        <button
          className={`privacy-nav-tab ${activeTab === 'overview' ? 'active' : ''}`}
          onClick={() => setActiveTab('overview')}
        >
          <Activity size={16} className="mr-1" /> Posture & Recommendations
        </button>
        <button
          className={`privacy-nav-tab ${activeTab === 'sessions' ? 'active' : ''}`}
          onClick={() => setActiveTab('sessions')}
        >
          <Laptop size={16} className="mr-1" /> Active Sessions ({sessions.length})
        </button>
        <button
          className={`privacy-nav-tab ${activeTab === 'devices' ? 'active' : ''}`}
          onClick={() => setActiveTab('devices')}
        >
          <Smartphone size={16} className="mr-1" /> Recognized Devices ({devices.length})
        </button>
        <button
          className={`privacy-nav-tab ${activeTab === 'activity' ? 'active' : ''}`}
          onClick={() => setActiveTab('activity')}
        >
          <Clock size={16} className="mr-1" /> Activity History ({events.length})
        </button>
        <button
          className={`privacy-nav-tab ${activeTab === 'alerts' ? 'active' : ''}`}
          onClick={() => setActiveTab('alerts')}
        >
          <ShieldAlert size={16} className="mr-1" /> Security Alerts ({alerts.filter((a) => !a.is_read).length})
        </button>
      </div>

      {/* =========================================================================
          TAB 1: Posture & Actionable Recommendations
      ========================================================================= */}
      {activeTab === 'overview' && (
        <div className="privacy-tab-content">
          <div className="module-two-col-layout">
            {/* Left: Active Indicators & Scoring Explanation */}
            <div className="col-controls">
              <Card>
                <CardHeader
                  icon={<ShieldCheck size={18} className="text-blue" />}
                  title={overview?.screening_title || 'Explainable Account Security Screening Score'}
                  subtitle="Event-driven account security monitoring evaluated synchronously upon lifecycle triggers"
                />
                <CardBody>
                  {/* Inconclusive Warning if applicable */}
                  {overview?.is_inconclusive && (
                    <div className="bg-blue-950/40 border border-blue-500/30 text-blue-200 text-xs px-3 py-2 rounded mb-3 flex items-start gap-2">
                      <Info size={14} className="text-blue-400 flex-shrink-0 mt-0.5" />
                      <div>
                        <strong>Baseline In Progress (Insufficient Data):</strong> This account has fewer than 2 authentication events.
                        To prevent false positives, unevaluated accounts are never presented as confirmed Low Risk.
                        Routine behavioral patterns are currently being established.
                      </div>
                    </div>
                  )}

                  <div className="indicator-breakdown-list">
                    <span className="text-xs text-muted font-semibold uppercase tracking-wider mb-2 block">
                      Active Threat Indicators ({overview?.active_indicators?.length || 0})
                    </span>

                    {overview && overview.active_indicators && overview.active_indicators.length > 0 ? (
                      overview.active_indicators.map((ind: AccountSecurityIndicator, i: number) => (
                        <div key={i} className="finding-entry-card mb-2">
                          <div className="finding-header-row">
                            <span className="finding-title">{ind.name.replace(/_/g, ' ')}</span>
                            <Badge
                              variant={
                                ind.severity === 'critical'
                                  ? 'critical'
                                  : ind.severity === 'high'
                                  ? 'warning'
                                  : ind.severity === 'medium'
                                  ? 'info'
                                  : 'safe'
                              }
                              size="sm"
                            >
                              {ind.severity.toUpperCase()} (+{ind.points ?? ind.weight} PTS)
                            </Badge>
                          </div>
                          <p className="finding-summary">{ind.reason}</p>
                          {ind.evidence_event_ids && ind.evidence_event_ids.length > 0 && (
                            <div className="mt-1 flex flex-wrap items-center gap-1">
                              <span className="text-[10px] text-muted">Evidence Events:</span>
                              {ind.evidence_event_ids.map((evId, idx) => (
                                <span key={idx} className="font-mono text-[10px] bg-slate-100 border border-slate-300 px-1 py-0.5 rounded text-slate-700">
                                  {evId}
                                </span>
                              ))}
                            </div>
                          )}
                          <div className="finding-footer-row mt-1">
                            <span className="finding-source">Recommended Action: {ind.recommended_action}</span>
                          </div>
                        </div>
                      ))
                    ) : (
                      <div className="p-4 text-center text-sm text-slate-700 bg-emerald-50 border border-emerald-200 rounded">
                        <CheckCircle2 size={24} className="text-safe mx-auto mb-1" />
                        Zero active threat indicators detected. Account standing is nominal.
                      </div>
                    )}
                  </div>
                </CardBody>
              </Card>
            </div>

            {/* Right: Security Recommendations & Timezone Calibration */}
            <div className="col-results">
              <Card>
                <CardHeader
                  icon={<Key size={18} className="text-teal" />}
                  title="Prescriptive Security Recommendations"
                  subtitle="Context-aware defense actions derived from active telemetry"
                />
                <CardBody>
                  <div className="recommendations-stack">
                    {overview && overview.recommendations && overview.recommendations.length > 0 ? (
                      overview.recommendations.map((rec: AccountSecurityRecommendation, idx: number) => (
                        <div key={idx} className="control-row mb-3">
                          <div
                            className={`control-icon-circle ${
                              rec.priority === 'critical'
                                ? 'bg-critical'
                                : rec.priority === 'high'
                                ? 'bg-warning'
                                : 'bg-safe'
                            }`}
                          >
                            {rec.priority === 'critical' ? (
                              <ShieldAlert size={18} className="text-critical" />
                            ) : rec.priority === 'high' ? (
                              <AlertTriangle size={18} className="text-warning" />
                            ) : (
                              <CheckCircle2 size={18} className="text-safe" />
                            )}
                          </div>
                          <div className="control-info">
                            <strong>{rec.title}</strong>
                            <p>{rec.description}</p>
                          </div>
                          <Badge
                            variant={
                              rec.priority === 'critical'
                                ? 'critical'
                                : rec.priority === 'high'
                                ? 'warning'
                                : rec.priority === 'medium'
                                ? 'info'
                                : 'safe'
                            }
                            size="sm"
                          >
                            {rec.priority.toUpperCase()}
                          </Badge>
                        </div>
                      ))
                    ) : (
                      <p className="text-muted text-sm text-center py-6">
                        No pending security recommendations.
                      </p>
                    )}
                  </div>
                </CardBody>
              </Card>

              {/* Timezone Calibration Card */}
              <Card className="mt-3">
                <CardHeader
                  icon={<Globe size={18} className="text-blue-400" />}
                  title="Account Timezone & Routine Calibration"
                  subtitle="Calibrate off-hours login analysis against your configured local routine"
                />
                <CardBody>
                  <div className="flex flex-col gap-2">
                    <span className="text-xs text-muted">
                      Currently configured: <strong className="text-navy">{currentTimezone}</strong>.
                      UTC authentication events are dynamically converted to local time with automatic daylight saving transition handling.
                    </span>
                    <div className="flex items-center gap-2 mt-1">
                      <select
                        className="form-select text-xs bg-white border border-slate-300 text-navy rounded px-2 py-1 shadow-sm"
                        value={currentTimezone}
                        onChange={(e) => handleUpdateTimezone(e.target.value)}
                        disabled={savingTimezone || actionLoading}
                      >
                        <option value="UTC">UTC (Coordinated Universal Time)</option>
                        <option value="Asia/Kolkata">Asia/Kolkata (IST - UTC+05:30)</option>
                        <option value="America/New_York">America/New_York (EST/EDT - UTC-05:00/-04:00)</option>
                        <option value="America/Chicago">America/Chicago (CST/CDT - UTC-06:00/-05:00)</option>
                        <option value="America/Los_Angeles">America/Los_Angeles (PST/PDT - UTC-08:00/-07:00)</option>
                        <option value="Europe/London">Europe/London (GMT/BST - UTC+00:00/+01:00)</option>
                        <option value="Europe/Paris">Europe/Paris (CET/CEST - UTC+01:00/+02:00)</option>
                        <option value="Asia/Tokyo">Asia/Tokyo (JST - UTC+09:00)</option>
                        <option value="Australia/Sydney">Australia/Sydney (AEST/AEDT - UTC+10:00/+11:00)</option>
                      </select>
                      {savingTimezone && <RefreshCw size={12} className="animate-spin text-muted" />}
                    </div>
                  </div>
                </CardBody>
              </Card>
            </div>
          </div>
        </div>
      )}

      {/* =========================================================================
          TAB 2: Active Sessions Management (Feature D)
      ========================================================================= */}
      {activeTab === 'sessions' && (
        <div className="privacy-tab-content">
          <Card>
            <CardHeader
              icon={<Laptop size={18} className="text-blue" />}
              title="Active User Sessions & Telemetry"
              subtitle={`Auditing ${sessions.length} active session token(s)`}
            />
            <CardBody>
              <div className="flex flex-wrap justify-between items-center gap-2 mb-4 pb-2 border-b border-slate-200">
                <div className="flex items-center gap-3">
                  <span className="text-xs text-muted">
                    Session tokens stored as SHA-256 hashes.
                  </span>
                  <button
                    className="btn btn-secondary btn-xs inline-flex items-center gap-1"
                    onClick={handleToggleUnmask}
                    title="Toggle IP address masking in telemetry views"
                  >
                    {unmaskIps ? <EyeOff size={12} /> : <Eye size={12} />}
                    {unmaskIps ? 'Mask IPs (***)' : 'Reveal Full IPs'}
                  </button>
                </div>
                <button
                  className="btn btn-warning btn-xs"
                  onClick={handleRevokeAllOtherSessions}
                  disabled={actionLoading || sessions.length <= 1}
                >
                  <LogOut size={12} className="mr-1" /> Revoke All Other Sessions
                </button>
              </div>

              {sessions.length > 0 ? (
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
                          {ses.is_current && (
                            <Badge variant="safe" size="sm">CURRENT SESSION</Badge>
                          )}
                          {ses.is_suspicious && (
                            <Badge variant="critical" size="sm">SUSPICIOUS ACCESS</Badge>
                          )}
                        </div>
                        <div className="session-meta-row">
                          <span><MapPin size={12} /> {ses.location || 'Internal / Cloud'}</span>
                          <span>· IP: {ses.ip_address || '—'}</span>
                          <span>· Active: {formatApproxAge(ses.last_active_at)}</span>
                          <span>· Established: {ses.created_at?.slice(0, 16)}</span>
                        </div>
                      </div>
                      {!ses.is_current ? (
                        <button
                          className="btn btn-secondary btn-xs"
                          onClick={() => handleRevokeSession(ses.id)}
                          disabled={actionLoading}
                        >
                          <LogOut size={12} className="mr-1" /> Revoke
                        </button>
                      ) : (
                        <span className="text-xs text-safe font-semibold px-2 py-1">In Use</span>
                      )}
                    </div>
                  ))}
                </div>
              ) : (
                <p className="text-muted text-sm text-center py-8">
                  No active sessions found.
                </p>
              )}
            </CardBody>
          </Card>
        </div>
      )}

      {/* =========================================================================
          TAB 3: Recognized Devices (Feature B)
      ========================================================================= */}
      {activeTab === 'devices' && (
        <div className="privacy-tab-content space-y-4">
          {/* Section 1: Recognized First-Party Device Identifier Tokens */}
          <Card>
            <CardHeader
              icon={<KeyRound size={18} className="text-teal" />}
              title="Recognized Device Identifier Tokens (Cryptographic Tokens)"
              subtitle={`Managing ${deviceTokens.filter((t) => !t.is_revoked).length} active first-party device token(s)`}
            />
            <CardBody>
              <div className="bg-teal-50 border border-teal-200 text-teal-900 text-xs px-3 py-2 rounded mb-4 flex items-start gap-2">
                <Info size={14} className="text-teal-600 flex-shrink-0 mt-0.5" />
                <div>
                  <strong>Cryptographic Device Tokens:</strong> Issued as random 128+ bit tokens in HttpOnly, SameSite=Lax cookies
                  and stored in MySQL strictly as SHA-256 hashes. These identify recognized client instances across sessions without invasive tracking,
                  carry a 90-day expiry, are revocable on demand, and <em>never act as authentication credentials</em>.
                </div>
              </div>

              {deviceTokens.length > 0 ? (
                <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                  {deviceTokens.map((tok) => (
                    <SpotlightCard key={tok.id} spotlightColor="rgba(20, 184, 166, 0.15)">
                      <div className={`p-3 bg-white border rounded ${tok.is_revoked ? 'border-rose-300 opacity-60 bg-rose-50/30' : 'border-slate-200'}`}>
                        <div className="flex items-center justify-between">
                        <div className="flex items-center gap-2">
                          <div className={`p-2 rounded ${tok.is_revoked ? 'bg-rose-100 text-rose-600' : 'bg-teal-50 text-teal-600'}`}>
                            {getDeviceIcon(tok.device_category || 'desktop')}
                          </div>
                          <div>
                            <span className="font-semibold text-sm text-navy block">
                              {tok.browser_family || 'Standard Browser'} on {tok.os_family || 'Standard OS'}
                            </span>
                            <span className="text-xs font-mono text-muted">
                              Hash: {tok.device_identifier_hash?.slice(0, 16)}...
                            </span>
                          </div>
                        </div>
                        <Badge variant={tok.is_revoked ? 'critical' : 'safe'} size="sm">
                          {tok.is_revoked ? 'REVOKED' : 'ACTIVE TOKEN'}
                        </Badge>
                      </div>

                      <div className="mt-3 pt-2 border-t border-slate-200 text-xs text-secondary grid grid-cols-2 gap-2">
                        <div>
                          <span className="text-muted block text-[10px] uppercase">First Observed</span>
                          <span className="font-mono text-slate-700 font-medium">{tok.first_seen_at?.slice(0, 10)}</span>
                        </div>
                        <div>
                          <span className="text-muted block text-[10px] uppercase">Last Activity</span>
                          <span className="font-mono text-slate-700 font-medium">{formatApproxAge(tok.last_seen_at)}</span>
                        </div>
                        <div>
                          <span className="text-muted block text-[10px] uppercase">Expires</span>
                          <span className="font-mono text-slate-700 font-medium">{tok.expires_at?.slice(0, 10)}</span>
                        </div>
                        <div className="flex items-end justify-end">
                          {!tok.is_revoked && (
                            <button
                              className="btn btn-secondary btn-xs text-rose-400 hover:text-rose-300"
                              onClick={() => handleRevokeDeviceToken(tok.id)}
                              disabled={actionLoading}
                              title="Revoke recognized device token"
                            >
                              <Trash2 size={12} className="mr-1" /> Revoke Token
                            </button>
                          )}
                        </div>
                      </div>
                    </div>
                  </SpotlightCard>
                  ))}
                </div>
              ) : (
                <p className="text-muted text-sm text-center py-6">
                  No recognized device identifier tokens registered yet.
                </p>
              )}
            </CardBody>
          </Card>

          {/* Section 2: Coarse Browser Profiles */}
          <Card>
            <CardHeader
              icon={<Smartphone size={18} className="text-purple" />}
              title="Coarse Browser Profiles (User-Agent Heuristics)"
              subtitle="Coarse browser & OS categorization derived from standard HTTP User-Agent metadata"
            />
            <CardBody>
              <div className="bg-purple-50 border border-purple-200 text-purple-900 text-xs px-3 py-2 rounded mb-4 flex items-start gap-2">
                <Info size={14} className="text-purple-600 flex-shrink-0 mt-0.5" />
                <div>
                  <strong>Coarse Heuristic Distinction:</strong> Browser profiles are derived from User-Agent metadata
                  (browser family, major version, operating system) hashed server-side. Note that multiple devices sharing
                  the same OS and browser share this profile fingerprint; browser updates alter this fingerprint.
                  Zero invasive canvas, audio, or WebGL probing.
                </div>
              </div>

              {devices.length > 0 ? (
                <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                  {devices.map((dev) => (
                    <div key={dev.id} className="p-3 bg-white border border-slate-200 rounded">
                      <div className="flex items-center justify-between">
                        <div className="flex items-center gap-2">
                          <div className="p-2 bg-blue-50 text-blue-600 rounded">
                            {getDeviceIcon(dev.device_category)}
                          </div>
                          <div>
                            <span className="font-semibold text-sm text-navy block">
                              {dev.browser_family} {dev.browser_version_family && `(${dev.browser_version_family})`}
                            </span>
                            <span className="text-xs text-muted">
                              {dev.os_family} • {dev.device_category.toUpperCase()}
                            </span>
                          </div>
                        </div>
                        <Badge variant={dev.is_trusted ? 'safe' : 'info'} size="sm">
                          {dev.is_trusted ? 'PROFILE RECORDED' : 'OBSERVED'}
                        </Badge>
                      </div>

                      <div className="mt-3 pt-2 border-t border-slate-200 text-xs text-secondary grid grid-cols-2 gap-2">
                        <div>
                          <span className="text-muted block text-[10px] uppercase">First Observed</span>
                          <span className="font-mono text-slate-700 font-medium">{dev.first_seen_at?.slice(0, 10)}</span>
                        </div>
                        <div>
                          <span className="text-muted block text-[10px] uppercase">Last Activity</span>
                          <span className="font-mono text-slate-700 font-medium">{formatApproxAge(dev.last_seen_at)}</span>
                        </div>
                        <div className="col-span-2">
                          <span className="text-muted block text-[10px] uppercase">Total Authentications</span>
                          <span className="font-semibold text-blue-700">{dev.total_logins} successful login(s)</span>
                        </div>
                      </div>
                    </div>
                  ))}
                </div>
              ) : (
                <p className="text-muted text-sm text-center py-6">
                  No coarse browser profiles recorded yet.
                </p>
              )}
            </CardBody>
          </Card>
        </div>
      )}

      {/* =========================================================================
          TAB 4: Chronological Activity History (Feature A)
      ========================================================================= */}
      {activeTab === 'activity' && (
        <div className="privacy-tab-content">
          <Card>
            <CardHeader
              icon={<Clock size={18} className="text-teal" />}
              title="Chronological Authentication & Security Activity Timeline"
              subtitle="Auditing login successes, failed password challenges, session creations, and credential updates"
            />
            <CardBody>
              {/* Event Filter & IP Privacy Bar */}
              <div className="flex flex-wrap justify-between items-center gap-2 mb-4 pb-2 border-b border-slate-200 text-xs">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="text-muted font-semibold flex items-center gap-1">
                    <Filter size={12} /> Filter Events:
                  </span>
                  {[
                    { key: 'all', label: 'All Events' },
                    { key: 'login_success', label: 'Successful Logins' },
                    { key: 'login_failed', label: 'Failed Attempts' },
                    { key: 'new_device_login', label: 'New Devices' },
                    { key: 'password_changed', label: 'Password Changes' },
                    { key: 'session_revoked', label: 'Session Revocations' }
                  ].map((f) => (
                    <button
                      key={f.key}
                      className={`mini-filter-btn ${activityFilter === f.key ? 'active' : ''}`}
                      onClick={() => setActivityFilter(f.key)}
                    >
                      {f.label}
                    </button>
                  ))}
                </div>
                <button
                  className="btn btn-secondary btn-xs inline-flex items-center gap-1"
                  onClick={handleToggleUnmask}
                  title="Toggle IP address masking in telemetry views"
                >
                  {unmaskIps ? <EyeOff size={12} /> : <Eye size={12} />}
                  {unmaskIps ? 'Mask IPs (***)' : 'Reveal Full IPs'}
                </button>
              </div>

              {filteredEvents.length > 0 ? (
                <AnimatedList theme="light" width="100%" className="activity-timeline-stack space-y-2">
                  {filteredEvents.map((ev) => (
                    <div
                      key={ev.id}
                      className={`p-3 rounded border transition-colors ${
                        ev.severity === 'critical'
                          ? 'bg-rose-50 border-rose-200'
                          : ev.severity === 'high'
                          ? 'bg-amber-50 border-amber-200'
                          : 'bg-white border-slate-200 hover:border-blue-200'
                      }`}
                    >
                      <div className="flex items-center justify-between">
                        <div className="flex items-center gap-2">
                          {getEventBadge(ev.event_type, ev.severity)}
                          <span className="text-xs font-mono text-muted">{ev.event_id}</span>
                        </div>
                        <span className="text-xs text-muted flex items-center gap-1">
                          <Calendar size={11} /> {ev.created_at?.slice(0, 16)}
                        </span>
                      </div>

                      <div className="mt-2 text-xs text-secondary flex flex-wrap gap-x-4 gap-y-1">
                        {ev.browser_family && (
                          <span>Browser: <strong>{ev.browser_family}</strong></span>
                        )}
                        {ev.os_family && (
                          <span>OS: <strong>{ev.os_family}</strong></span>
                        )}
                        {ev.device_category && (
                          <span>Category: <strong>{ev.device_category}</strong></span>
                        )}
                        {ev.ip_address && (
                          <span>IP: <strong>{ev.ip_address}</strong></span>
                        )}
                      </div>

                      {/* Display Triggered Indicators if any */}
                      {ev.risk_indicators && ev.risk_indicators.length > 0 && (
                        <div className="mt-2 pt-1 border-t border-slate-200 text-xs">
                          {ev.risk_indicators.map((ind, idx) => (
                            <div key={idx} className="text-amber-800 flex items-start gap-1 mt-0.5">
                              <AlertTriangle size={12} className="flex-shrink-0 mt-0.5 text-amber-600" />
                              <span>
                                <strong>{ind.name}:</strong> {ind.reason}
                              </span>
                            </div>
                          ))}
                        </div>
                      )}
                    </div>
                  ))}
                </AnimatedList>
              ) : (
                <p className="text-muted text-sm text-center py-8">
                  No security events matching this filter.
                </p>
              )}
            </CardBody>
          </Card>
        </div>
      )}

      {/* =========================================================================
          TAB 5: Security Threat Alerts (Feature F)
      ========================================================================= */}
      {activeTab === 'alerts' && (
        <div className="privacy-tab-content">
          <Card>
            <CardHeader
              icon={<ShieldAlert size={18} className="text-warning" />}
              title="Real-Time Account Security Alerts"
              subtitle="Prioritized notifications for suspicious authentication spikes, lockouts, and account takeover patterns"
            />
            <CardBody>
              {alerts.length > 0 ? (
                <div className="space-y-3">
                  {alerts.map((alt) => (
                    <div
                      key={alt.id}
                      className={`p-3 rounded border transition-colors ${
                        alt.is_read
                          ? 'bg-slate-50 border-slate-200 opacity-75'
                          : alt.severity === 'critical'
                          ? 'bg-rose-50 border-rose-200'
                          : 'bg-amber-50 border-amber-200'
                      }`}
                    >
                      <div className="flex items-center justify-between">
                        <div className="flex items-center gap-2">
                          <Badge
                            variant={
                              alt.severity === 'critical'
                                ? 'critical'
                                : alt.severity === 'warning'
                                ? 'warning'
                                : 'info'
                            }
                            size="sm"
                          >
                            {alt.severity.toUpperCase()}
                          </Badge>
                          <span className="font-semibold text-sm text-navy">{alt.title}</span>
                          {!alt.is_read && (
                            <span className="text-[10px] bg-blue-100 text-blue-700 px-1.5 py-0.5 rounded font-bold uppercase">
                              Unread
                            </span>
                          )}
                        </div>
                        <span className="text-xs text-muted">{alt.created_at?.slice(0, 16)}</span>
                      </div>

                      <p className="text-xs text-secondary mt-1.5">{alt.summary}</p>

                      <div className="mt-2 text-xs text-slate-800 bg-emerald-50 p-2 rounded border border-emerald-200 flex items-start gap-1.5">
                        <ShieldCheck size={13} className="text-safe flex-shrink-0 mt-0.5" />
                        <div>
                          <strong>Recommended Defense Action:</strong> {alt.recommended_action}
                        </div>
                      </div>

                      {!alt.is_read && (
                        <div className="mt-2 flex justify-end">
                          <button
                            className="btn btn-secondary btn-xs"
                            onClick={() => handleMarkAlertRead(alt.id)}
                            disabled={actionLoading}
                          >
                            <Check size={12} className="mr-1" /> Mark as Read
                          </button>
                        </div>
                      )}
                    </div>
                  ))}
                </div>
              ) : (
                <p className="text-muted text-sm text-center py-8">
                  No active account security alerts.
                </p>
              )}
            </CardBody>
          </Card>
        </div>
      )}
    </PageTransition>
  );
};

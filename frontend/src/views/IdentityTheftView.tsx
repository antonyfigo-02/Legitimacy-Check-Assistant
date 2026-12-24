import React, { useState, useEffect, useCallback } from 'react';
import { Card, CardHeader, CardBody } from '../components/common/Card';
import { Badge } from '../components/common/Badge';
import { Button } from '../components/common/Button';
import {
  Fingerprint,
  Mail,
  Smartphone,
  Globe,
  AlertTriangle,
  CheckCircle2,
  ShieldAlert,
  ShieldCheck,
  Plus,
  RefreshCw,
  Search,
  Check,
  X,
  Trash2,
  Flag,
  Info,
  Clock,
  Key
} from 'lucide-react';
import {
  MonitoredIdentity,
  IdentityBreachRecord,
  ImpersonationReport,
  IdentityProviderStatus,
  IdentityExposureOverview
} from '../types';
import {
  fetchIdentityProviderStatus,
  fetchIdentityExposureOverview,
  fetchMonitoredIdentities,
  addMonitoredIdentity,
  verifyMonitoredIdentity,
  scanMonitoredIdentity,
  deleteMonitoredIdentity,
  fetchIdentityExposures,
  updateExposureRemediation,
  submitImpersonationReport,
  fetchImpersonationReports
} from '../services/api';
import PageTransition from '../components/common/PageTransition';
import SpotlightCard from '../components/SpotlightCard';
import Counter from '../components/Counter';

export const IdentityTheftView: React.FC = () => {
  // Global & Provider State
  const [providerStatus, setProviderStatus] = useState<IdentityProviderStatus | null>(null);
  const [overview, setOverview] = useState<IdentityExposureOverview | null>(null);
  const [identities, setIdentities] = useState<MonitoredIdentity[]>([]);
  const [selectedIdentity, setSelectedIdentity] = useState<MonitoredIdentity | null>(null);
  const [breaches, setBreaches] = useState<IdentityBreachRecord[]>([]);
  const [impersonations, setImpersonations] = useState<ImpersonationReport[]>([]);

  // Loading States
  const [loadingInitial, setLoadingInitial] = useState<boolean>(true);
  const [isAuditing, setIsAuditing] = useState<boolean>(false);
  const [isScanningSelected, setIsScanningSelected] = useState<boolean>(false);
  const [actionError, setActionError] = useState<string | null>(null);
  const [actionSuccess, setActionSuccess] = useState<string | null>(null);

  // Modals & Forms
  const [showAddModal, setShowAddModal] = useState<boolean>(false);
  const [addType, setAddType] = useState<'email' | 'domain' | 'phone'>('email');
  const [addValue, setAddValue] = useState<string>('');
  const [addLabel, setAddLabel] = useState<string>('');
  const [addConsent, setAddConsent] = useState<boolean>(false);
  const [isSubmittingAdd, setIsSubmittingAdd] = useState<boolean>(false);

  // Verification Modal
  const [showVerifyModal, setShowVerifyModal] = useState<boolean>(false);
  const [verifyTarget, setVerifyTarget] = useState<MonitoredIdentity | null>(null);
  const [verifyTokenInput, setVerifyTokenInput] = useState<string>('');
  const [isSubmittingVerify, setIsSubmittingVerify] = useState<boolean>(false);

  // Impersonation Report Modal
  const [showImpersonationModal, setShowImpersonationModal] = useState<boolean>(false);
  const [impPlatform, setImpPlatform] = useState<string>('LinkedIn');
  const [impUrl, setImpUrl] = useState<string>('');
  const [impNotes, setImpNotes] = useState<string>('');
  const [isSubmittingImp, setIsSubmittingImp] = useState<boolean>(false);

  // Active sub-tab in right column
  const [activeTab, setActiveTab] = useState<'exposures' | 'impersonations' | 'playbook'>('exposures');

  // Load initial data
  const loadDashboardData = useCallback(async () => {
    setLoadingInitial(true);
    try {
      const [provRes, overRes, idRes, impRes] = await Promise.all([
        fetchIdentityProviderStatus(),
        fetchIdentityExposureOverview(),
        fetchMonitoredIdentities(),
        fetchImpersonationReports()
      ]);

      if (provRes.data) setProviderStatus(provRes.data);
      if (overRes.data) setOverview(overRes.data);
      if (idRes.data) {
        setIdentities(idRes.data);
        if (idRes.data.length > 0) {
          // Select first identity by default if none selected or if current selection deleted
          setSelectedIdentity((prev) => {
            if (!prev) return idRes.data![0];
            const found = idRes.data!.find((i) => i.id === prev.id);
            return found || idRes.data![0];
          });
        } else {
          setSelectedIdentity(null);
        }
      }
      if (impRes.data) setImpersonations(impRes.data);
    } catch (err) {
      console.error('Failed to load identity monitoring data', err);
    } finally {
      setLoadingInitial(false);
    }
  }, []);

  useEffect(() => {
    loadDashboardData();
  }, [loadDashboardData]);

  // Load breaches whenever selected identity changes
  useEffect(() => {
    if (!selectedIdentity) {
      setBreaches([]);
      return;
    }
    const loadBreaches = async () => {
      const res = await fetchIdentityExposures(selectedIdentity.id);
      if (res.data) {
        setBreaches(res.data);
      }
    };
    loadBreaches();
  }, [selectedIdentity]);

  // Trigger audit on all verified assets
  const handleAuditAll = async () => {
    setIsAuditing(true);
    setActionError(null);
    setActionSuccess(null);
    try {
      const verifiedList = identities.filter((i) => i.verification_status === 'verified');
      if (verifiedList.length === 0) {
        setActionError('No verified identities found. Please verify ownership before scanning.');
        return;
      }
      for (const item of verifiedList) {
        await scanMonitoredIdentity(item.id);
      }
      setActionSuccess(`Audit completed across ${verifiedList.length} verified digital identities.`);
      await loadDashboardData();
    } catch (err: unknown) {
      setActionError(err instanceof Error ? err.message : 'Batch audit failed.');
    } finally {
      setIsAuditing(false);
    }
  };

  // Trigger scan on currently selected identity
  const handleScanSelected = async () => {
    if (!selectedIdentity) return;
    if (selectedIdentity.verification_status !== 'verified') {
      setActionError('Identity ownership must be verified before scanning can be initiated.');
      return;
    }
    setIsScanningSelected(true);
    setActionError(null);
    setActionSuccess(null);
    try {
      const res = await scanMonitoredIdentity(selectedIdentity.id);
      if (res.error) {
        setActionError(res.error);
      } else if (res.data) {
        setActionSuccess(`Scan complete: ${res.data.exposures_count} historical exposures recorded.`);
        setSelectedIdentity(res.data.identity);
        setBreaches(res.data.breach_records);
        await loadDashboardData();
      }
    } catch (err: unknown) {
      setActionError(err instanceof Error ? err.message : 'Scan execution failed.');
    } finally {
      setIsScanningSelected(false);
    }
  };

  // Handle registering a new identity
  const handleAddSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!addConsent) {
      setActionError('You must confirm ownership or legal authorization to monitor this asset.');
      return;
    }
    setIsSubmittingAdd(true);
    setActionError(null);
    try {
      const res = await addMonitoredIdentity(addType, addValue, addLabel || undefined, addConsent);
      if (res.error) {
        setActionError(res.error);
      } else if (res.data) {
        setActionSuccess(`Registered ${addType} (${res.data.masked_value}). Ownership verification challenge issued.`);
        setShowAddModal(false);
        setAddValue('');
        setAddLabel('');
        setAddConsent(false);
        await loadDashboardData();
        setSelectedIdentity(res.data);
        // Prompt for verification immediately
        setVerifyTarget(res.data);
        setVerifyTokenInput(res.data.verification_token || '');
        setShowVerifyModal(true);
      }
    } catch (err: unknown) {
      setActionError(err instanceof Error ? err.message : 'Registration failed.');
    } finally {
      setIsSubmittingAdd(false);
    }
  };

  // Handle ownership verification
  const handleVerifySubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!verifyTarget || !verifyTokenInput.trim()) return;
    setIsSubmittingVerify(true);
    setActionError(null);
    try {
      const res = await verifyMonitoredIdentity(verifyTarget.id, verifyTokenInput.trim());
      if (res.error) {
        setActionError(res.error);
      } else if (res.data) {
        setActionSuccess(`Identity verified! Exposure scanning is now unlocked for ${res.data.masked_value}.`);
        setShowVerifyModal(false);
        setVerifyTokenInput('');
        setVerifyTarget(null);
        await loadDashboardData();
      }
    } catch (err: unknown) {
      setActionError(err instanceof Error ? err.message : 'Verification failed.');
    } finally {
      setIsSubmittingVerify(false);
    }
  };

  // Handle Right to Erasure (Delete identity)
  const handleDeleteIdentity = async (id: number) => {
    if (!window.confirm('Right to Erasure: Are you sure you want to permanently remove this monitored identity and delete all associated exposure findings?')) {
      return;
    }
    setActionError(null);
    try {
      const res = await deleteMonitoredIdentity(id);
      if (res.error) {
        setActionError(res.error);
      } else {
        setActionSuccess('Monitored identity and all historical findings removed from your account.');
        await loadDashboardData();
      }
    } catch (err: unknown) {
      setActionError(err instanceof Error ? err.message : 'Removal failed.');
    }
  };

  // Handle remediation status toggle
  const handleToggleRemediation = async (exposure: IdentityBreachRecord) => {
    const nextStatus = exposure.remediation_status === 'resolved' ? 'unresolved' : 'resolved';
    const notes = nextStatus === 'resolved' ? 'Marked resolved by user via IDGuard Portal' : undefined;
    setActionError(null);
    try {
      const res = await updateExposureRemediation(exposure.exposure_id, nextStatus, notes);
      if (res.error) {
        setActionError(res.error);
      } else if (res.data) {
        setActionSuccess(`Finding updated: Marked as ${nextStatus}.`);
        // Refresh breaches and overview
        if (selectedIdentity) {
          const bRes = await fetchIdentityExposures(selectedIdentity.id);
          if (bRes.data) setBreaches(bRes.data);
        }
        await loadDashboardData();
      }
    } catch (err: unknown) {
      setActionError(err instanceof Error ? err.message : 'Remediation update failed.');
    }
  };

  // Handle Impersonation submission
  const handleImpersonationSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!impUrl.trim() || !impNotes.trim()) return;
    setIsSubmittingImp(true);
    setActionError(null);
    try {
      const res = await submitImpersonationReport(
        impPlatform,
        impUrl.trim(),
        impNotes.trim(),
        selectedIdentity?.id
      );
      if (res.error) {
        setActionError(res.error);
      } else if (res.data) {
        setActionSuccess(`Impersonation report ${res.data.report_id} submitted for investigation.`);
        setShowImpersonationModal(false);
        setImpUrl('');
        setImpNotes('');
        const impList = await fetchImpersonationReports();
        if (impList.data) setImpersonations(impList.data);
        await loadDashboardData();
      }
    } catch (err: unknown) {
      setActionError(err instanceof Error ? err.message : 'Submission failed.');
    } finally {
      setIsSubmittingImp(false);
    }
  };

  const getAssetIcon = (type: string) => {
    switch (type) {
      case 'email':
        return <Mail size={16} className="icon-blue" />;
      case 'phone':
      case 'phone_masked':
        return <Smartphone size={16} className="icon-blue" />;
      case 'domain':
        return <Globe size={16} className="icon-blue" />;
      default:
        return <Fingerprint size={16} className="icon-blue" />;
    }
  };

  const isBreached = selectedIdentity?.status === 'breached';
  const isVerified = selectedIdentity?.verification_status === 'verified';

  return (
    <PageTransition className="module-page-container">
      {/* Module Title Banner */}
      <div className="module-banner-header header-gradient-violet">
        <div className="module-meta-group">
          <Badge variant="warning" size="md">Module 05</Badge>
          <span className="module-workflow-tag">PREVENT & PROTECT</span>
          {providerStatus?.is_synthetic ? (
            <span className="module-status-tag" title="Operating with synthetic demonstration intelligence without external network egress">
              Synthetic Demonstration Sandbox
            </span>
          ) : (
            <span className="module-status-tag">Live Intelligence Feed</span>
          )}
        </div>
        <h1 className="page-heading">Identity Exposure & Impersonation Monitoring</h1>
        <p className="page-subheading">
          Continuous cryptographic tracking of authorized digital identity credentials against verified data
          breach repositories, credential leaks, and public exposure indexes with zero plaintext secret persistence.
        </p>
      </div>

      {/* Provider Status & Data Provenance Notice */}
      <div className="provider-provenance-banner">
        <div className="provenance-content">
          <Info size={16} className="icon-blue flex-shrink-0" />
          <div className="provenance-text">
            <strong>Active Intelligence Provider: {providerStatus?.name || 'Synthetic Demonstration Provider'}</strong>
            <span className="provenance-desc">
              {providerStatus?.notes || 'Deterministic breach scenarios enabled for safe, zero-secret identity evaluation.'}
            </span>
          </div>
        </div>
        <div className="provenance-privacy-badge">
          <ShieldCheck size={14} className="text-safe" />
          <span>Zero Raw Secrets Guarantee</span>
        </div>
      </div>

      {/* Feedback Messages */}
      {actionError && (
        <div className="analysis-callout callout-critical mb-4">
          <AlertTriangle size={18} className="text-critical" />
          <div className="callout-text">
            <strong>Action Alert:</strong> {actionError}
          </div>
          <button className="dismiss-btn" onClick={() => setActionError(null)}>
            <X size={14} />
          </button>
        </div>
      )}

      {actionSuccess && (
        <div className="analysis-callout callout-safe mb-4">
          <CheckCircle2 size={18} className="text-safe" />
          <div className="callout-text">{actionSuccess}</div>
          <button className="dismiss-btn" onClick={() => setActionSuccess(null)}>
            <X size={14} />
          </button>
        </div>
      )}

      {/* High-Level Identity Health Metrics */}
      {overview && (
        <div className="identity-overview-strip mb-4">
          <SpotlightCard spotlightColor="rgba(168, 85, 247, 0.15)">
            <div className="overview-metric-card" style={{ border: 'none', background: 'transparent' }}>
              <span className="metric-title">Composite Exposure Score</span>
              <div className="metric-value-row">
                <span className={`metric-score-number score-${overview.overall_risk_tier}`}>
                  <Counter value={Math.round(overview.composite_exposure_score)} />
                </span>
                <Badge
                  variant={
                    overview.overall_risk_tier === 'critical'
                      ? 'critical'
                      : overview.overall_risk_tier === 'high'
                      ? 'critical'
                      : overview.overall_risk_tier === 'medium'
                      ? 'warning'
                      : 'safe'
                  }
                  size="sm"
                >
                  {overview.overall_risk_tier.toUpperCase()} RISK
                </Badge>
              </div>
              <span className="metric-sub">Weighted across all registered assets</span>
            </div>
          </SpotlightCard>

          <SpotlightCard spotlightColor="rgba(59, 130, 246, 0.15)">
            <div className="overview-metric-card" style={{ border: 'none', background: 'transparent' }}>
              <span className="metric-title">Monitored Identifiers</span>
              <div className="metric-value-row">
                <span className="metric-large-number">
                  <Counter value={overview.monitored_count} />
                </span>
                <span className="metric-badge-verified">{overview.verified_count} Verified</span>
              </div>
              <span className="metric-sub">Emails, domains & phone profiles</span>
            </div>
          </SpotlightCard>

          <SpotlightCard spotlightColor="rgba(239, 68, 68, 0.15)">
            <div className="overview-metric-card" style={{ border: 'none', background: 'transparent' }}>
              <span className="metric-title">Confirmed Breach Incidents</span>
              <div className="metric-value-row">
                <span className="metric-large-number">
                  <Counter value={overview.total_exposures_count} />
                </span>
                <span className="metric-severity-counts">
                  {overview.severity_breakdown.critical > 0 && (
                    <span className="tag-crit">{overview.severity_breakdown.critical} Crit</span>
                  )}
                  {overview.severity_breakdown.high > 0 && (
                    <span className="tag-high">{overview.severity_breakdown.high} High</span>
                  )}
                </span>
              </div>
              <span className="metric-sub">Across known historical repository leaks</span>
            </div>
          </SpotlightCard>

          <SpotlightCard spotlightColor="rgba(20, 184, 166, 0.15)">
            <div className="overview-metric-card" style={{ border: 'none', background: 'transparent' }}>
              <span className="metric-title">Reported Impersonations</span>
              <div className="metric-value-row">
                <span className="metric-large-number">
                  <Counter value={impersonations.length} />
                </span>
                <Button
                  variant="outline"
                  size="sm"
                  onClick={() => setShowImpersonationModal(true)}
                  icon={<Flag size={12} />}
                >
                  Report
                </Button>
              </div>
              <span className="metric-sub">Targeted social spoofing & domain clones</span>
            </div>
          </SpotlightCard>
        </div>
      )}

      <div className="module-two-col-layout">
        {/* Left Column: Monitored Assets List */}
        <div className="col-controls">
          <Card>
            <CardHeader
              icon={<Fingerprint size={20} className="icon-blue" />}
              title="Monitored Digital Identities"
              subtitle="Registered personal & organizational credentials"
              action={
                <Button
                  variant="secondary"
                  size="sm"
                  onClick={handleAuditAll}
                  loading={isAuditing}
                  icon={<RefreshCw size={14} />}
                >
                  Audit All
                </Button>
              }
            />
            <CardBody>
              <div className="monitored-assets-list">
                {identities.length === 0 && !loadingInitial && (
                  <div className="empty-state-card text-center p-4">
                    <Fingerprint size={32} className="text-muted mb-2 mx-auto" />
                    <p className="text-muted text-sm">No monitored identities registered yet.</p>
                    <p className="text-xs text-muted">Register an email or domain to begin exposure tracking.</p>
                  </div>
                )}

                {identities.map((asset) => {
                  const isExposed = asset.status === 'breached' || asset.status === 'at_risk';
                  const isSelected = selectedIdentity?.id === asset.id;
                  const verified = asset.verification_status === 'verified';

                  return (
                    <div
                      key={asset.id}
                      className={`monitored-asset-row clickable-asset-row ${
                        isSelected ? 'asset-row-selected' : ''
                      } ${isExposed ? 'asset-row-exposed' : ''}`}
                      onClick={() => setSelectedIdentity(asset)}
                    >
                      <div className="asset-icon-box">{getAssetIcon(asset.asset_type)}</div>
                      <div className="asset-primary-info">
                        <div className="asset-value-row">
                          <span className="asset-value">{asset.masked_value}</span>
                          {verified ? (
                            <span className="verified-pill" title="Ownership verified">
                              <Check size={11} /> Verified
                            </span>
                          ) : (
                            <span className="pending-pill" title="Verification challenge pending">
                              <Clock size={11} /> Pending
                            </span>
                          )}
                        </div>
                        <span className="asset-last-checked">
                          {asset.exposure_count} Exposures Recorded &bull; Score: {asset.current_exposure_score.toFixed(0)}
                        </span>
                      </div>

                      <div className="asset-row-actions">
                        <Badge
                          variant={
                            asset.status === 'breached'
                              ? 'critical'
                              : asset.status === 'at_risk'
                              ? 'warning'
                              : 'safe'
                          }
                          size="sm"
                        >
                          {asset.status.toUpperCase()}
                        </Badge>
                      </div>
                    </div>
                  );
                })}
              </div>

              <div className="add-asset-footer mt-3">
                <Button
                  variant="outline"
                  size="sm"
                  onClick={() => setShowAddModal(true)}
                  icon={<Plus size={14} />}
                >
                  Register New Monitored Indicator
                </Button>
              </div>
            </CardBody>
          </Card>

          {/* Quick Guidance Box */}
          <div className="mt-3">
            <div className="uncertainty-box">
              <Key size={16} className="text-blue flex-shrink-0" />
              <span>
                <strong>Ownership Verification Mandatory:</strong> IDGuard enforces verified proof of control
                before scanning to strictly prohibit unauthorized reconnaissance on third-party individuals.
              </span>
            </div>
          </div>
        </div>

        {/* Right Column: Asset Exposure Details, Timeline & Actions */}
        <div className="col-results">
          {selectedIdentity ? (
            <Card>
              <CardHeader
                icon={<ShieldAlert size={20} className="icon-blue" />}
                title={
                  <div className="doc-title-row">
                    <span>Profile: {selectedIdentity.masked_value}</span>
                    <Badge
                      variant={
                        selectedIdentity.status === 'breached'
                          ? 'critical'
                          : selectedIdentity.status === 'at_risk'
                          ? 'warning'
                          : 'safe'
                      }
                      size="md"
                      dot
                    >
                      {selectedIdentity.status.toUpperCase()}
                    </Badge>
                  </div>
                }
                subtitle={`${selectedIdentity.label || 'Monitored Indicator'} &bull; Registered ${new Date(selectedIdentity.created_at).toLocaleDateString()}`}
                action={
                  <div className="header-action-group">
                    {isVerified ? (
                      <Button
                        variant="primary"
                        size="sm"
                        onClick={handleScanSelected}
                        loading={isScanningSelected}
                        icon={<Search size={14} />}
                      >
                        Scan Repositories
                      </Button>
                    ) : (
                      <Button
                        variant="secondary"
                        size="sm"
                        onClick={() => {
                          setVerifyTarget(selectedIdentity);
                          setVerifyTokenInput(selectedIdentity.verification_token || '');
                          setShowVerifyModal(true);
                        }}
                        icon={<Check size={14} />}
                      >
                        Verify Ownership
                      </Button>
                    )}
                    <Button
                      variant="outline"
                      size="sm"
                      onClick={() => handleDeleteIdentity(selectedIdentity.id)}
                      title="Right to Erasure: Permanently delete monitored asset and findings"
                      icon={<Trash2 size={14} />}
                    >
                      Delete
                    </Button>
                  </div>
                }
              />

              <CardBody>
                <div className="exposure-details-body">
                  {/* Verification Challenge Notice if Pending */}
                  {!isVerified && (
                    <div className="analysis-callout callout-warning mb-4">
                      <AlertTriangle size={20} className="text-warning flex-shrink-0" />
                      <div className="callout-text">
                        <strong>Ownership Verification Required</strong>
                        <p>
                          To protect privacy and prevent reconnaissance on arbitrary targets, scans are locked until
                          ownership is confirmed. Verification challenge token:
                        </p>
                        <div className="token-display-box mt-2">
                          <code>{selectedIdentity.verification_token}</code>
                        </div>
                        <div className="mt-2">
                          <Button
                            variant="secondary"
                            size="sm"
                            onClick={() => {
                              setVerifyTarget(selectedIdentity);
                              setVerifyTokenInput(selectedIdentity.verification_token || '');
                              setShowVerifyModal(true);
                            }}
                          >
                            Enter Verification Challenge
                          </Button>
                        </div>
                      </div>
                    </div>
                  )}

                  {/* Metric Summary */}
                  <div className="health-metrics-grid">
                    <div className={`metric-box ${isBreached ? 'metric-critical' : 'metric-safe'}`}>
                      <span className="metric-label">Exposure Score</span>
                      <span className="metric-value">{selectedIdentity.current_exposure_score.toFixed(1)}</span>
                      <span className="metric-caption">Composite risk weight (0 - 100)</span>
                    </div>

                    <div className="metric-box">
                      <span className="metric-label">Confirmed Breaches</span>
                      <span className="metric-value">{selectedIdentity.exposure_count}</span>
                      <span className="metric-caption">Recorded in threat databases</span>
                    </div>

                    <div className="metric-box">
                      <span className="metric-label">Impersonation Alerts</span>
                      <span className="metric-value">{selectedIdentity.impersonation_alerts_count}</span>
                      <span className="metric-caption">Social & domain spoof reports</span>
                    </div>
                  </div>

                  {/* Sub-Navigation Tabs */}
                  <div className="module-subtabs-row mt-4 mb-3">
                    <button
                      className={`subtab-btn ${activeTab === 'exposures' ? 'subtab-active' : ''}`}
                      onClick={() => setActiveTab('exposures')}
                    >
                      Exposures ({breaches.length})
                    </button>
                    <button
                      className={`subtab-btn ${activeTab === 'playbook' ? 'subtab-active' : ''}`}
                      onClick={() => setActiveTab('playbook')}
                    >
                      Remediation Playbook
                    </button>
                    <button
                      className={`subtab-btn ${activeTab === 'impersonations' ? 'subtab-active' : ''}`}
                      onClick={() => setActiveTab('impersonations')}
                    >
                      Impersonations ({impersonations.length})
                    </button>
                  </div>

                  {/* TAB 1: Confirmed Breaches List */}
                  {activeTab === 'exposures' && (
                    <div className="breaches-tab-content">
                      {breaches.length === 0 ? (
                        <div className="analysis-callout callout-safe">
                          <CheckCircle2 size={20} className="text-safe" />
                          <div className="callout-text">
                            <strong>Zero Confirmed Exposures Detected</strong>
                            <p>
                              No data breach occurrences or credential leaks were detected for{' '}
                              <code>{selectedIdentity.masked_value}</code> in the active intelligence databases.
                            </p>
                          </div>
                        </div>
                      ) : (
                        <div className="breach-cards-stack">
                          {breaches.map((b) => (
                            <div
                              key={b.exposure_id}
                              className={`breach-incident-card ${
                                b.remediation_status === 'resolved' ? 'breach-resolved' : 'breach-active'
                              }`}
                            >
                              <div className="breach-card-top">
                                <div className="breach-title-group">
                                  <span className="breach-source-name">{b.breach_name}</span>
                                  <Badge
                                    variant={
                                      b.severity === 'critical'
                                        ? 'critical'
                                        : b.severity === 'high'
                                        ? 'critical'
                                        : b.severity === 'medium'
                                        ? 'warning'
                                        : 'safe'
                                    }
                                    size="sm"
                                  >
                                    {b.severity.toUpperCase()}
                                  </Badge>
                                  {b.source_type === 'synthetic_demo' && (
                                    <span className="demo-tag-pill">Synthetic Demo</span>
                                  )}
                                </div>
                                <div className="breach-date-tag">
                                  <Clock size={12} />
                                  <span>{b.breach_date ? `Breach date: ${b.breach_date}` : 'Historical'}</span>
                                </div>
                              </div>

                              <div className="breach-data-classes mt-2">
                                <span className="data-classes-label">Exposed Attributes:</span>
                                <div className="data-class-badges">
                                  {b.exposed_data_classes.map((cls, idx) => (
                                    <span key={idx} className="data-class-tag">
                                      {cls}
                                    </span>
                                  ))}
                                </div>
                              </div>

                              <div className="breach-card-footer mt-3">
                                <div className="remediation-status-indicator">
                                  <span className="status-label">Remediation:</span>
                                  <span
                                    className={`remediation-pill pill-${b.remediation_status}`}
                                  >
                                    {b.remediation_status.replace('_', ' ').toUpperCase()}
                                  </span>
                                </div>

                                <Button
                                  variant={b.remediation_status === 'resolved' ? 'outline' : 'secondary'}
                                  size="sm"
                                  onClick={() => handleToggleRemediation(b)}
                                  icon={b.remediation_status === 'resolved' ? <X size={12} /> : <Check size={12} />}
                                >
                                  {b.remediation_status === 'resolved' ? 'Reopen Finding' : 'Mark as Resolved'}
                                </Button>
                              </div>
                            </div>
                          ))}
                        </div>
                      )}
                    </div>
                  )}

                  {/* TAB 2: Remediation Playbook & Causal Factors */}
                  {activeTab === 'playbook' && (
                    <div className="playbook-tab-content">
                      {overview?.causal_factors && overview.causal_factors.length > 0 && (
                        <div className="causal-factors-section mb-4">
                          <h4 className="section-subheading mb-2">Exposure Causal Factors</h4>
                          <div className="causal-cards-list">
                            {overview.causal_factors.map((cf, idx) => (
                              <div key={idx} className="causal-factor-card">
                                <div className="causal-factor-header">
                                  <strong>{cf.factor}</strong>
                                  <span className={`impact-badge impact-${cf.impact.toLowerCase()}`}>
                                    {cf.impact} Impact
                                  </span>
                                </div>
                                <p className="causal-desc">{cf.description}</p>
                              </div>
                            ))}
                          </div>
                        </div>
                      )}

                      <div className="remediation-playbook-box">
                        <div className="remediation-header">
                          <AlertTriangle size={18} className="text-warning" />
                          <span className="remediation-title">Tailored Remediation Checklist</span>
                        </div>
                        <ul className="remediation-action-list">
                          {overview?.remediation_recommendations?.map((rec, idx) => (
                            <li key={idx} className="remediation-action-item">
                              <CheckCircle2 size={16} className="text-safe flex-shrink-0 mt-0.5" />
                              <span>{rec}</span>
                            </li>
                          )) || (
                            <li className="remediation-action-item">
                              <CheckCircle2 size={16} className="text-safe flex-shrink-0" />
                              <span>No active breach remediation required at this time.</span>
                            </li>
                          )}
                        </ul>
                      </div>
                    </div>
                  )}

                  {/* TAB 3: Impersonation Reports */}
                  {activeTab === 'impersonations' && (
                    <div className="impersonations-tab-content">
                      <div className="tab-actions-bar mb-3">
                        <Button
                          variant="secondary"
                          size="sm"
                          onClick={() => setShowImpersonationModal(true)}
                          icon={<Plus size={14} />}
                        >
                          Submit Impersonation Report
                        </Button>
                      </div>

                      {impersonations.length === 0 ? (
                        <div className="empty-state-card text-center p-4">
                          <Flag size={28} className="text-muted mb-2 mx-auto" />
                          <p className="text-muted text-sm">No impersonation incidents reported yet.</p>
                          <p className="text-xs text-muted">
                            Report suspicious social accounts, impersonating domains, or spoofed email addresses.
                          </p>
                        </div>
                      ) : (
                        <div className="impersonation-cards-stack">
                          {impersonations.map((imp) => (
                            <div key={imp.report_id} className="impersonation-item-card">
                              <div className="imp-card-header">
                                <div className="imp-platform-group">
                                  <Badge variant="info" size="sm">{imp.target_platform}</Badge>
                                  <span className="imp-id-tag">{imp.report_id}</span>
                                </div>
                                <span className="imp-status-pill">{imp.status.toUpperCase()}</span>
                              </div>
                              <div className="imp-target-row mt-2">
                                <span className="imp-target-label">Target URL/Handle:</span>
                                <code className="imp-target-val">{imp.impersonator_handle_url}</code>
                              </div>
                              <p className="imp-notes-text mt-2">{imp.evidence_notes}</p>
                              <span className="imp-date-sub">
                                Submitted {imp.created_at ? new Date(imp.created_at).toLocaleString() : ''}
                              </span>
                            </div>
                          ))}
                        </div>
                      )}
                    </div>
                  )}

                  {/* Data Transparency & Disclaimer */}
                  <div className="uncertainty-box mt-4">
                    <span>
                      <strong>Zero Raw Secrets Guarantee:</strong> IDGuard never collects, stores, or queries
                      plaintext passwords or financial account numbers. Intelligence is verified against hashed
                      fingerprints and published breach metadata.
                    </span>
                  </div>
                </div>
              </CardBody>
            </Card>
          ) : (
            <Card>
              <CardBody>
                <div className="empty-selection-placeholder text-center p-5">
                  <Fingerprint size={48} className="text-muted mx-auto mb-3" />
                  <h3 className="text-md font-semibold text-navy">No Indicator Selected</h3>
                  <p className="text-sm text-muted mt-1">
                    Select an identity asset from the left to view its exposure provenance, breach findings, and
                    remediation options.
                  </p>
                </div>
              </CardBody>
            </Card>
          )}
        </div>
      </div>

      {/* MODAL 1: Register New Monitored Indicator */}
      {showAddModal && (
        <div className="modal-backdrop">
          <div className="modal-content-card">
            <div className="modal-header">
              <h3 className="modal-title">Register Monitored Digital Identity</h3>
              <button className="modal-close-btn" onClick={() => setShowAddModal(false)}>
                <X size={18} />
              </button>
            </div>
            <form onSubmit={handleAddSubmit}>
              <div className="modal-body">
                <div className="form-group mb-3">
                  <label className="form-label">Indicator Asset Type</label>
                  <select
                    className="form-control"
                    value={addType}
                    onChange={(e) => setAddType(e.target.value as 'email' | 'domain' | 'phone')}
                  >
                    <option value="email">Email Address</option>
                    <option value="domain">Organizational Domain (FQDN)</option>
                    <option value="phone">Mobile / Contact Phone</option>
                  </select>
                </div>

                <div className="form-group mb-3">
                  <label className="form-label">
                    {addType === 'email'
                      ? 'Email Address'
                      : addType === 'domain'
                      ? 'Domain Name (e.g. acme-corp.com)'
                      : 'Phone Number (with country code)'}
                  </label>
                  <input
                    type="text"
                    className="form-control"
                    placeholder={
                      addType === 'email'
                        ? 'alex.morgan@example.com'
                        : addType === 'domain'
                        ? 'example.com'
                        : '+1-555-019-2831'
                    }
                    value={addValue}
                    onChange={(e) => setAddValue(e.target.value)}
                    required
                  />
                </div>

                <div className="form-group mb-3">
                  <label className="form-label">Profile Label (Optional)</label>
                  <input
                    type="text"
                    className="form-control"
                    placeholder="e.g. Executive Work Email"
                    value={addLabel}
                    onChange={(e) => setAddLabel(e.target.value)}
                  />
                </div>

                <div className="consent-checkbox-card mb-3">
                  <label className="checkbox-label">
                    <input
                      type="checkbox"
                      checked={addConsent}
                      onChange={(e) => setAddConsent(e.target.checked)}
                      required
                    />
                    <span className="checkbox-text">
                      <strong>Mandatory Ownership Consent:</strong> I verify that I own or hold explicit legal
                      authorization to monitor this digital identity asset. I understand that arbitrary third-party
                      scanning is prohibited.
                    </span>
                  </label>
                </div>
              </div>

              <div className="modal-footer">
                <Button variant="outline" size="sm" type="button" onClick={() => setShowAddModal(false)}>
                  Cancel
                </Button>
                <Button
                  variant="primary"
                  size="sm"
                  type="submit"
                  disabled={!addConsent || !addValue.trim()}
                  loading={isSubmittingAdd}
                >
                  Register Indicator
                </Button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* MODAL 2: Ownership Verification Challenge */}
      {showVerifyModal && verifyTarget && (
        <div className="modal-backdrop">
          <div className="modal-content-card">
            <div className="modal-header">
              <h3 className="modal-title">Confirm Identity Ownership</h3>
              <button className="modal-close-btn" onClick={() => setShowVerifyModal(false)}>
                <X size={18} />
              </button>
            </div>
            <form onSubmit={handleVerifySubmit}>
              <div className="modal-body">
                <p className="text-sm text-muted mb-3">
                  Verification challenge for <strong>{verifyTarget.masked_value}</strong>.
                  {verifyTarget.asset_type === 'domain'
                    ? ' Create a DNS TXT record on your domain matching the challenge value below:'
                    : ' Enter the 6-digit verification code sent to your identity indicator:'}
                </p>

                <div className="token-display-box mb-3">
                  <span className="token-label">Issued Verification Challenge:</span>
                  <code>{verifyTarget.verification_token}</code>
                </div>

                <div className="form-group mb-3">
                  <label className="form-label">Verification Token / Challenge Response</label>
                  <input
                    type="text"
                    className="form-control"
                    placeholder={
                      verifyTarget.asset_type === 'domain'
                        ? 'idguard-verification=...'
                        : 'Enter 6-digit code or IDG-TEST-VERIFIED'
                    }
                    value={verifyTokenInput}
                    onChange={(e) => setVerifyTokenInput(e.target.value)}
                    required
                  />
                  <span className="form-hint text-xs text-muted mt-1">
                    Sandbox testing hint: In demonstration mode, you can also use <code>IDG-TEST-VERIFIED</code>.
                  </span>
                </div>
              </div>

              <div className="modal-footer">
                <Button variant="outline" size="sm" type="button" onClick={() => setShowVerifyModal(false)}>
                  Cancel
                </Button>
                <Button variant="primary" size="sm" type="submit" loading={isSubmittingVerify}>
                  Confirm & Unlock Scans
                </Button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* MODAL 3: Submit Impersonation Report */}
      {showImpersonationModal && (
        <div className="modal-backdrop">
          <div className="modal-content-card">
            <div className="modal-header">
              <h3 className="modal-title">Report Impersonation Incident</h3>
              <button className="modal-close-btn" onClick={() => setShowImpersonationModal(false)}>
                <X size={18} />
              </button>
            </div>
            <form onSubmit={handleImpersonationSubmit}>
              <div className="modal-body">
                <div className="form-group mb-3">
                  <label className="form-label">Platform</label>
                  <select
                    className="form-control"
                    value={impPlatform}
                    onChange={(e) => setImpPlatform(e.target.value)}
                  >
                    <option value="LinkedIn">LinkedIn</option>
                    <option value="X (Twitter)">X (Twitter)</option>
                    <option value="Instagram">Instagram</option>
                    <option value="Domain Spoof">Phishing / Spoof Domain</option>
                    <option value="Telegram">Telegram</option>
                    <option value="Email Impersonation">Email CEO Fraud / BEC</option>
                    <option value="Other">Other Service</option>
                  </select>
                </div>

                <div className="form-group mb-3">
                  <label className="form-label">Impersonator URL or Handle</label>
                  <input
                    type="text"
                    className="form-control"
                    placeholder="https://linkedin.com/in/impersonator-profile"
                    value={impUrl}
                    onChange={(e) => setImpUrl(e.target.value)}
                    required
                  />
                </div>

                <div className="form-group mb-3">
                  <label className="form-label">Evidence & Observations</label>
                  <textarea
                    className="form-control"
                    rows={3}
                    placeholder="Describe how the profile impersonates your identity, fraudulent outreach messages, or suspicious domain WHOIS anomalies..."
                    value={impNotes}
                    onChange={(e) => setImpNotes(e.target.value)}
                    required
                  />
                </div>
              </div>

              <div className="modal-footer">
                <Button variant="outline" size="sm" type="button" onClick={() => setShowImpersonationModal(false)}>
                  Cancel
                </Button>
                <Button
                  variant="primary"
                  size="sm"
                  type="submit"
                  disabled={!impUrl.trim() || !impNotes.trim()}
                  loading={isSubmittingImp}
                >
                  Submit Incident Report
                </Button>
              </div>
            </form>
          </div>
        </div>
      )}
    </PageTransition>
  );
};

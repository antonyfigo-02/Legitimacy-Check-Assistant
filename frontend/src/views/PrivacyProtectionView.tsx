import React, { useState, useEffect, useCallback } from 'react';
import { Card, CardHeader, CardBody } from '../components/common/Card';
import { Badge } from '../components/common/Badge';
import {
  EyeOff,
  Shield,
  ShieldCheck,
  ShieldAlert,
  CheckCircle2,
  AlertTriangle,
  AlertCircle,
  RefreshCw,
  Download,
  FileText,
  ExternalLink,
  Filter,
  Search,
  Plus,
  Check,
  X,
  Clock,
  Send,
  Lock,
  UserCheck,
  Trash2,
  Edit3,
  Info
} from 'lucide-react';
import {
  PrivacyProfileData,
  DataBrokerRecord,
  PrivacyAssessmentData,
  PrivacyAssessmentFinding,
  PrivacyRemovalRequestRecord,
  PrivacyRightsRequestRecord,
  PrivacyConsentRecord,
  PrivacyOverviewData,
  SeverityLevel
} from '../types';
import * as api from '../services/api';
import PageTransition from '../components/common/PageTransition';

export const PrivacyProtectionView: React.FC = () => {
  // Navigation & Tabs
  const [activeTab, setActiveTab] = useState<'overview' | 'brokers' | 'rights' | 'consents' | 'profile'>('overview');
  
  // Data State
  const [overview, setOverview] = useState<PrivacyOverviewData | null>(null);
  const [profile, setProfile] = useState<PrivacyProfileData | null>(null);
  const [brokers, setBrokers] = useState<DataBrokerRecord[]>([]);
  const [assessment, setAssessment] = useState<PrivacyAssessmentData | null>(null);
  const [removals, setRemovals] = useState<PrivacyRemovalRequestRecord[]>([]);
  const [rightsRequests, setRightsRequests] = useState<PrivacyRightsRequestRecord[]>([]);
  const [consents, setConsents] = useState<PrivacyConsentRecord[]>([]);

  // Loading & Action State
  const [loading, setLoading] = useState<boolean>(true);
  const [actionLoading, setActionLoading] = useState<boolean>(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [successMsg, setSuccessMsg] = useState<string | null>(null);

  // Filters
  const [brokerJurisdiction, setBrokerJurisdiction] = useState<string>('all');
  const [brokerCategory, setBrokerCategory] = useState<string>('all');
  const [brokerVerification, setBrokerVerification] = useState<string>('all');
  const [brokerSearch, setBrokerSearch] = useState<string>('');
  const [removalStatusFilter, setRemovalStatusFilter] = useState<string>('all');

  // Modals
  const [showProfileModal, setShowProfileModal] = useState<boolean>(false);
  const [showRemovalNoticeModal, setShowRemovalNoticeModal] = useState<boolean>(false);
  const [selectedRemoval, setSelectedRemoval] = useState<PrivacyRemovalRequestRecord | null>(null);
  const [showRightsModal, setShowRightsModal] = useState<boolean>(false);
  const [showConsentModal, setShowConsentModal] = useState<boolean>(false);
  const [showWithdrawModal, setShowWithdrawModal] = useState<boolean>(false);
  const [selectedConsentId, setSelectedConsentId] = useState<number | null>(null);
  const [withdrawalNotes, setWithdrawalNotes] = useState<string>('');

  // Extended Rights Request Modal (GDPR Article 12(3))
  const [showExtendModal, setShowExtendModal] = useState<boolean>(false);
  const [selectedRightsForExtend, setSelectedRightsForExtend] = useState<PrivacyRightsRequestRecord | null>(null);
  const [extensionReason, setExtensionReason] = useState<string>('Complex search across distributed backup archives and multi-region records.');
  const [extensionNotificationDate, setExtensionNotificationDate] = useState<string>(new Date().toISOString().slice(0, 10));
  const [extensionNotificationMethod, setExtensionNotificationMethod] = useState<string>('manual_email');
  const [extensionDeliveryReference, setExtensionDeliveryReference] = useState<string>('');
  const [extensionRequestedMonths, setExtensionRequestedMonths] = useState<number>(2);

  // Consent Multi-Stage Modals
  const [showDispatchModal, setShowDispatchModal] = useState<boolean>(false);
  const [selectedConsentForDispatch, setSelectedConsentForDispatch] = useState<PrivacyConsentRecord | null>(null);
  const [dispatchMethod, setDispatchMethod] = useState<string>('email_notice');
  const [dispatchReference, setDispatchReference] = useState<string>('');
  const [dispatchNotes, setDispatchNotes] = useState<string>('');

  const [showConfirmModal, setShowConfirmModal] = useState<boolean>(false);
  const [selectedConsentForConfirm, setSelectedConsentForConfirm] = useState<PrivacyConsentRecord | null>(null);
  const [confirmAckReference, setConfirmAckReference] = useState<string>('');
  const [confirmNotes, setConfirmNotes] = useState<string>('');

  // Form State: Profile Modal
  const [profileFullName, setProfileFullName] = useState<string>('');
  const [profilePrimaryEmail, setProfilePrimaryEmail] = useState<string>('');
  const [profileAdditionalEmails, setProfileAdditionalEmails] = useState<string>('');
  const [profilePhoneNumbers, setProfilePhoneNumbers] = useState<string>('');
  const [profileUsernames, setProfileUsernames] = useState<string>('');
  const [profileSocials, setProfileSocials] = useState<string>('');
  const [profileWebsites, setProfileWebsites] = useState<string>('');
  const [profileAuthorizedDomains, setProfileAuthorizedDomains] = useState<string>('');
  const [profileConsent, setProfileConsent] = useState<boolean>(false);

  // Form State: Rights Request Modal
  const [rightsType, setRightsType] = useState<string>('access');
  const [rightsTargetOrg, setRightsTargetOrg] = useState<string>('');
  const [rightsJurisdiction, setRightsJurisdiction] = useState<string>('IN_DPDP');
  const [rightsJustification, setRightsJustification] = useState<string>('');

  // Form State: Consent Modal
  const [consentOrg, setConsentOrg] = useState<string>('');
  const [consentPurpose, setConsentPurpose] = useState<string>('');
  const [consentCategories, setConsentCategories] = useState<string[]>(['email_address', 'usage_analytics']);
  const [consentReminderDays, setConsentReminderDays] = useState<number>(180);

  // ----------------------------------------------------------------------------
  // Data Fetching
  // ----------------------------------------------------------------------------

  const loadAllData = useCallback(async () => {
    setLoading(true);
    setErrorMsg(null);
    try {
      const [ovRes, profRes, brkRes, remRes, rightRes, conRes] = await Promise.all([
        api.fetchPrivacyOverview(),
        api.fetchPrivacyProfile(),
        api.fetchDataBrokers(),
        api.fetchRemovalRequests(),
        api.fetchRightsRequests(),
        api.fetchPrivacyConsents()
      ]);

      if (ovRes.data) {
        setOverview(ovRes.data);
        if (ovRes.data.latest_assessment) {
          setAssessment(ovRes.data.latest_assessment);
        }
      }
      if (profRes.data) {
        setProfile(profRes.data);
        setProfileFullName(profRes.data.full_name || '');
        setProfilePrimaryEmail(profRes.data.primary_email || '');
        setProfileAdditionalEmails((profRes.data.additional_emails || []).join(', '));
        setProfilePhoneNumbers((profRes.data.phone_numbers || []).join(', '));
        setProfileUsernames((profRes.data.public_usernames || []).join(', '));
        setProfileSocials((profRes.data.social_profiles || []).join(', '));
        setProfileWebsites((profRes.data.personal_websites || []).join(', '));
        setProfileAuthorizedDomains((profRes.data.authorized_domains || []).join(', '));
        setProfileConsent(profRes.data.consent_given || false);
      }
      if (brkRes.data) setBrokers(brkRes.data);
      if (remRes.data) setRemovals(remRes.data);
      if (rightRes.data) setRightsRequests(rightRes.data);
      if (conRes.data) setConsents(conRes.data);
    } catch (err: unknown) {
      console.error('Failed to load privacy data:', err);
      setErrorMsg('Failed to initialize Privacy Protection dashboard.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadAllData();
  }, [loadAllData]);

  // ----------------------------------------------------------------------------
  // Actions: Profile
  // ----------------------------------------------------------------------------

  const handleSaveProfile = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!profileConsent) {
      setErrorMsg('Explicit authorization and consent is required to activate privacy monitoring.');
      return;
    }
    setActionLoading(true);
    setErrorMsg(null);
    try {
      const payload = {
        full_name: profileFullName.trim(),
        primary_email: profilePrimaryEmail.trim() || undefined,
        additional_emails: profileAdditionalEmails.split(',').map((s) => s.trim()).filter(Boolean),
        phone_numbers: profilePhoneNumbers.split(',').map((s) => s.trim()).filter(Boolean),
        public_usernames: profileUsernames.split(',').map((s) => s.trim()).filter(Boolean),
        social_profiles: profileSocials.split(',').map((s) => s.trim()).filter(Boolean),
        personal_websites: profileWebsites.split(',').map((s) => s.trim()).filter(Boolean),
        authorized_domains: profileAuthorizedDomains.split(',').map((s) => s.trim()).filter(Boolean),
        consent_given: true
      };

      const res = await api.savePrivacyProfile(payload);
      if (res.data) {
        setProfile(res.data);
        setShowProfileModal(false);
        setSuccessMsg('Personal privacy profile updated successfully.');
        await loadAllData();
      } else {
        setErrorMsg(res.error || 'Failed to save privacy profile.');
      }
    } catch {
      setErrorMsg('Network error while saving privacy profile.');
    } finally {
      setActionLoading(false);
    }
  };

  const handleDeleteProfile = async () => {
    if (!window.confirm('Are you sure you want to delete your personal privacy profile? Monitored asset history will be retired.')) {
      return;
    }
    setActionLoading(true);
    try {
      const res = await api.deletePrivacyProfile();
      if (!res.error) {
        setProfile(null);
        setSuccessMsg('Privacy profile deleted.');
        await loadAllData();
      } else {
        setErrorMsg(res.error);
      }
    } catch {
      setErrorMsg('Failed to delete privacy profile.');
    } finally {
      setActionLoading(false);
    }
  };

  // ----------------------------------------------------------------------------
  // Actions: Assessment
  // ----------------------------------------------------------------------------

  const handleRunAssessment = async () => {
    if (!profile) {
      setErrorMsg('Please configure your Personal Privacy Profile before running an assessment.');
      setShowProfileModal(true);
      return;
    }
    setActionLoading(true);
    setErrorMsg(null);
    try {
      const res = await api.runPrivacyAssessment();
      if (res.data) {
        setAssessment(res.data);
        setSuccessMsg('Privacy exposure assessment completed.');
        await loadAllData();
      } else {
        setErrorMsg(res.error || 'Assessment failed to run.');
      }
    } catch {
      setErrorMsg('Network error executing privacy assessment.');
    } finally {
      setActionLoading(false);
    }
  };

  // ----------------------------------------------------------------------------
  // Actions: Data Broker Opt-Outs
  // ----------------------------------------------------------------------------

  const handleCreateRemovalRequest = async (brokerId: number, reqType: string = 'opt_out') => {
    if (!profile) {
      setErrorMsg('Please configure your Personal Privacy Profile before preparing removal requests.');
      setShowProfileModal(true);
      return;
    }
    setActionLoading(true);
    setErrorMsg(null);
    try {
      const res = await api.generateRemovalRequest(brokerId, reqType);
      if (res.data) {
        setSelectedRemoval(res.data);
        setShowRemovalNoticeModal(true);
        setSuccessMsg('Personalized opt-out request generated. Please review and approve.');
        await loadAllData();
      } else {
        setErrorMsg(res.error || 'Failed to generate opt-out request.');
      }
    } catch {
      setErrorMsg('Network error creating removal request.');
    } finally {
      setActionLoading(false);
    }
  };

  const handleApproveRemoval = async (id: number) => {
    setActionLoading(true);
    try {
      const res = await api.approveRemovalRequest(id);
      if (res.data) {
        setSelectedRemoval(res.data);
        setSuccessMsg('Removal request approved and ready to submit.');
        await loadAllData();
      } else {
        setErrorMsg(res.error || 'Approval failed.');
      }
    } catch {
      setErrorMsg('Network error approving removal request.');
    } finally {
      setActionLoading(false);
    }
  };

  const handleSubmitRemoval = async (id: number) => {
    const confirmation = window.prompt(
      'Enter dispatch confirmation or ticket reference (optional):',
      'DISPATCHED-' + Date.now().toString().slice(-6)
    );
    setActionLoading(true);
    try {
      const res = await api.submitRemovalRequest(id, {
        confirmation_reference: confirmation || undefined,
        notes: 'Dispatched via verified privacy desk channel.'
      });
      if (res.data) {
        setSelectedRemoval(res.data);
        setSuccessMsg('Removal request status updated to Submitted. Follow-up reminder scheduled.');
        await loadAllData();
      } else {
        setErrorMsg(res.error || 'Submission update failed.');
      }
    } catch {
      setErrorMsg('Network error recording submission.');
    } finally {
      setActionLoading(false);
    }
  };

  // ----------------------------------------------------------------------------
  // Actions: Statutory Rights Requests
  // ----------------------------------------------------------------------------

  const handleCreateRightsRequest = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!rightsTargetOrg.trim()) {
      setErrorMsg('Target organisation name is required.');
      return;
    }
    setActionLoading(true);
    setErrorMsg(null);
    try {
      const res = await api.createRightsRequest({
        request_type: rightsType,
        target_organisation: rightsTargetOrg.trim(),
        target_jurisdiction: rightsJurisdiction,
        justification: rightsJustification.trim() || undefined
      });
      if (res.data) {
        setShowRightsModal(false);
        setRightsTargetOrg('');
        setRightsJustification('');
        setSuccessMsg('Statutory personal data rights notice generated.');
        await loadAllData();
      } else {
        setErrorMsg(res.error || 'Failed to create rights request.');
      }
    } catch {
      setErrorMsg('Network error generating rights notice.');
    } finally {
      setActionLoading(false);
    }
  };

  // ----------------------------------------------------------------------------
  // Actions: Consent Management
  // ----------------------------------------------------------------------------

  const handleRecordConsent = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!consentOrg.trim() || !consentPurpose.trim()) {
      setErrorMsg('Organisation name and processing purpose are required.');
      return;
    }
    setActionLoading(true);
    setErrorMsg(null);
    try {
      const res = await api.recordPrivacyConsent({
        organisation_name: consentOrg.trim(),
        purpose_description: consentPurpose.trim(),
        data_categories: consentCategories,
        review_reminder_days: consentReminderDays
      });
      if (res.data) {
        setShowConsentModal(false);
        setConsentOrg('');
        setConsentPurpose('');
        setSuccessMsg('Consent authorization logged for lifecycle tracking.');
        await loadAllData();
      } else {
        setErrorMsg(res.error || 'Failed to record consent.');
      }
    } catch {
      setErrorMsg('Network error recording consent.');
    } finally {
      setActionLoading(false);
    }
  };

  const handleWithdrawConsent = async () => {
    if (!selectedConsentId) return;
    setActionLoading(true);
    try {
      const res = await api.withdrawPrivacyConsent(selectedConsentId, withdrawalNotes);
      if (res.data) {
        setShowWithdrawModal(false);
        setSelectedConsentId(null);
        setWithdrawalNotes('');
        setSuccessMsg('Consent withdrawal intent recorded in IDGuard (Stage 1 logged).');
        await loadAllData();
      } else {
        setErrorMsg(res.error || 'Failed to record consent withdrawal.');
      }
    } catch {
      setErrorMsg('Network error recording consent withdrawal.');
    } finally {
      setActionLoading(false);
    }
  };

  const handleDispatchConsent = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedConsentForDispatch) return;
    setActionLoading(true);
    try {
      const res = await api.dispatchPrivacyConsent(selectedConsentForDispatch.id, {
        dispatch_method: dispatchMethod,
        dispatch_reference: dispatchReference.trim() || undefined,
        notes: dispatchNotes.trim() || undefined
      });
      if (res.data) {
        setShowDispatchModal(false);
        setSelectedConsentForDispatch(null);
        setDispatchReference('');
        setDispatchNotes('');
        setSuccessMsg('Withdrawal notice marked as dispatched to external organisation (Stage 2).');
        await loadAllData();
      } else {
        setErrorMsg(res.error || 'Failed to dispatch consent notice.');
      }
    } catch {
      setErrorMsg('Network error dispatching consent notice.');
    } finally {
      setActionLoading(false);
    }
  };

  const handleConfirmExternalConsent = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedConsentForConfirm || !confirmAckReference.trim()) return;
    setActionLoading(true);
    try {
      const res = await api.confirmExternalConsentRevocation(selectedConsentForConfirm.id, {
        acknowledgment_reference: confirmAckReference.trim(),
        notes: confirmNotes.trim() || undefined
      });
      if (res.data) {
        setShowConfirmModal(false);
        setSelectedConsentForConfirm(null);
        setConfirmAckReference('');
        setConfirmNotes('');
        setSuccessMsg('External confirmation of consent revocation recorded (Stage 3 complete).');
        await loadAllData();
      } else {
        setErrorMsg(res.error || 'Failed to confirm external revocation.');
      }
    } catch {
      setErrorMsg('Network error confirming external revocation.');
    } finally {
      setActionLoading(false);
    }
  };

  const handleExtendRightsRequest = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedRightsForExtend || !extensionReason.trim()) return;
    setActionLoading(true);
    try {
      const res = await api.extendRightsRequest(selectedRightsForExtend.id, extensionReason.trim(), {
        notification_date: extensionNotificationDate || undefined,
        notification_method: extensionNotificationMethod,
        delivery_reference: extensionDeliveryReference.trim() || undefined,
        requested_months: extensionRequestedMonths
      });
      if (res.data) {
        setShowExtendModal(false);
        setSelectedRightsForExtend(null);
        setExtensionReason('Complex search across distributed backup archives and multi-region records.');
        setExtensionDeliveryReference('');
        setSuccessMsg('Statutory extension applied under GDPR Article 12(3).');
        await loadAllData();
      } else {
        setErrorMsg(res.error || 'Failed to extend rights request.');
      }
    } catch {
      setErrorMsg('Network error extending rights request.');
    } finally {
      setActionLoading(false);
    }
  };

  // ----------------------------------------------------------------------------
  // Actions: Export Dossier
  // ----------------------------------------------------------------------------

  const handleDownloadDossier = async () => {
    setActionLoading(true);
    try {
      const ok = await api.downloadPrivacyExport('txt');
      if (ok) {
        setSuccessMsg('Privacy Audit Dossier exported successfully.');
      } else {
        setErrorMsg('Failed to download privacy dossier.');
      }
    } catch {
      setErrorMsg('Network error downloading dossier.');
    } finally {
      setActionLoading(false);
    }
  };

  // ----------------------------------------------------------------------------
  // Filtered Lists
  // ----------------------------------------------------------------------------

  const filteredBrokers = brokers.filter((b) => {
    const matchesJurisdiction =
      brokerJurisdiction === 'all' ||
      (brokerJurisdiction === 'india' && b.jurisdiction === 'IN_DPDP') ||
      (brokerJurisdiction === 'us' && b.jurisdiction === 'US_CCPA') ||
      (brokerJurisdiction === 'eu' && b.jurisdiction === 'EU_GDPR') ||
      (brokerJurisdiction === 'global' && b.jurisdiction === 'GLOBAL');

    const matchesCategory =
      brokerCategory === 'all' || b.provider_category === brokerCategory;

    const matchesVerification =
      brokerVerification === 'all' || b.source_verification_status === brokerVerification;

    const matchesSearch =
      !brokerSearch ||
      b.name.toLowerCase().includes(brokerSearch.toLowerCase()) ||
      b.broker_code.toLowerCase().includes(brokerSearch.toLowerCase()) ||
      (b.data_categories || []).some((c) => c.toLowerCase().includes(brokerSearch.toLowerCase()));

    return matchesJurisdiction && matchesCategory && matchesVerification && matchesSearch;
  });

  const filteredRemovals = removals.filter((r) => {
    if (removalStatusFilter === 'all') return true;
    return r.status === removalStatusFilter;
  });

  const mapSeverityToBadge = (sev: 'critical' | 'high' | 'medium' | 'low'): SeverityLevel => {
    if (sev === 'critical') return 'critical';
    if (sev === 'high') return 'warning';
    if (sev === 'medium') return 'info';
    return 'safe';
  };

  // Risk Score Styling Helper
  const getScoreBadge = (score: number, tier: string) => {
    let variant: SeverityLevel = 'safe';
    if (score >= 70 || tier === 'critical') variant = 'critical';
    else if (score >= 40 || tier === 'high') variant = 'warning';
    else if (score >= 20 || tier === 'medium') variant = 'info';

    return (
      <Badge variant={variant} size="md">
        {tier.toUpperCase()} RISK ({score}/100)
      </Badge>
    );
  };

  // ----------------------------------------------------------------------------
  // Render
  // ----------------------------------------------------------------------------

  return (
    <PageTransition className="module-page-container">
      {/* 1. Header Banner */}
      <div className="module-banner-header header-gradient-mint">
        <div className="module-meta-group">
          <Badge variant="safe" size="md">Module 08</Badge>
          <span className="module-workflow-tag">PREVENT & PROTECT</span>
          <span className="module-status-tag">DPDP Act 2023 & GDPR Ready</span>
        </div>
        <div className="banner-title-action-row">
          <div>
            <h1 className="page-heading">Personal Privacy Protection Centre</h1>
            <p className="page-subheading">
              Comprehensive digital footprint auditing, commercial data broker opt-out automation,
              statutory data rights requests, and third-party consent lifecycle management.
            </p>
            {loading && (
              <span className="text-xs text-muted mt-1 inline-flex items-center gap-1">
                <RefreshCw size={11} className="animate-spin" /> Synchronizing privacy registry...
              </span>
            )}
          </div>
          <div className="banner-action-buttons">
            <button
              className="btn btn-secondary btn-sm"
              onClick={handleDownloadDossier}
              disabled={actionLoading}
              title="Download full privacy audit dossier"
            >
              <Download size={14} className="mr-1" /> Export Dossier
            </button>
            <button
              className="btn btn-secondary btn-sm"
              onClick={() => setShowProfileModal(true)}
              disabled={actionLoading}
            >
              <UserCheck size={14} className="mr-1" />
              {profile ? 'Edit Profile' : 'Setup Profile'}
            </button>
            <button
              className="btn btn-primary btn-sm"
              onClick={handleRunAssessment}
              disabled={actionLoading}
            >
              <RefreshCw size={14} className={`mr-1 ${actionLoading ? 'animate-spin' : ''}`} />
              Run Assessment
            </button>
          </div>
        </div>

        {/* Legal & Zero-Secret Privacy Mandate Notice */}
        <div className="privacy-mandate-card">
          <div className="mandate-header">
            <Lock size={16} className="text-safe" />
            <span className="mandate-title">Zero-Credentials & Legitimate Process Policy</span>
          </div>
          <p className="mandate-text">
            IDGuard never collects or stores banking credentials, passwords, PINs, or OTPs. All monitored identifiers are
            securely masked. Data removal workflows enforce explicit user approval prior to dispatch and respect legal
            fiduciary verification protocols under the DPDP Act 2023, GDPR, and CCPA.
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

      {/* 2. Overview KPI Metric Strip */}
      <div className="privacy-metrics-strip">
        <div className="privacy-metric-card">
          <div className="metric-header-row">
            <span className="metric-label">Privacy Exposure Score</span>
            <Shield size={16} className="text-blue" />
          </div>
          <div className="metric-value-row">
            <span className="metric-huge-value">
              {assessment ? assessment.assessment_score : '--'}
            </span>
            <span className="metric-sublabel">/100</span>
          </div>
          <div className="mt-2">
            {assessment
              ? getScoreBadge(assessment.assessment_score, assessment.risk_tier)
              : <Badge variant="info" size="sm">AWAITING ASSESSMENT</Badge>}
          </div>
        </div>

        <div className="privacy-metric-card">
          <div className="metric-header-row">
            <span className="metric-label">Monitored Identifiers</span>
            <UserCheck size={16} className="text-teal" />
          </div>
          <div className="metric-value-row">
            <span className="metric-huge-value">
              {profile ? 1 + (profile.additional_emails?.length || 0) + (profile.phone_numbers?.length || 0) + (profile.public_usernames?.length || 0) : 0}
            </span>
            <span className="metric-sublabel">assets</span>
          </div>
          <p className="metric-caption">
            {profile ? `Masked: ${profile.masked_display?.primary_email || profile.primary_email}` : 'No profile configured'}
          </p>
        </div>

        <div className="privacy-metric-card">
          <div className="metric-header-row">
            <span className="metric-label">Active Broker Removals</span>
            <EyeOff size={16} className="text-purple" />
          </div>
          <div className="metric-value-row">
            <span className="metric-huge-value">{removals.length}</span>
            <span className="metric-sublabel">requests</span>
          </div>
          <p className="metric-caption">
            {removals.filter((r) => r.status === 'awaiting_approval').length} awaiting your approval
          </p>
        </div>

        <div className="privacy-metric-card">
          <div className="metric-header-row">
            <span className="metric-label">Tracked Consents</span>
            <CheckCircle2 size={16} className="text-safe" />
          </div>
          <div className="metric-value-row">
            <span className="metric-huge-value">
              {consents.filter((c) => c.status === 'active').length}
            </span>
            <span className="metric-sublabel">active</span>
          </div>
          <p className="metric-caption">
            {consents.length} total third-party authorizations
          </p>
        </div>
      </div>

      {/* 3. Navigation Tab Bar */}
      <div className="privacy-nav-tabs">
        <button
          className={`privacy-nav-tab ${activeTab === 'overview' ? 'active' : ''}`}
          onClick={() => setActiveTab('overview')}
        >
          <Shield size={16} className="mr-1" /> Exposure & Assessment
        </button>
        <button
          className={`privacy-nav-tab ${activeTab === 'brokers' ? 'active' : ''}`}
          onClick={() => setActiveTab('brokers')}
        >
          <EyeOff size={16} className="mr-1" /> Data Broker Catalogue & Opt-Outs ({brokers.length})
        </button>
        <button
          className={`privacy-nav-tab ${activeTab === 'rights' ? 'active' : ''}`}
          onClick={() => setActiveTab('rights')}
        >
          <FileText size={16} className="mr-1" /> Statutory Rights Centre ({rightsRequests.length})
        </button>
        <button
          className={`privacy-nav-tab ${activeTab === 'consents' ? 'active' : ''}`}
          onClick={() => setActiveTab('consents')}
        >
          <CheckCircle2 size={16} className="mr-1" /> Consent Manager ({consents.length})
        </button>
        <button
          className={`privacy-nav-tab ${activeTab === 'profile' ? 'active' : ''}`}
          onClick={() => setActiveTab('profile')}
        >
          <UserCheck size={16} className="mr-1" /> Personal Privacy Profile
        </button>
      </div>

      {/* =========================================================================
          TAB 1: Exposure Assessment & Findings
      ========================================================================= */}
      {activeTab === 'overview' && (
        <div className="privacy-tab-content">
          <div className="module-two-col-layout">
            {/* Left: Score Breakdown & Causal Factors */}
            <div className="col-controls">
              <Card>
                <CardHeader
                  icon={<Shield size={18} className="text-blue" />}
                  title="Multi-Source Privacy Assessment"
                  subtitle="Weighted exposure model across 4 distinct threat dimensions"
                />
                <CardBody>
                  {assessment ? (
                    <div>
                      <div className="category-scores-breakdown">
                        <div className="score-dimension-row">
                          <div className="dimension-label-group">
                            <span className="dimension-title">Breach Archive Exposure</span>
                            <span className="dimension-weight">Max 40% weight</span>
                          </div>
                          <div className="dimension-bar-track">
                            <div
                              className="dimension-bar-fill fill-critical"
                              style={{ width: `${(assessment.category_scores.breach_risk / 40) * 100}%` }}
                            />
                          </div>
                          <span className="dimension-val">{assessment.category_scores.breach_risk} pts</span>
                        </div>

                        <div className="score-dimension-row">
                          <div className="dimension-label-group">
                            <span className="dimension-title">Public Digital Footprint</span>
                            <span className="dimension-weight">Max 25% weight</span>
                          </div>
                          <div className="dimension-bar-track">
                            <div
                              className="dimension-bar-fill fill-warning"
                              style={{ width: `${(assessment.category_scores.footprint_risk / 25) * 100}%` }}
                            />
                          </div>
                          <span className="dimension-val">{assessment.category_scores.footprint_risk} pts</span>
                        </div>

                        <div className="score-dimension-row">
                          <div className="dimension-label-group">
                            <span className="dimension-title">Commercial Data Broker Presence</span>
                            <span className="dimension-weight">Max 25% weight</span>
                          </div>
                          <div className="dimension-bar-track">
                            <div
                              className="dimension-bar-fill fill-purple"
                              style={{ width: `${(assessment.category_scores.broker_exposure / 25) * 100}%` }}
                            />
                          </div>
                          <span className="dimension-val">{assessment.category_scores.broker_exposure} pts</span>
                        </div>

                        <div className="score-dimension-row">
                          <div className="dimension-label-group">
                            <span className="dimension-title">Unreviewed Consent Drift</span>
                            <span className="dimension-weight">Max 10% weight</span>
                          </div>
                          <div className="dimension-bar-track">
                            <div
                              className="dimension-bar-fill fill-blue"
                              style={{ width: `${(assessment.category_scores.consent_drift / 10) * 100}%` }}
                            />
                          </div>
                          <span className="dimension-val">{assessment.category_scores.consent_drift} pts</span>
                        </div>
                      </div>

                      {/* Causal Factors */}
                      <div className="mt-4">
                        <h4 className="section-mini-heading">Identified Causal Factors</h4>
                        {assessment.causal_factors?.length > 0 ? (
                          <div className="causal-factors-list">
                            {assessment.causal_factors.map((cf, idx) => (
                              <div key={idx} className="causal-factor-item">
                                <AlertTriangle size={14} className="text-warning mt-1" />
                                <div>
                                  <div className="causal-factor-title">{cf.factor}</div>
                                  <div className="causal-factor-sub">
                                    Impact: <strong>{cf.impact.toUpperCase()}</strong> (+{cf.weight} pts)
                                  </div>
                                </div>
                              </div>
                            ))}
                          </div>
                        ) : (
                          <p className="text-muted text-sm">No critical exposure factors identified.</p>
                        )}
                      </div>

                      {/* Recommended Actions */}
                      <div className="mt-4">
                        <h4 className="section-mini-heading">Actionable Mitigation Steps</h4>
                        <ul className="action-steps-list">
                          {assessment.recommended_actions?.map((act, idx) => (
                            <li key={idx} className="action-step-item">
                              <CheckCircle2 size={14} className="text-safe mr-2 flex-shrink-0" />
                              <span>{act}</span>
                            </li>
                          ))}
                        </ul>
                      </div>
                    </div>
                  ) : (
                    <div className="empty-state-panel">
                      <ShieldAlert size={36} className="text-muted mb-2" />
                      <p className="font-semibold">No Assessment Generated Yet</p>
                      <p className="text-sm text-muted mb-3">
                        Run your first comprehensive privacy audit to evaluate exposures across breach records and data brokers.
                      </p>
                      <button className="btn btn-primary btn-sm" onClick={handleRunAssessment} disabled={actionLoading}>
                        Run Exposure Assessment Now
                      </button>
                    </div>
                  )}
                </CardBody>
              </Card>
            </div>

            {/* Right: Sources Evaluated & Findings Ledger */}
            <div className="col-results">
              <Card>
                <CardHeader
                  icon={<FileText size={18} className="text-teal" />}
                  title="Evaluated Sources & Evidence Findings"
                  subtitle={`${assessment?.findings_count || 0} discrete exposure incidents logged`}
                />
                <CardBody>
                  {/* Evaluated Sources Strip */}
                  {assessment?.data_sources_evaluated && (
                    <div className="evaluated-sources-strip mb-4">
                      {assessment.data_sources_evaluated.map((ds, idx) => (
                        <div key={idx} className="source-eval-pill">
                          <span className="source-dot operational" />
                          <div className="source-meta">
                            <span className="source-name">{ds.source_name}</span>
                            <span className="source-caption">
                              {ds.records_examined} records • {ds.date_checked}
                            </span>
                          </div>
                        </div>
                      ))}
                    </div>
                  )}

                  {/* Findings Breakdown */}
                  {assessment && assessment.findings_breakdown?.length > 0 ? (
                    <div className="findings-scroll-stack">
                      {assessment.findings_breakdown.map((f: PrivacyAssessmentFinding, idx: number) => (
                        <div key={idx} className="finding-entry-card">
                          <div className="finding-header-row">
                            <span className="finding-title">{f.title}</span>
                            <Badge variant={mapSeverityToBadge(f.severity)} size="sm">
                              {f.severity.toUpperCase()} (+{f.risk_weight})
                            </Badge>
                          </div>
                          <p className="finding-summary">{f.summary}</p>
                          <div className="finding-footer-row">
                            <span className="finding-source">Source: {f.source}</span>
                            <span className="finding-status-tag">{f.verification_status.replace('_', ' ').toUpperCase()}</span>
                            {f.evidence_reference && (
                              <span className="finding-ref">Ref: {f.evidence_reference}</span>
                            )}
                          </div>
                        </div>
                      ))}
                    </div>
                  ) : (
                    <p className="text-muted text-sm text-center py-6">
                      No findings to display. Execute an assessment to populate evidence records.
                    </p>
                  )}
                </CardBody>
              </Card>
            </div>
          </div>
        </div>
      )}

      {/* =========================================================================
          TAB 2: Data Broker Catalogue & Opt-Out Requests
      ========================================================================= */}
      {activeTab === 'brokers' && (
        <div className="privacy-tab-content">
          {/* Top Filter Bar */}
          <div className="broker-catalogue-toolbar mb-4">
            <div className="search-box-wrap">
              <Search size={14} className="search-icon" />
              <input
                type="text"
                placeholder="Search providers (e.g. Justdial, IndiaMART, Acxiom, DROP)..."
                value={brokerSearch}
                onChange={(e) => setBrokerSearch(e.target.value)}
                className="input-search"
              />
            </div>
            <div className="filter-pill-group">
              <Filter size={14} className="text-muted mr-1" />
              <button
                className={`filter-pill ${brokerJurisdiction === 'all' ? 'active' : ''}`}
                onClick={() => setBrokerJurisdiction('all')}
              >
                All Jurisdictions ({brokers.length})
              </button>
              <button
                className={`filter-pill ${brokerJurisdiction === 'india' ? 'active' : ''}`}
                onClick={() => setBrokerJurisdiction('india')}
              >
                India / DPDP ({brokers.filter((b) => b.jurisdiction === 'IN_DPDP').length})
              </button>
              <button
                className={`filter-pill ${brokerJurisdiction === 'us' ? 'active' : ''}`}
                onClick={() => setBrokerJurisdiction('us')}
              >
                United States / CCPA ({brokers.filter((b) => b.jurisdiction === 'US_CCPA').length})
              </button>
              <button
                className={`filter-pill ${brokerJurisdiction === 'eu' ? 'active' : ''}`}
                onClick={() => setBrokerJurisdiction('eu')}
              >
                European Union / GDPR ({brokers.filter((b) => b.jurisdiction === 'EU_GDPR').length})
              </button>
            </div>
            <div className="flex items-center gap-2 mt-2 w-full text-xs">
              <span className="text-muted font-semibold">Classification:</span>
              <select
                className="form-select text-xs py-1 px-2 h-auto"
                value={brokerCategory}
                onChange={(e) => setBrokerCategory(e.target.value)}
              >
                <option value="all">All Provider Categories</option>
                <option value="commercial_data_broker">Commercial Data Brokers</option>
                <option value="business_directory">Business Directories</option>
                <option value="people_search_service">People-Search Services</option>
                <option value="government_deletion_platform">Government Deletion Platforms</option>
              </select>
              <span className="text-muted font-semibold ml-2">Verification:</span>
              <select
                className="form-select text-xs py-1 px-2 h-auto"
                value={brokerVerification}
                onChange={(e) => setBrokerVerification(e.target.value)}
              >
                <option value="all">All Statuses</option>
                <option value="verified">Source Verified</option>
                <option value="pending_source_review">Pending Source Review</option>
              </select>
            </div>
          </div>

          <div className="module-two-col-layout">
            {/* Left Column: Data Broker Directory */}
            <div className="col-controls">
              <Card>
                <CardHeader
                  icon={<EyeOff size={18} className="text-blue" />}
                  title="Audited Privacy Providers & Directories Catalogue"
                  subtitle={`${overview?.total_brokers_in_catalogue || filteredBrokers.length} classified registries, commercial data brokers, and government deletion platforms`}
                />
                <CardBody>
                  <div className="broker-cards-grid">
                    {filteredBrokers.map((b) => (
                      <div key={b.id} className="broker-item-box">
                        <div className="broker-title-row">
                          <div>
                            <span className="broker-name">{b.name}</span>
                            <span className="broker-country-tag">
                              {b.country_code} • {b.jurisdiction.replace('_', ' ')}
                            </span>
                          </div>
                          <Badge
                            variant={b.difficulty_rating === 'easy' ? 'safe' : b.difficulty_rating === 'moderate' ? 'info' : 'warning'}
                            size="sm"
                          >
                            {b.difficulty_rating.toUpperCase()}
                          </Badge>
                        </div>

                        {/* Category & Source Verification Badges */}
                        <div className="flex flex-wrap items-center gap-1.5 mt-2">
                          <span className="text-[10px] uppercase font-bold tracking-wider px-1.5 py-0.5 rounded bg-slate-100 text-slate-700 border border-slate-200">
                            {b.provider_category ? b.provider_category.replace(/_/g, ' ') : 'DATA BROKER'}
                          </span>
                          <span
                            className={`text-[10px] font-semibold px-1.5 py-0.5 rounded ${
                              b.source_verification_status === 'verified'
                                ? 'bg-emerald-50 text-emerald-700 border border-emerald-200'
                                : 'bg-amber-50 text-amber-700 border border-amber-200'
                            }`}
                          >
                            {b.source_verification_status === 'verified' ? 'Source Verified' : 'Pending Source Review'}
                          </span>
                          <span
                            className={`text-[10px] font-semibold px-1.5 py-0.5 rounded ${
                              b.opt_out_process_tested
                                ? 'bg-teal-50 text-teal-700 border border-teal-200'
                                : 'bg-slate-100 text-slate-600 border border-slate-200'
                            }`}
                          >
                            {b.opt_out_process_tested ? 'Opt-Out Tested: Yes' : 'Opt-Out: Pending Review'}
                          </span>
                          <span
                            className={`text-[10px] font-semibold px-1.5 py-0.5 rounded ${
                              b.has_live_api_integration
                                ? 'bg-emerald-50 text-emerald-700 border border-emerald-200'
                                : 'bg-slate-100 text-slate-600 border border-slate-200'
                            }`}
                          >
                            {b.has_live_api_integration ? 'Direct API: Active' : 'Direct API: No (Manual / Web)'}
                          </span>
                        </div>

                        {/* Special Legal Accuracy Notices */}
                        {b.broker_code === 'CA_CPPA_DROP' && (
                          <div className="text-[11px] text-cyan-800 bg-cyan-50 border border-cyan-200 rounded px-2 py-1 mt-2 font-mono">
                            State Government Deletion Registry (California Delete Act SB 362) — Not a private commercial broker. Direct API: No (Government Portal).
                          </div>
                        )}
                        {b.provider_category === 'business_directory' && (
                          <div className="text-[11px] text-amber-800 bg-amber-50 border border-amber-200 rounded px-2 py-1 mt-2">
                            Commercial B2B / Business Directory — Pending Source Review.
                          </div>
                        )}

                        {/* Evidentiary Audit Scope & Source */}
                        {(b.verification_date || b.official_source_url) && (
                          <div className="text-[10px] text-slate-400 flex items-center justify-between mt-2 pt-1 border-t border-slate-800">
                            <span>{b.verification_date ? `Audited: ${b.verification_date}` : 'Audit Evidence Logged'}</span>
                            {b.official_source_url && (
                              <a
                                href={b.official_source_url}
                                target="_blank"
                                rel="noreferrer"
                                className="text-cyan-400 hover:underline inline-flex items-center gap-0.5"
                                title="Official Source Registry Link"
                              >
                                Source Ref <ExternalLink size={10} />
                              </a>
                            )}
                          </div>
                        )}
                        {b.verification_notes && (
                          <p className="text-[10px] text-slate-400 italic mt-1 line-clamp-2" title={b.verification_notes}>
                            {b.verification_notes}
                          </p>
                        )}

                        <div className="broker-meta-tags mt-2">
                          {b.data_categories.slice(0, 3).map((cat, i) => (
                            <span key={i} className="mini-tag">
                              {cat.replace('_', ' ')}
                            </span>
                          ))}
                          {b.data_categories.length > 3 && (
                            <span className="mini-tag-more">+{b.data_categories.length - 3}</span>
                          )}
                        </div>

                        <div className="broker-details-row mt-2">
                          <span className="text-xs text-muted">
                            Avg Process: ~{b.average_processing_days} days
                          </span>
                          <div className="broker-link-icons">
                            {b.opt_out_url && (
                              <a
                                href={b.opt_out_url}
                                target="_blank"
                                rel="noreferrer"
                                className="external-link-btn"
                                title="Visit official opt-out page"
                              >
                                <ExternalLink size={12} />
                              </a>
                            )}
                          </div>
                        </div>

                        <div className="broker-action-footer mt-3">
                          <button
                            className="btn btn-primary btn-xs w-full"
                            onClick={() => handleCreateRemovalRequest(b.id, 'opt_out')}
                            disabled={actionLoading}
                          >
                            Prepare Opt-Out Demand
                          </button>
                        </div>
                      </div>
                    ))}
                  </div>
                </CardBody>
              </Card>
            </div>

            {/* Right Column: User Removal Requests Ledger & Approval Gate */}
            <div className="col-results">
              <Card>
                <CardHeader
                  icon={<FileText size={18} className="text-purple" />}
                  title="Data Broker Removal Ledger"
                  subtitle="Track approval status, legal notices, and verification follow-ups"
                />
                <CardBody>
                  {/* Status Filter */}
                  <div className="removal-filter-bar mb-3">
                    <span className="text-xs text-muted font-semibold">Filter:</span>
                    {['all', 'awaiting_approval', 'ready_to_submit', 'submitted', 'confirmed_removed'].map((st) => (
                      <button
                        key={st}
                        className={`mini-filter-btn ${removalStatusFilter === st ? 'active' : ''}`}
                        onClick={() => setRemovalStatusFilter(st)}
                      >
                        {st.replace('_', ' ')}
                      </button>
                    ))}
                  </div>

                  {filteredRemovals.length > 0 ? (
                    <div className="removals-list-stack">
                      {filteredRemovals.map((rem) => (
                        <div key={rem.id} className="removal-record-card">
                          <div className="removal-header">
                            <div>
                              <span className="removal-broker-title">{rem.broker_name}</span>
                              <span className="removal-ref-code">{rem.request_id}</span>
                            </div>
                            <Badge
                              variant={
                                rem.status === 'confirmed_removed'
                                  ? 'safe'
                                  : rem.status === 'awaiting_approval'
                                  ? 'warning'
                                  : rem.status === 'ready_to_submit'
                                  ? 'info'
                                  : 'safe'
                              }
                              size="sm"
                            >
                              {rem.status.replace('_', ' ').toUpperCase()}
                            </Badge>
                          </div>

                          <div className="removal-body-text">
                            <span>Jurisdiction: <strong>{rem.broker_jurisdiction}</strong></span>
                            <span>Method: <strong>{rem.submission_method}</strong></span>
                            {rem.follow_up_due_date && (
                              <span>Follow-up: <strong>{rem.follow_up_due_date}</strong></span>
                            )}
                          </div>

                          <div className="removal-actions-row mt-2">
                            <button
                              className="btn btn-secondary btn-xs"
                              onClick={() => {
                                setSelectedRemoval(rem);
                                setShowRemovalNoticeModal(true);
                              }}
                            >
                              View Legal Notice
                            </button>

                            {rem.status === 'awaiting_approval' && (
                              <button
                                className="btn btn-primary btn-xs"
                                onClick={() => handleApproveRemoval(rem.id)}
                                disabled={actionLoading}
                              >
                                <Check size={12} className="mr-1" /> Approve Request
                              </button>
                            )}

                            {rem.status === 'ready_to_submit' && (
                              <button
                                className="btn btn-safe btn-xs"
                                onClick={() => handleSubmitRemoval(rem.id)}
                                disabled={actionLoading}
                              >
                                <Send size={12} className="mr-1" /> Record Dispatched
                              </button>
                            )}
                          </div>
                        </div>
                      ))}
                    </div>
                  ) : (
                    <p className="text-muted text-sm text-center py-8">
                      No removal requests matching this filter. Select a broker from the catalogue to prepare a suppression request.
                    </p>
                  )}
                </CardBody>
              </Card>
            </div>
          </div>
        </div>
      )}

      {/* =========================================================================
          TAB 3: Statutory Rights Request Centre (DPDP, GDPR, CCPA)
      ========================================================================= */}
      {activeTab === 'rights' && (
        <div className="privacy-tab-content">
          <div className="module-two-col-layout">
            {/* Left: Generator Guidance & Action */}
            <div className="col-controls">
              <Card>
                <CardHeader
                  icon={<FileText size={18} className="text-blue" />}
                  title="Statutory Data Principal Rights Notice Generator"
                  subtitle="Enforce legal rights under DPDP Act 2023, GDPR, and CCPA"
                />
                <CardBody>
                  <p className="text-sm text-secondary mb-3">
                    Under statutory data protection frameworks, you hold legally enforceable rights to access,
                    correct, or demand the erasure of personal records held by any Data Fiduciary or Processor.
                  </p>

                  <div className="statutory-cards-stack mb-4">
                    <div className="statutory-explainer-item">
                      <div className="explainer-badge flex items-center justify-between">
                        <span>DPDP ACT, 2023 (INDIA)</span>
                        <span className="text-[10px] bg-amber-500/20 text-amber-300 px-1.5 py-0.5 rounded font-mono">
                          Scheduled May 13, 2027
                        </span>
                      </div>
                      <p className="explainer-desc">
                        <strong>§11 Right to Information:</strong> Advance preparation for personal data summaries.<br />
                        <strong>§12(1) Correction:</strong> Rectification of inaccurate or incomplete contact records.<br />
                        <strong>§12(3) Erasure:</strong> Advance notice demanding deletion once purpose fulfilled.<br />
                        <strong>Rule 14(3) Grievance:</strong> Reasonable response period not exceeding 90 days upon commencement (G.S.R. 843(E)).
                      </p>
                    </div>

                    <div className="statutory-explainer-item">
                      <div className="explainer-badge">GDPR (EU) & CCPA (CALIFORNIA)</div>
                      <p className="explainer-desc">
                        <strong>GDPR Art. 12(3) & 17:</strong> 1 Calendar Month deadline, extendable by up to 2 further months for complex requests.<br />
                        <strong>CCPA / CPRA §1798.130:</strong> 45 calendar days response window with verifiable consumer validation.
                      </p>
                    </div>
                  </div>

                  <button
                    className="btn btn-primary w-full"
                    onClick={() => setShowRightsModal(true)}
                    disabled={actionLoading}
                  >
                    <Plus size={16} className="mr-1" /> Create Statutory Rights Notice
                  </button>
                </CardBody>
              </Card>
            </div>

            {/* Right: Rights Requests History & Deadlines */}
            <div className="col-results">
              <Card>
                <CardHeader
                  icon={<Clock size={18} className="text-teal" />}
                  title="Active Statutory Inquiries & Response Windows"
                  subtitle="Track jurisdiction-specific statutory deadlines, GDPR 1-month rules, and advance DPDP preparation"
                />
                <CardBody>
                  {rightsRequests.length > 0 ? (
                    <div className="rights-records-stack">
                      {rightsRequests.map((req) => (
                        <div key={req.id} className="rights-record-card">
                          <div className="rights-header-row">
                            <div>
                              <span className="rights-org-title">{req.target_organisation}</span>
                              <span className="rights-ref">{req.request_id}</span>
                            </div>
                            <div className="flex items-center gap-2">
                              {req.is_extended && (
                                <Badge variant="warning" size="sm">EXTENDED (+2 MO)</Badge>
                              )}
                              <Badge
                                variant={
                                  req.status === 'fulfilled' || req.status === 'action_taken'
                                    ? 'safe'
                                    : req.status === 'rejected'
                                    ? 'critical'
                                    : req.status === 'extended'
                                    ? 'warning'
                                    : 'info'
                                }
                                size="sm"
                              >
                                {req.status.toUpperCase()}
                              </Badge>
                            </div>
                          </div>

                          {/* DPDP Phased Commencement Notice */}
                          {req.target_jurisdiction === 'IN_DPDP' && (
                            <div className="bg-amber-50 border border-amber-200 text-amber-900 text-xs px-2.5 py-1.5 rounded mt-2 flex items-start gap-2">
                              <Clock size={13} className="text-amber-600 flex-shrink-0 mt-0.5" />
                              <div>
                                <strong>Future DPDP Rights Preparation — Scheduled May 2027:</strong> Under Notification G.S.R. 843(E),
                                Sections 11, 12, 13 and Section 6 provisions commence May 13, 2027. No active statutory countdown is displayed prior to commencement.
                                Rule 14(3) applies strictly to a reasonable response period not exceeding 90 days under the applicable grievance redressal mechanism upon commencement.
                              </div>
                            </div>
                          )}

                          <div className="rights-meta-grid mt-2">
                            <div>
                              <span className="rights-label">Right Exercised</span>
                              <span className="rights-val">Right to {req.request_type.toUpperCase()}</span>
                            </div>
                            <div>
                              <span className="rights-label">Statutory Deadline</span>
                              <span className="rights-val font-semibold">
                                {req.target_jurisdiction === 'IN_DPDP' && !req.is_currently_enforceable ? (
                                  <span className="text-amber-700">None (Scheduled: May 13, 2027)</span>
                                ) : (
                                  req.is_extended ? req.extension_due_date : req.statutory_due_date || 'N/A'
                                )}
                              </span>
                            </div>
                            {req.operational_follow_up_date && (
                              <div className="col-span-2 sm:col-span-1">
                                <span className="rights-label">Operational Reminder</span>
                                <span className="rights-val text-blue-700 font-semibold">
                                  {req.operational_follow_up_date} (Internal Tracker)
                                </span>
                              </div>
                            )}
                            <div className="col-span-2">
                              <span className="rights-label">Legal Basis</span>
                              <span className="rights-val text-xs">{req.legal_basis}</span>
                            </div>
                          </div>

                          {req.is_extended && (
                            <div className="text-xs text-amber-900 bg-amber-50 border border-amber-200 rounded px-2.5 py-1 mt-2">
                              <strong>GDPR Art. 12(3) Extension Applied:</strong> {req.extension_reason} (Extended to: {req.extension_due_date})
                            </div>
                          )}

                          <div className="rights-notice-preview mt-2">
                            <pre className="notice-preview-text">{req.generated_notice.slice(0, 220)}...</pre>
                          </div>

                          {req.response_notes && (
                            <div className="rights-response-box mt-2">
                              <span className="text-xs font-semibold text-navy">Fiduciary Response Notes:</span>
                              <p className="text-xs text-secondary mt-1">{req.response_notes}</p>
                            </div>
                          )}

                          {/* GDPR Extension Action Button */}
                          {req.target_jurisdiction === 'EU_GDPR' && !req.is_extended && !['fulfilled', 'action_taken', 'rejected'].includes(req.status) && (
                            <div className="mt-3 flex justify-end">
                              <button
                                className="btn btn-secondary btn-xs"
                                onClick={() => {
                                  setSelectedRightsForExtend(req);
                                  setShowExtendModal(true);
                                }}
                              >
                                <Clock size={12} className="mr-1" /> Apply GDPR Extension (Art. 12(3))
                              </button>
                            </div>
                          )}
                        </div>
                      ))}
                    </div>
                  ) : (
                    <p className="text-muted text-sm text-center py-8">
                      No statutory data requests created yet. Use the generator to formulate formal notices under DPDP Act or GDPR.
                    </p>
                  )}
                </CardBody>
              </Card>
            </div>
          </div>
        </div>
      )}

      {/* =========================================================================
          TAB 4: Consent Management Centre
      ========================================================================= */}
      {activeTab === 'consents' && (
        <div className="privacy-tab-content">
          <div className="module-two-col-layout">
            {/* Left: Consent Overview & Policy */}
            <div className="col-controls">
              <Card>
                <CardHeader
                  icon={<CheckCircle2 size={18} className="text-blue" />}
                  title="Third-Party Consent & Authorization Registry"
                  subtitle="Track permissions granted to apps, platforms, and aggregators"
                />
                <CardBody>
                  <p className="text-sm text-secondary mb-3">
                    Under DPDP Act 2023 §6(4) and GDPR Art. 7(3), you possess an unconditional statutory right
                    to withdraw previously granted consent at any time, with the same ease with which it was given.
                  </p>

                  <div className="consent-policy-box mb-4">
                    <Info size={16} className="text-blue flex-shrink-0 mt-1" />
                    <p className="text-xs text-navy">
                      IDGuard automatically schedules 180-day review reminders for active authorizations to prevent
                      permission drift and persistent tracking.
                    </p>
                  </div>

                  <button
                    className="btn btn-primary w-full"
                    onClick={() => setShowConsentModal(true)}
                    disabled={actionLoading}
                  >
                    <Plus size={16} className="mr-1" /> Log New Third-Party Consent
                  </button>
                </CardBody>
              </Card>
            </div>

            {/* Right: Consent Ledger */}
            <div className="col-results">
              <Card>
                <CardHeader
                  icon={<ShieldCheck size={18} className="text-safe" />}
                  title="Third-Party Consent Permissions & Revocation Lifecycle"
                  subtitle={`${consents.filter((c) => c.status === 'active').length} active authorizations being tracked`}
                />
                <CardBody>
                  {/* Three-Stage Revocation Legal Safeguard Notice */}
                  <div className="bg-blue-950/40 border border-blue-500/30 text-blue-200 text-xs px-3 py-2 rounded mb-3 flex items-start gap-2">
                    <Info size={14} className="text-blue-400 flex-shrink-0 mt-0.5" />
                    <div>
                      <strong>Granular Consent Lifecycle & Verification Disclaimer:</strong> Entering an external reference records your action in IDGuard; it does not claim third-party verification without controller API integration.
                      External data processing cannot be claimed stopped until the notice is dispatched (Stage 2) and formally verified by the third-party organisation (Stage 3).
                    </div>
                  </div>

                  {consents.length > 0 ? (
                    <div className="consent-stack">
                      {consents.map((c) => (
                        <div key={c.id} className="consent-card-item">
                          <div className="consent-header">
                            <div>
                              <span className="consent-org">{c.organisation_name}</span>
                              <span className="consent-date">Granted: {c.granted_date || c.granted_at?.slice(0, 10)}</span>
                            </div>
                            <Badge
                              variant={
                                c.status === 'active' || c.status === 'external_ack_verified' || c.status === 'automated_provider_dispatch_completed'
                                  ? 'safe'
                                  : c.status === 'manual_dispatch_recorded' || c.status === 'request_dispatched'
                                  ? 'info'
                                  : 'warning'
                              }
                              size="sm"
                            >
                              {c.status === 'internal_withdrawal_intent_recorded' || c.status === 'internal_withdrawal_logged'
                                ? 'STAGE 1: INTENT RECORDED (USER-REPORTED)'
                                : c.status === 'manual_dispatch_recorded' || c.status === 'request_dispatched'
                                ? 'STAGE 2: DISPATCH RECORDED (USER-REPORTED)'
                                : c.status === 'automated_provider_dispatch_completed'
                                ? 'STAGE 2: AUTOMATED DISPATCH COMPLETED'
                                : c.status === 'external_ack_manually_recorded' || c.status === 'external_confirmed_withdrawn'
                                ? 'STAGE 3: EXT ACK RECORDED (UNVERIFIED)'
                                : c.status === 'external_ack_verified'
                                ? 'STAGE 3: REVOCATION VERIFIED'
                                : c.status.toUpperCase()}
                            </Badge>
                          </div>

                          <p className="consent-purpose mt-1">{c.purpose || c.purpose_description}</p>

                          <div className="consent-tags-row mt-2">
                            {c.data_categories?.map((cat, i) => (
                              <span key={i} className="mini-tag">
                                {cat.replace('_', ' ')}
                              </span>
                            ))}
                          </div>

                          {/* Stage Progress Messages */}
                          {(c.status === 'internal_withdrawal_intent_recorded' || c.status === 'internal_withdrawal_logged') && (
                            <div className="text-xs text-amber-900 bg-amber-50 border border-amber-200 rounded px-2 py-1 mt-2">
                              <strong>Stage 1 Intent Recorded:</strong> Withdrawal intent recorded in IDGuard on {c.withdrawal_requested_at?.slice(0, 10) || 'today'}. Formal notice not yet dispatched.
                            </div>
                          )}
                          {(c.status === 'manual_dispatch_recorded' || c.status === 'request_dispatched') && (
                            <div className="text-xs text-blue-900 bg-blue-50 border border-blue-200 rounded px-2 py-1 mt-2">
                              <strong>Stage 2 Manual Notice Recorded:</strong> Notice sent via {c.withdrawal_method || 'notice'} (Ref: {c.dispatch_reference || 'N/A'}). Awaiting fiduciary response.
                            </div>
                          )}
                          {c.status === 'automated_provider_dispatch_completed' && (
                            <div className="text-xs text-emerald-900 bg-emerald-50 border border-emerald-200 rounded px-2 py-1 mt-2">
                              <strong>Stage 2 Automated Dispatch:</strong> Notice transmitted directly to provider API endpoint.
                            </div>
                          )}
                          {(c.status === 'external_ack_manually_recorded' || c.status === 'external_confirmed_withdrawn') && (
                            <div className="text-xs text-amber-900 bg-amber-50 border border-amber-200 rounded px-2 py-1 mt-2">
                              <strong>Stage 3 Unverified User Record:</strong> User recorded acknowledgment ref {c.external_acknowledgment_reference || 'CONFIRMED'}. Third-party cessation is unverified without active API integration.
                            </div>
                          )}
                          {c.status === 'external_ack_verified' && (
                            <div className="text-xs text-emerald-900 bg-emerald-50 border border-emerald-200 rounded px-2 py-1 mt-2">
                              <strong>Stage 3 Verified Revocation:</strong> Formally confirmed through active provider integration.
                            </div>
                          )}

                          <div className="consent-footer-row mt-3">
                            <span className="text-xs text-muted">
                              Next Review: {c.next_reminder_date || c.next_review_date || 'None'}
                            </span>
                            <div className="flex items-center gap-2">
                              {c.status === 'active' && (
                                <button
                                  className="btn btn-warning btn-xs"
                                  onClick={() => {
                                    setSelectedConsentId(c.id);
                                    setShowWithdrawModal(true);
                                  }}
                                  disabled={actionLoading}
                                >
                                  Log Intent to Withdraw (Stage 1)
                                </button>
                              )}
                              {(c.status === 'internal_withdrawal_intent_recorded' || c.status === 'internal_withdrawal_logged') && (
                                <button
                                  className="btn btn-primary btn-xs"
                                  onClick={() => {
                                    setSelectedConsentForDispatch(c);
                                    setShowDispatchModal(true);
                                  }}
                                  disabled={actionLoading}
                                >
                                  <Send size={12} className="mr-1" /> Mark Dispatched (Stage 2)
                                </button>
                              )}
                              {(c.status === 'manual_dispatch_recorded' || c.status === 'request_dispatched' || c.status === 'automated_provider_dispatch_completed') && (
                                <button
                                  className="btn btn-safe btn-xs"
                                  onClick={() => {
                                    setSelectedConsentForConfirm(c);
                                    setShowConfirmModal(true);
                                  }}
                                  disabled={actionLoading}
                                >
                                  <CheckCircle2 size={12} className="mr-1" /> Confirm Ack (Stage 3)
                                </button>
                              )}
                            </div>
                          </div>
                        </div>
                      ))}
                    </div>
                  ) : (
                    <p className="text-muted text-sm text-center py-8">
                      No consents registered yet. Log third-party authorizations to monitor review cadence.
                    </p>
                  )}
                </CardBody>
              </Card>
            </div>
          </div>
        </div>
      )}

      {/* =========================================================================
          TAB 5: Personal Privacy Profile & Settings
      ========================================================================= */}
      {activeTab === 'profile' && (
        <div className="privacy-tab-content">
          <Card>
            <CardHeader
              icon={<UserCheck size={18} className="text-blue" />}
              title="Personal Privacy Profile Configuration"
              subtitle="Identifiers monitored across commercial registries and breach feeds"
            />
            <CardBody>
              {profile ? (
                <div className="profile-details-display">
                  <div className="profile-meta-grid">
                    <div className="profile-meta-cell">
                      <span className="meta-label">Primary Monitored Email</span>
                      <span className="meta-val font-mono">{profile.masked_display?.primary_email || profile.primary_email}</span>
                    </div>

                    <div className="profile-meta-cell">
                      <span className="meta-label">Full Name</span>
                      <span className="meta-val">{profile.full_name || 'Not Disclosed'}</span>
                    </div>

                    <div className="profile-meta-cell">
                      <span className="meta-label">Secondary Email Addresses</span>
                      <span className="meta-val font-mono">
                        {profile.masked_display?.additional_emails?.length > 0
                          ? profile.masked_display.additional_emails.join(', ')
                          : 'None registered'}
                      </span>
                    </div>

                    <div className="profile-meta-cell">
                      <span className="meta-label">Monitored Phone Numbers</span>
                      <span className="meta-val font-mono">
                        {profile.masked_display?.phone_numbers?.length > 0
                          ? profile.masked_display.phone_numbers.join(', ')
                          : 'None registered'}
                      </span>
                    </div>

                    <div className="profile-meta-cell">
                      <span className="meta-label">Public Usernames & Handles</span>
                      <span className="meta-val font-mono">
                        {profile.masked_display?.public_usernames?.length > 0
                          ? profile.masked_display.public_usernames.join(', ')
                          : 'None registered'}
                      </span>
                    </div>

                    <div className="profile-meta-cell">
                      <span className="meta-label">Social Profile URLs</span>
                      <span className="meta-val">
                        {profile.social_profiles?.length > 0
                          ? profile.social_profiles.join(', ')
                          : 'None registered'}
                      </span>
                    </div>

                    <div className="profile-meta-cell">
                      <span className="meta-label">Authorized Organisation Domains</span>
                      <span className="meta-val font-mono">
                        {profile.authorized_domains?.length > 0
                          ? profile.authorized_domains.join(', ')
                          : 'None registered'}
                      </span>
                    </div>

                    <div className="profile-meta-cell">
                      <span className="meta-label">Consent & Authorization Status</span>
                      <span className="meta-val text-safe font-semibold">
                        Authorized ({profile.consent_timestamp?.slice(0, 10)})
                      </span>
                    </div>
                  </div>

                  <div className="profile-actions-bar mt-4">
                    <button
                      className="btn btn-secondary btn-sm"
                      onClick={() => setShowProfileModal(true)}
                      disabled={actionLoading}
                    >
                      <Edit3 size={14} className="mr-1" /> Edit Profile Details
                    </button>
                    <button
                      className="btn btn-critical btn-sm ml-auto"
                      onClick={handleDeleteProfile}
                      disabled={actionLoading}
                    >
                      <Trash2 size={14} className="mr-1" /> Retire Profile
                    </button>
                  </div>
                </div>
              ) : (
                <div className="empty-profile-box text-center py-8">
                  <UserCheck size={36} className="text-muted mx-auto mb-2" />
                  <p className="font-semibold text-navy">No Privacy Profile Configured</p>
                  <p className="text-sm text-secondary mb-4 max-w-md mx-auto">
                    Setup your personal privacy profile to begin tracking identity exposures and generating legally grounded data broker opt-out notices.
                  </p>
                  <button
                    className="btn btn-primary"
                    onClick={() => setShowProfileModal(true)}
                    disabled={actionLoading}
                  >
                    Setup Privacy Profile
                  </button>
                </div>
              )}
            </CardBody>
          </Card>
        </div>
      )}

      {/* =========================================================================
          MODAL 1: Personal Privacy Profile Editor
      ========================================================================= */}
      {showProfileModal && (
        <div className="privacy-modal-overlay">
          <div className="privacy-modal-content">
            <div className="modal-header">
              <h3 className="modal-title">Personal Privacy Profile Setup</h3>
              <button className="btn-icon-subtle" onClick={() => setShowProfileModal(false)}>
                <X size={16} />
              </button>
            </div>
            <form onSubmit={handleSaveProfile}>
              <div className="modal-body-scroll">
                <div className="form-group mb-3">
                  <label className="form-label">Full Name (Legal Name for Notices)</label>
                  <input
                    type="text"
                    className="form-input"
                    placeholder="e.g. Alex Morgan"
                    value={profileFullName}
                    onChange={(e) => setProfileFullName(e.target.value)}
                  />
                </div>

                <div className="form-group mb-3">
                  <label className="form-label">Primary Monitored Email Address</label>
                  <input
                    type="email"
                    className="form-input"
                    placeholder="e.g. alex.morgan@example.com"
                    value={profilePrimaryEmail}
                    onChange={(e) => setProfilePrimaryEmail(e.target.value)}
                  />
                  <span className="text-xs text-muted">
                    Defaults to your login email if left blank.
                  </span>
                </div>

                <div className="form-group mb-3">
                  <label className="form-label">Additional Monitored Emails (comma separated)</label>
                  <input
                    type="text"
                    className="form-input"
                    placeholder="work@company.com, personal.alt@gmail.com"
                    value={profileAdditionalEmails}
                    onChange={(e) => setProfileAdditionalEmails(e.target.value)}
                  />
                </div>

                <div className="form-group mb-3">
                  <label className="form-label">Phone Numbers (comma separated)</label>
                  <input
                    type="text"
                    className="form-input"
                    placeholder="+91 98765 43210, +1 555-0199"
                    value={profilePhoneNumbers}
                    onChange={(e) => setProfilePhoneNumbers(e.target.value)}
                  />
                </div>

                <div className="form-group mb-3">
                  <label className="form-label">Public Usernames & Handles (comma separated)</label>
                  <input
                    type="text"
                    className="form-input"
                    placeholder="alexm_dev, amorgan99"
                    value={profileUsernames}
                    onChange={(e) => setProfileUsernames(e.target.value)}
                  />
                </div>

                <div className="form-group mb-3">
                  <label className="form-label">Social Profile URLs (comma separated)</label>
                  <input
                    type="text"
                    className="form-input"
                    placeholder="https://linkedin.com/in/alexm, https://github.com/alexm"
                    value={profileSocials}
                    onChange={(e) => setProfileSocials(e.target.value)}
                  />
                </div>

                <div className="form-group mb-3">
                  <label className="form-label">Authorized Organisation Domains (comma separated)</label>
                  <input
                    type="text"
                    className="form-input"
                    placeholder="mybrand.com, companycorp.in"
                    value={profileAuthorizedDomains}
                    onChange={(e) => setProfileAuthorizedDomains(e.target.value)}
                  />
                </div>

                <div className="consent-checkbox-wrap p-3 border rounded bg-slate-50 mt-3">
                  <label className="flex items-start gap-2 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={profileConsent}
                      onChange={(e) => setProfileConsent(e.target.checked)}
                      className="mt-1"
                    />
                    <span className="text-xs text-navy">
                      <strong>Mandatory Privacy Consent Gate:</strong> I certify that I am the authorized owner of these
                      identifiers and authorize IDGuard to evaluate exposure risks and formulate opt-out demands on my behalf.
                      I understand no banking credentials or OTPs are ever requested.
                    </span>
                  </label>
                </div>
              </div>

              <div className="modal-footer">
                <button
                  type="button"
                  className="btn btn-secondary btn-sm"
                  onClick={() => setShowProfileModal(false)}
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  className="btn btn-primary btn-sm"
                  disabled={actionLoading || !profileConsent}
                >
                  Save Profile
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* =========================================================================
          MODAL 2: Data Broker Removal Notice Review & Approval
      ========================================================================= */}
      {showRemovalNoticeModal && selectedRemoval && (
        <div className="privacy-modal-overlay">
          <div className="privacy-modal-content modal-large">
            <div className="modal-header">
              <h3 className="modal-title">Data Broker Opt-Out Notice Review</h3>
              <button className="btn-icon-subtle" onClick={() => setShowRemovalNoticeModal(false)}>
                <X size={16} />
              </button>
            </div>
            <div className="modal-body-scroll">
              <div className="notice-meta-bar mb-3">
                <span>Broker: <strong>{selectedRemoval.broker_name}</strong></span>
                <span>Jurisdiction: <strong>{selectedRemoval.broker_jurisdiction}</strong></span>
                <span>
                  Status:{' '}
                  <Badge variant={selectedRemoval.status === 'confirmed_removed' ? 'safe' : 'warning'} size="sm">
                    {selectedRemoval.status.toUpperCase()}
                  </Badge>
                </span>
              </div>

              <div className="notice-text-container">
                <pre className="notice-full-text">{selectedRemoval.generated_template}</pre>
              </div>

              <div className="notice-gate-advisory mt-3 p-3 bg-amber-50 border border-amber-200 rounded text-xs text-amber-900">
                <strong>Statutory Approval Gate:</strong> By law, removal requests must be explicitly approved by the
                consumer prior to transmission to commercial registries.
              </div>
            </div>

            <div className="modal-footer">
              <button
                type="button"
                className="btn btn-secondary btn-sm"
                onClick={() => {
                  navigator.clipboard.writeText(selectedRemoval.generated_template);
                  setSuccessMsg('Notice text copied to clipboard.');
                }}
              >
                Copy Text
              </button>

              {selectedRemoval.status === 'awaiting_approval' && (
                <button
                  type="button"
                  className="btn btn-primary btn-sm"
                  onClick={() => handleApproveRemoval(selectedRemoval.id)}
                  disabled={actionLoading}
                >
                  <Check size={14} className="mr-1" /> Approve Request
                </button>
              )}

              {selectedRemoval.status === 'ready_to_submit' && (
                <button
                  type="button"
                  className="btn btn-safe btn-sm"
                  onClick={() => handleSubmitRemoval(selectedRemoval.id)}
                  disabled={actionLoading}
                >
                  <Send size={14} className="mr-1" /> Record Dispatched
                </button>
              )}

              <button
                type="button"
                className="btn btn-secondary btn-sm"
                onClick={() => setShowRemovalNoticeModal(false)}
              >
                Close
              </button>
            </div>
          </div>
        </div>
      )}

      {/* =========================================================================
          MODAL 3: Create Statutory Rights Request Notice
      ========================================================================= */}
      {showRightsModal && (
        <div className="privacy-modal-overlay">
          <div className="privacy-modal-content">
            <div className="modal-header">
              <h3 className="modal-title">Formulate Statutory Data Rights Notice</h3>
              <button className="btn-icon-subtle" onClick={() => setShowRightsModal(false)}>
                <X size={16} />
              </button>
            </div>
            <form onSubmit={handleCreateRightsRequest}>
              <div className="modal-body-scroll">
                <div className="form-group mb-3">
                  <label className="form-label">Legal Jurisdiction</label>
                  <select
                    className="form-select"
                    value={rightsJurisdiction}
                    onChange={(e) => setRightsJurisdiction(e.target.value)}
                  >
                    <option value="IN_DPDP">India — Digital Personal Data Protection Act, 2023</option>
                    <option value="EU_GDPR">European Union — General Data Protection Regulation (GDPR)</option>
                    <option value="US_CCPA">United States — California Consumer Privacy Act (CCPA/CPRA)</option>
                    <option value="GLOBAL">Global / Universal Privacy Rights Principles</option>
                  </select>
                </div>

                <div className="form-group mb-3">
                  <label className="form-label">Statutory Right Exercised</label>
                  <select
                    className="form-select"
                    value={rightsType}
                    onChange={(e) => setRightsType(e.target.value)}
                  >
                    <option value="access">Right to Access / Information (§11 / Art. 15)</option>
                    <option value="erasure">Right to Erasure / Deletion (§12(3) / Art. 17)</option>
                    <option value="correction">Right to Correction / Updating (§12(1) / Art. 16)</option>
                    <option value="grievance">Grievance Redressal Demand (§13 DPDP Act)</option>
                  </select>
                </div>

                <div className="form-group mb-3">
                  <label className="form-label">Target Organisation / Data Fiduciary</label>
                  <input
                    type="text"
                    className="form-input"
                    placeholder="e.g. Telecommunications Provider Ltd, E-Commerce Platform"
                    value={rightsTargetOrg}
                    onChange={(e) => setRightsTargetOrg(e.target.value)}
                    required
                  />
                </div>

                <div className="form-group mb-3">
                  <label className="form-label">Particulars & Justification (Optional)</label>
                  <textarea
                    className="form-textarea"
                    rows={3}
                    placeholder="Specify details, account numbers, or why data is no longer necessary..."
                    value={rightsJustification}
                    onChange={(e) => setRightsJustification(e.target.value)}
                  />
                </div>
              </div>

              <div className="modal-footer">
                <button
                  type="button"
                  className="btn btn-secondary btn-sm"
                  onClick={() => setShowRightsModal(false)}
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  className="btn btn-primary btn-sm"
                  disabled={actionLoading || !rightsTargetOrg.trim()}
                >
                  Generate Statutory Notice
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* =========================================================================
          MODAL 4: Log Third-Party Consent
      ========================================================================= */}
      {showConsentModal && (
        <div className="privacy-modal-overlay">
          <div className="privacy-modal-content">
            <div className="modal-header">
              <h3 className="modal-title">Record Third-Party Permission</h3>
              <button className="btn-icon-subtle" onClick={() => setShowConsentModal(false)}>
                <X size={16} />
              </button>
            </div>
            <form onSubmit={handleRecordConsent}>
              <div className="modal-body-scroll">
                <div className="form-group mb-3">
                  <label className="form-label">Organisation / App Name</label>
                  <input
                    type="text"
                    className="form-input"
                    placeholder="e.g. Cloud Sync App, Marketing Survey Desk"
                    value={consentOrg}
                    onChange={(e) => setConsentOrg(e.target.value)}
                    required
                  />
                </div>

                <div className="form-group mb-3">
                  <label className="form-label">Purpose of Processing</label>
                  <input
                    type="text"
                    className="form-input"
                    placeholder="e.g. Profile synchronization, Analytics"
                    value={consentPurpose}
                    onChange={(e) => setConsentPurpose(e.target.value)}
                    required
                  />
                </div>

                <div className="form-group mb-3">
                  <label className="form-label">Authorized Data Categories</label>
                  <div className="grid grid-cols-2 gap-2 mt-1">
                    {[
                      { key: 'email_address', label: 'Email Address' },
                      { key: 'phone_number', label: 'Phone Number' },
                      { key: 'usage_analytics', label: 'Usage Analytics' },
                      { key: 'location_data', label: 'Location Data' },
                      { key: 'contacts_list', label: 'Contacts List' },
                      { key: 'identity_profile', label: 'Identity Profile' }
                    ].map((item) => (
                      <label key={item.key} className="flex items-center gap-2 text-xs text-navy cursor-pointer">
                        <input
                          type="checkbox"
                          checked={consentCategories.includes(item.key)}
                          onChange={(e) => {
                            if (e.target.checked) {
                              setConsentCategories([...consentCategories, item.key]);
                            } else {
                              setConsentCategories(consentCategories.filter((c) => c !== item.key));
                            }
                          }}
                        />
                        {item.label}
                      </label>
                    ))}
                  </div>
                </div>

                <div className="form-group mb-3">
                  <label className="form-label">Review Reminder Cadence</label>
                  <select
                    className="form-select"
                    value={consentReminderDays}
                    onChange={(e) => setConsentReminderDays(Number(e.target.value))}
                  >
                    <option value={90}>Every 90 days (Strict)</option>
                    <option value={180}>Every 180 days (Recommended)</option>
                    <option value={365}>Annual (365 days)</option>
                  </select>
                </div>
              </div>

              <div className="modal-footer">
                <button
                  type="button"
                  className="btn btn-secondary btn-sm"
                  onClick={() => setShowConsentModal(false)}
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  className="btn btn-primary btn-sm"
                  disabled={actionLoading || !consentOrg.trim()}
                >
                  Save Consent
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* =========================================================================
          MODAL 5: Stage 1 - Log Intent to Withdraw Consent
      ========================================================================= */}
      {showWithdrawModal && (
        <div className="privacy-modal-overlay">
          <div className="privacy-modal-content">
            <div className="modal-header">
              <h3 className="modal-title">Stage 1: Log Intent to Withdraw Consent</h3>
              <button className="btn-icon-subtle" onClick={() => setShowWithdrawModal(false)}>
                <X size={16} />
              </button>
            </div>
            <div className="modal-body-scroll">
              <div className="bg-amber-50 border border-amber-200 text-amber-900 text-xs px-3 py-2 rounded mb-3">
                <strong>Important Legal Distinction:</strong> This records your withdrawal intent internally within IDGuard.
                It does NOT constitute proof that the external organisation has ceased data processing. You must dispatch
                formal notice and secure their confirmation to substantiate complete revocation.
              </div>
              <div className="form-group mb-3">
                <label className="form-label">Revocation Rationale & Notes</label>
                <textarea
                  className="form-textarea"
                  rows={3}
                  placeholder="e.g. Purpose fulfilled; no longer subscribed; account closing..."
                  value={withdrawalNotes}
                  onChange={(e) => setWithdrawalNotes(e.target.value)}
                />
              </div>
            </div>
            <div className="modal-footer">
              <button
                type="button"
                className="btn btn-secondary btn-sm"
                onClick={() => setShowWithdrawModal(false)}
              >
                Cancel
              </button>
              <button
                type="button"
                className="btn btn-warning btn-sm"
                onClick={handleWithdrawConsent}
                disabled={actionLoading}
              >
                Log Withdrawal Intent (Stage 1)
              </button>
            </div>
          </div>
        </div>
      )}

      {/* =========================================================================
          MODAL 6: Apply GDPR Article 12(3) Extension
      ========================================================================= */}
      {showExtendModal && selectedRightsForExtend && (
        <div className="privacy-modal-overlay">
          <div className="privacy-modal-content">
            <div className="modal-header">
              <h3 className="modal-title">Apply GDPR Article 12(3) Extension</h3>
              <button className="btn-icon-subtle" onClick={() => setShowExtendModal(false)}>
                <X size={16} />
              </button>
            </div>
            <form onSubmit={handleExtendRightsRequest}>
              <div className="modal-body-scroll">
                <div className="bg-blue-50 border border-blue-200 text-blue-900 text-xs px-3 py-2 rounded mb-3">
                  <strong>Statutory Basis (GDPR Art. 12(3)):</strong> The controller may extend the initial one-month
                  deadline by up to two further months where necessary, taking into account the complexity and number of
                  the requests. Notice of extension must be given to the data subject within one month of receipt.
                </div>
                <div className="bg-slate-50 border border-slate-200 text-slate-700 text-xs px-3 py-2 rounded mb-3 flex items-start gap-2">
                  <Info size={14} className="text-slate-500 flex-shrink-0 mt-0.5" />
                  <span>
                    <strong>User Evidentiary Record Notice:</strong> IDGuard records user-reported manual notifications.
                    Third-party controller acknowledgment is not verified without active API integration.
                  </span>
                </div>
                <div className="form-group mb-3">
                  <label className="form-label">Legally Justified Extension Reason *</label>
                  <textarea
                    className="form-textarea"
                    rows={3}
                    placeholder="Provide specific legal complexity or volume justification..."
                    value={extensionReason}
                    onChange={(e) => setExtensionReason(e.target.value)}
                    required
                  />
                  <span className="text-xs text-muted">
                    Valid grounds include high complexity or high volume of concurrent requests under GDPR Art. 12(3).
                  </span>
                </div>
                <div className="form-group mb-3">
                  <label className="form-label">Extension Duration (Calendar Months)</label>
                  <select
                    className="form-select"
                    value={extensionRequestedMonths}
                    onChange={(e) => setExtensionRequestedMonths(Number(e.target.value))}
                  >
                    <option value={1}>1 Additional Calendar Month</option>
                    <option value={2}>2 Additional Calendar Months (Maximum Statutory Limit)</option>
                  </select>
                </div>
                <div className="form-group mb-3">
                  <label className="form-label">Data Subject Notification Date *</label>
                  <input
                    type="date"
                    className="form-input"
                    value={extensionNotificationDate}
                    onChange={(e) => setExtensionNotificationDate(e.target.value)}
                    required
                  />
                  <span className="text-xs text-muted">
                    Must be within initial 1 calendar month of request. Notifications served after original due date are invalid under EU law.
                  </span>
                </div>
                <div className="form-group mb-3">
                  <label className="form-label">Notification Transmission Channel</label>
                  <select
                    className="form-select"
                    value={extensionNotificationMethod}
                    onChange={(e) => setExtensionNotificationMethod(e.target.value)}
                  >
                    <option value="manual_email">Direct Email to Data Subject</option>
                    <option value="portal_notice">Privacy Portal / Ticketing System Notice</option>
                    <option value="postal_letter">Registered Postal Dispatch</option>
                  </select>
                </div>
                <div className="form-group mb-3">
                  <label className="form-label">Delivery Reference / Tracking ID (Optional)</label>
                  <input
                    type="text"
                    className="form-input"
                    placeholder="e.g. EMAIL-SENT-20261103, TICKET-9921"
                    value={extensionDeliveryReference}
                    onChange={(e) => setExtensionDeliveryReference(e.target.value)}
                  />
                </div>
              </div>
              <div className="modal-footer">
                <button
                  type="button"
                  className="btn btn-secondary btn-sm"
                  onClick={() => setShowExtendModal(false)}
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  className="btn btn-primary btn-sm"
                  disabled={actionLoading || !extensionReason.trim() || !extensionNotificationDate}
                >
                  Apply GDPR Extension
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* =========================================================================
          MODAL 7: Stage 2 - Record Notice Dispatched
      ========================================================================= */}
      {showDispatchModal && selectedConsentForDispatch && (
        <div className="privacy-modal-overlay">
          <div className="privacy-modal-content">
            <div className="modal-header">
              <h3 className="modal-title">Stage 2: Record Notice Dispatched to Fiduciary</h3>
              <button className="btn-icon-subtle" onClick={() => setShowDispatchModal(false)}>
                <X size={16} />
              </button>
            </div>
            <form onSubmit={handleDispatchConsent}>
              <div className="modal-body-scroll">
                <p className="text-xs text-secondary mb-3">
                  Record transmission of the formal withdrawal notice to <strong>{selectedConsentForDispatch.organisation_name}</strong>.
                </p>
                <div className="form-group mb-3">
                  <label className="form-label">Dispatch Method</label>
                  <select
                    className="form-select"
                    value={dispatchMethod}
                    onChange={(e) => setDispatchMethod(e.target.value)}
                  >
                    <option value="email_notice">Email to Data Protection Officer / Grievance Officer</option>
                    <option value="portal_submission">Vendor Privacy Preference Portal / Webform</option>
                    <option value="registered_post">Registered Post / Written Notice</option>
                  </select>
                </div>
                <div className="form-group mb-3">
                  <label className="form-label">Transmission / Dispatch Reference (Optional)</label>
                  <input
                    type="text"
                    className="form-input"
                    placeholder="e.g. Email Message ID, Portal Ticket #, Postal Tracking"
                    value={dispatchReference}
                    onChange={(e) => setDispatchReference(e.target.value)}
                  />
                </div>
                <div className="form-group mb-3">
                  <label className="form-label">Dispatch Notes</label>
                  <textarea
                    className="form-textarea"
                    rows={2}
                    placeholder="Additional context about the dispatch..."
                    value={dispatchNotes}
                    onChange={(e) => setDispatchNotes(e.target.value)}
                  />
                </div>
              </div>
              <div className="modal-footer">
                <button
                  type="button"
                  className="btn btn-secondary btn-sm"
                  onClick={() => setShowDispatchModal(false)}
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  className="btn btn-primary btn-sm"
                  disabled={actionLoading}
                >
                  Mark as Dispatched (Stage 2)
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* =========================================================================
          MODAL 8: Stage 3 - Confirm External Revocation
      ========================================================================= */}
      {showConfirmModal && selectedConsentForConfirm && (
        <div className="privacy-modal-overlay">
          <div className="privacy-modal-content">
            <div className="modal-header">
              <h3 className="modal-title">Stage 3: Confirm External Acknowledgment</h3>
              <button className="btn-icon-subtle" onClick={() => setShowConfirmModal(false)}>
                <X size={16} />
              </button>
            </div>
            <form onSubmit={handleConfirmExternalConsent}>
              <div className="modal-body-scroll">
                <div className="bg-emerald-950/40 border border-emerald-500/30 text-emerald-200 text-xs px-3 py-2 rounded mb-3">
                  <strong>Verification Prerequisite:</strong> Only proceed if <strong>{selectedConsentForConfirm.organisation_name}</strong> has
                  provided a receipt, ticket reference, or confirmation email substantiating that they have erased or suppressed your data.
                </div>
                <div className="form-group mb-3">
                  <label className="form-label">External Acknowledgment Reference *</label>
                  <input
                    type="text"
                    className="form-input"
                    placeholder="e.g. TICKET-99218, DPO-CONF-4412, EMAIL-ACK-20261103"
                    value={confirmAckReference}
                    onChange={(e) => setConfirmAckReference(e.target.value)}
                    required
                  />
                </div>
                <div className="form-group mb-3">
                  <label className="form-label">Confirmation Notes / Summary</label>
                  <textarea
                    className="form-textarea"
                    rows={2}
                    placeholder="e.g. DPO responded confirming account anonymization and removal from marketing queues."
                    value={confirmNotes}
                    onChange={(e) => setConfirmNotes(e.target.value)}
                  />
                </div>
              </div>
              <div className="modal-footer">
                <button
                  type="button"
                  className="btn btn-secondary btn-sm"
                  onClick={() => setShowConfirmModal(false)}
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  className="btn btn-safe btn-sm"
                  disabled={actionLoading || !confirmAckReference.trim()}
                >
                  Confirm Revocation (Stage 3)
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </PageTransition>
  );
};

import PageTransition from '../components/common/PageTransition';
import WorkflowStepper from '../components/common/WorkflowStepper';
import InteractiveCard from '../components/common/InteractiveCard';
import AnimatedMetric from '../components/common/AnimatedMetric';
import InteractiveAction from '../components/common/InteractiveAction';
import StatusMark from '../components/StatusMark';
import React, { useState, useEffect, useCallback } from 'react';
import { Card, CardHeader, CardBody } from '../components/common/Card';
import { Badge } from '../components/common/Badge';
import { Button } from '../components/common/Button';
import {
  BellRing,
  Archive,
  ShieldAlert,
  FileText,
  Clock,
  Hash,
  Download,
  CheckCircle2,
  AlertTriangle,
  RefreshCw,
  Search,
  Filter,
  Plus,
  FileCheck2,
  FolderLock,
  Layers,
  ArrowRight,
  Eye,
  Trash2
} from 'lucide-react';
import {
  ThreatAlert,
  IncidentRecord,
  EvidenceVaultItem,
  SecurityReportItem,
  IncidentCategory,
  IncidentLifecycleStatus
} from '../types';
import {
  fetchAlerts,
  fetchAlertMetrics,
  acknowledgeAlert,
  investigateAlert,
  resolveAlert,
  markFalsePositiveAlert,
  syncModuleAlerts,
  fetchIncidents,
  fetchIncidentDetail,
  createIncident,
  openIncidentFromAlert,
  updateIncidentStatus,
  linkAlertToIncident,
  removeAlertFromIncident,
  addIncidentNote,
  fetchEvidenceList,
  syncModuleEvidence,
  verifyEvidenceIntegrity,
  deleteEvidenceItem,
  fetchReportsList,
  generateSecurityReport
} from '../services/api';

const mapSeverityBadge = (sev?: string): 'critical' | 'warning' | 'info' | 'safe' | 'primary' | 'neutral' => {
  const s = sev?.toLowerCase();
  if (s === 'critical') return 'critical';
  if (s === 'high' || s === 'warning') return 'warning';
  if (s === 'medium' || s === 'info') return 'info';
  if (s === 'low' || s === 'safe') return 'safe';
  return 'neutral';
};

export interface IncidentEvidenceViewProps {
  initialTab?: 'overview' | 'alerts' | 'incidents' | 'evidence' | 'timeline' | 'reports';
}

export const IncidentEvidenceView: React.FC<IncidentEvidenceViewProps> = ({ initialTab = 'overview' }) => {
  const [activeTab, setActiveTab] = useState<'overview' | 'alerts' | 'incidents' | 'evidence' | 'timeline' | 'reports'>(initialTab);

  // Overview KPIs
  const [alertMetrics, setAlertMetrics] = useState<Record<string, number>>({});
  const [loadingMetrics, setLoadingMetrics] = useState<boolean>(false);

  // Alerts State
  const [alerts, setAlerts] = useState<ThreatAlert[]>([]);
  const [totalAlerts, setTotalAlerts] = useState<number>(0);
  const [alertSeverityFilter, setAlertSeverityFilter] = useState<string>('all');
  const [alertModuleFilter, setAlertModuleFilter] = useState<string>('all');
  const [alertStatusFilter, setAlertStatusFilter] = useState<string>('all');
  const [alertSearch, setAlertSearch] = useState<string>('');
  const [loadingAlerts, setLoadingAlerts] = useState<boolean>(false);
  const [syncingAlerts, setSyncingAlerts] = useState<boolean>(false);

  // Incidents State
  const [incidents, setIncidents] = useState<IncidentRecord[]>([]);
  const [totalIncidents, setTotalIncidents] = useState<number>(0);
  const [selectedIncident, setSelectedIncident] = useState<IncidentRecord | null>(null);
  const [incidentStatusFilter, setIncidentStatusFilter] = useState<string>('all');
  const [loadingIncidents, setLoadingIncidents] = useState<boolean>(false);
  const [isCreateIncidentOpen, setIsCreateIncidentOpen] = useState<boolean>(false);
  const [newIncidentTitle, setNewIncidentTitle] = useState<string>('');
  const [newIncidentCategory, setNewIncidentCategory] = useState<IncidentCategory>('multiple_related_security_events');
  const [newIncidentSeverity, setNewIncidentSeverity] = useState<string>('warning');
  const [newIncidentDesc, setNewIncidentDesc] = useState<string>('');

  // Investigation Note Modal
  const [isAddNoteOpen, setIsAddNoteOpen] = useState<boolean>(false);
  const [newNoteTitle, setNewNoteTitle] = useState<string>('Analyst Note');
  const [newNoteContent, setNewNoteContent] = useState<string>('');
  const [linkAlertIdInput, setLinkAlertIdInput] = useState<string>('');
  const [linkRelationshipType, setLinkRelationshipType] = useState<'directly_linked_association' | 'temporal_association'>('directly_linked_association');

  // Evidence State
  const [evidenceList, setEvidenceList] = useState<EvidenceVaultItem[]>([]);
  const [totalEvidence, setTotalEvidence] = useState<number>(0);
  const [evidenceModuleFilter, setEvidenceModuleFilter] = useState<string>('all');
  const [evidenceOriginFilter, setEvidenceOriginFilter] = useState<string>('all');
  const [loadingEvidence, setLoadingEvidence] = useState<boolean>(false);
  const [syncingEvidence, setSyncingEvidence] = useState<boolean>(false);
  const [selectedEvidencePayload, setSelectedEvidencePayload] = useState<EvidenceVaultItem | null>(null);
  const [verifyingEvidenceId, setVerifyingEvidenceId] = useState<string | null>(null);

  // Reports State
  const [reportsList, setReportsList] = useState<SecurityReportItem[]>([]);
  const [totalReports, setTotalReports] = useState<number>(0);
  const [loadingReports, setLoadingReports] = useState<boolean>(false);
  const [generatingReport, setGeneratingReport] = useState<boolean>(false);
  const [reportScope, setReportScope] = useState<'alert' | 'incident' | 'unified_assessment' | 'comprehensive_summary'>('comprehensive_summary');
  const [reportTargetId, setReportTargetId] = useState<string>('');
  const [reportFormat, setReportFormat] = useState<'pdf' | 'json' | 'csv'>('pdf');

  // Notification banners
  const [successBanner, setSuccessBanner] = useState<string | null>(null);
  const [errorBanner, setErrorBanner] = useState<string | null>(null);

  const showSuccess = (msg: string) => {
    setSuccessBanner(msg);
    setTimeout(() => setSuccessBanner(null), 5000);
  };

  const showError = (msg: string) => {
    setErrorBanner(msg);
    setTimeout(() => setErrorBanner(null), 6000);
  };

  // ---------------------------------------------------------------------------
  // Data Loaders
  // ---------------------------------------------------------------------------

  const loadAlertMetrics = useCallback(async () => {
    setLoadingMetrics(true);
    const res = await fetchAlertMetrics();
    if (res.data) setAlertMetrics(res.data);
    setLoadingMetrics(false);
  }, []);

  const loadAlerts = useCallback(async () => {
    setLoadingAlerts(true);
    const res = await fetchAlerts({
      severity: alertSeverityFilter,
      module: alertModuleFilter,
      status: alertStatusFilter,
      search: alertSearch,
      page: 1,
      page_size: 50
    });
    if (res.data) {
      setAlerts(res.data.alerts);
      setTotalAlerts(res.data.total);
    }
    setLoadingAlerts(false);
  }, [alertSeverityFilter, alertModuleFilter, alertStatusFilter, alertSearch]);

  const loadIncidents = useCallback(async () => {
    setLoadingIncidents(true);
    const res = await fetchIncidents({
      status: incidentStatusFilter,
      page: 1,
      page_size: 50
    });
    if (res.data) {
      setIncidents(res.data.incidents);
      setTotalIncidents(res.data.total);
      if (res.data.incidents.length > 0 && !selectedIncident) {
        // Fetch details of first incident
        const firstId = res.data.incidents[0].id;
        const det = await fetchIncidentDetail(firstId);
        if (det.data) setSelectedIncident(det.data);
      }
    }
    setLoadingIncidents(false);
  }, [incidentStatusFilter, selectedIncident]);

  const loadEvidence = useCallback(async () => {
    setLoadingEvidence(true);
    const res = await fetchEvidenceList({
      module: evidenceModuleFilter,
      origin: evidenceOriginFilter,
      page: 1,
      page_size: 50
    });
    if (res.data) {
      setEvidenceList(res.data.evidence);
      setTotalEvidence(res.data.total);
    }
    setLoadingEvidence(false);
  }, [evidenceModuleFilter, evidenceOriginFilter]);

  const loadReports = useCallback(async () => {
    setLoadingReports(true);
    const res = await fetchReportsList(1, 50);
    if (res.data) {
      setReportsList(res.data.reports);
      setTotalReports(res.data.total);
    }
    setLoadingReports(false);
  }, []);

  useEffect(() => {
    loadAlertMetrics();
    loadAlerts();
    loadIncidents();
    loadEvidence();
    loadReports();
  }, [loadAlertMetrics, loadAlerts, loadIncidents, loadEvidence, loadReports]);

  // ---------------------------------------------------------------------------
  // Action Handlers
  // ---------------------------------------------------------------------------

  const handleSyncAlerts = async () => {
    setSyncingAlerts(true);
    const res = await syncModuleAlerts();
    setSyncingAlerts(false);
    if (res.data) {
      showSuccess(`Synchronized ${res.data.newly_synced_count} new threat alerts from detection modules.`);
      loadAlerts();
      loadAlertMetrics();
    } else {
      showError(res.error || 'Failed to synchronize alerts.');
    }
  };

  const handleAcknowledge = async (id: number | string) => {
    const res = await acknowledgeAlert(id);
    if (res.data) {
      showSuccess('Alert marked as acknowledged.');
      loadAlerts();
      loadAlertMetrics();
    } else {
      showError(res.error || 'Failed to acknowledge alert.');
    }
  };

  const handleInvestigate = async (id: number | string) => {
    const res = await investigateAlert(id);
    if (res.data) {
      showSuccess('Alert moved to active investigation.');
      loadAlerts();
      loadAlertMetrics();
    } else {
      showError(res.error || 'Failed to update alert.');
    }
  };

  const handleResolve = async (id: number | string) => {
    const res = await resolveAlert(id);
    if (res.data) {
      showSuccess('Alert resolved.');
      loadAlerts();
      loadAlertMetrics();
    } else {
      showError(res.error || 'Failed to resolve alert.');
    }
  };

  const handleFalsePositive = async (id: number | string) => {
    const res = await markFalsePositiveAlert(id);
    if (res.data) {
      showSuccess('Alert marked as false positive.');
      loadAlerts();
      loadAlertMetrics();
    } else {
      showError(res.error || 'Failed to update alert.');
    }
  };

  const handleOpenIncidentFromAlert = async (alert: ThreatAlert) => {
    const res = await openIncidentFromAlert({
      alert_id: alert.id,
      title: `Investigation: ${alert.title}`
    });
    if (res.data) {
      showSuccess(`Promoted alert to incident case #${res.data.incident_number}.`);
      setSelectedIncident(res.data);
      setActiveTab('incidents');
      loadIncidents();
      loadAlerts();
    } else {
      showError(res.error || 'Failed to open incident from alert.');
    }
  };

  const handleCreateIncident = async () => {
    if (!newIncidentTitle.trim()) {
      showError('Incident title is required.');
      return;
    }
    const res = await createIncident({
      title: newIncidentTitle,
      category: newIncidentCategory,
      severity: newIncidentSeverity,
      description: newIncidentDesc
    });
    if (res.data) {
      showSuccess(`Created incident case #${res.data.incident_number}.`);
      setIsCreateIncidentOpen(false);
      setNewIncidentTitle('');
      setNewIncidentDesc('');
      setSelectedIncident(res.data);
      loadIncidents();
    } else {
      showError(res.error || 'Failed to create incident.');
    }
  };

  const handleSelectIncident = async (inc: IncidentRecord) => {
    const res = await fetchIncidentDetail(inc.id);
    if (res.data) setSelectedIncident(res.data);
    else setSelectedIncident(inc);
  };

  const handleUpdateIncidentStatus = async (status: IncidentLifecycleStatus) => {
    if (!selectedIncident) return;
    const res = await updateIncidentStatus(selectedIncident.id, status);
    if (res.data) {
      showSuccess(`Incident status updated to '${status.toUpperCase()}'.`);
      setSelectedIncident(res.data);
      loadIncidents();
    } else {
      showError(res.error || 'Failed to update incident status.');
    }
  };

  const handleAddNote = async () => {
    if (!selectedIncident || !newNoteContent.trim()) {
      showError('Note content cannot be empty.');
      return;
    }
    const res = await addIncidentNote(selectedIncident.id, newNoteTitle, newNoteContent);
    if (res.data) {
      showSuccess('Investigation note added to timeline.');
      setIsAddNoteOpen(false);
      setNewNoteTitle('Analyst Note');
      setNewNoteContent('');
      setSelectedIncident(res.data);
    } else {
      showError(res.error || 'Failed to add note.');
    }
  };

  const handleRemoveAlert = async (alertId: number | string) => {
    if (!selectedIncident) return;
    const res = await removeAlertFromIncident(selectedIncident.id, alertId, 'Removed by analyst');
    if (res.data) {
      showSuccess(`Alert #${alertId} removed from incident.`);
      const updated = await fetchIncidentDetail(selectedIncident.id);
      if (updated.data) setSelectedIncident(updated.data);
      loadIncidents();
    } else {
      showError(res.error || 'Failed to remove alert.');
    }
  };

  const handleLinkAlert = async () => {
    if (!selectedIncident || !linkAlertIdInput.trim()) return;
    const res = await linkAlertToIncident(selectedIncident.id, linkAlertIdInput.trim(), linkRelationshipType);
    if (res.data) {
      showSuccess(`Alert #${linkAlertIdInput} linked to incident.`);
      setLinkAlertIdInput('');
      const updated = await fetchIncidentDetail(selectedIncident.id);
      if (updated.data) setSelectedIncident(updated.data);
      loadIncidents();
    } else {
      showError(res.error || 'Failed to link alert.');
    }
  };

  const handleSyncEvidence = async () => {
    setSyncingEvidence(true);
    const res = await syncModuleEvidence();
    setSyncingEvidence(false);
    if (res.data) {
      showSuccess(`Synchronized ${res.data.captured_count} evidence records into the secure vault.`);
      loadEvidence();
    } else {
      showError(res.error || 'Failed to synchronize evidence.');
    }
  };

  const handleVerifyEvidence = async (evidenceId: string | number) => {
    setVerifyingEvidenceId(String(evidenceId));
    const res = await verifyEvidenceIntegrity(evidenceId);
    setVerifyingEvidenceId(null);
    if (res.data) {
      showSuccess(`Evidence verified: Checksum ${res.data.integrity_outcome.toUpperCase()}. SHA-256 match validated.`);
      loadEvidence();
    } else {
      showError(res.error || 'Failed to verify evidence checksum.');
    }
  };

  const handleDeleteEvidence = async (evidenceId: string | number) => {
    if (!window.confirm('Are you sure you want to delete this evidence record? This will soft-delete the vault entry.')) return;
    const res = await deleteEvidenceItem(evidenceId);
    if (res.data) {
      showSuccess(res.data.message || 'Evidence deleted successfully.');
      loadEvidence();
    } else {
      showError(res.error || 'Failed to delete evidence.');
    }
  };

  const handleGenerateReport = async () => {
    setGeneratingReport(true);
    const res = await generateSecurityReport({
      report_scope: reportScope,
      target_reference_id: reportTargetId.trim() || undefined,
      report_format: reportFormat
    });
    setGeneratingReport(false);
    if (res.data) {
      showSuccess(`Report generated successfully: ${res.data.title}`);
      loadReports();
    } else {
      showError(res.error || 'Failed to generate security report.');
    }
  };

  return (
    <PageTransition className="module-page-container">
      {/* Module Banner Header */}
      <div className={`module-banner-header ${
        activeTab === 'alerts' ? 'header-gradient-alerts' :
        activeTab === 'incidents' ? 'header-gradient-incidents' :
        activeTab === 'evidence' ? 'header-gradient-evidence' :
        activeTab === 'reports' ? 'header-gradient-reports' :
        activeTab === 'timeline' ? 'header-gradient-violet' :
        'header-gradient-incidents'
      }`}>
        <div className="module-meta-group">
          <Badge variant="critical" size="md">Modules 10 & 11</Badge>
          <span className="module-workflow-tag">ALERT · INVESTIGATE · RECOVER</span>
          <span className="module-status-tag">Enterprise Verification</span>
        </div>
        <h1 className="page-heading">Unified Threat Alerts, Incident Management & Evidence Centre</h1>
        <p className="page-subheading">
          Aggregates security signals across all detection modules into actionable threat alerts, groups related findings into forensic incident dossiers, verifies cryptographic SHA-256 evidence integrity, and generates audit-grade PDF security reports.
        </p>
      </div>

      {/* Status Notifications */}
      {successBanner && (
        <div className="analysis-callout callout-safe mb-4">
          <CheckCircle2 size={18} className="text-safe" />
          <div className="callout-text">
            <strong>Success:</strong> <span>{successBanner}</span>
          </div>
        </div>
      )}
      {errorBanner && (
        <div className="analysis-callout callout-critical mb-4">
          <AlertTriangle size={18} className="text-critical" />
          <div className="callout-text">
            <strong>Security Notice:</strong> <span>{errorBanner}</span>
          </div>
        </div>
      )}

      {/* Navigation Sub-Tabs */}
      <div className="tab-navigation-bar mb-6">
        <button
          className={`tab-nav-btn ${activeTab === 'overview' ? 'active' : ''}`}
          onClick={() => setActiveTab('overview')}
        >
          <Layers size={16} />
          <span>Security Overview</span>
        </button>
        <button
          className={`tab-nav-btn ${activeTab === 'alerts' ? 'active' : ''}`}
          onClick={() => setActiveTab('alerts')}
        >
          <BellRing size={16} />
          <span>Unified Alerts ({totalAlerts})</span>
        </button>
        <button
          className={`tab-nav-btn ${activeTab === 'incidents' ? 'active' : ''}`}
          onClick={() => setActiveTab('incidents')}
        >
          <Archive size={16} />
          <span>Incident Cases ({totalIncidents})</span>
        </button>
        <button
          className={`tab-nav-btn ${activeTab === 'evidence' ? 'active' : ''}`}
          onClick={() => setActiveTab('evidence')}
        >
          <FolderLock size={16} />
          <span>Evidence Vault ({totalEvidence})</span>
        </button>
        <button
          className={`tab-nav-btn ${activeTab === 'timeline' ? 'active' : ''}`}
          onClick={() => setActiveTab('timeline')}
        >
          <Clock size={16} />
          <span>Forensic Timeline</span>
        </button>
        <button
          className={`tab-nav-btn ${activeTab === 'reports' ? 'active' : ''}`}
          onClick={() => setActiveTab('reports')}
        >
          <FileText size={16} />
          <span>Security Reports ({totalReports})</span>
        </button>
      </div>

      {/* =================================================================== */}
      {/* TAB 1: SECURITY OVERVIEW */}
      {/* =================================================================== */}
      {activeTab === 'overview' && (
        <div className="space-y-6">
          {/* KPI Summary Cards Grid */}
          <div className="grid grid-cols-1 sm:grid-cols-2 md:grid-cols-4 gap-4">
            <InteractiveCard
              spotlightColor="rgba(23, 92, 211, 0.15)"
              onClick={() => setActiveTab('alerts')}
              className="cursor-pointer"
            >
              <CardBody className="p-4">
                <div className="flex items-center justify-between mb-2">
                  <div className="flex items-center gap-1.5">
                    <span className="text-xs font-semibold text-muted uppercase">Active Alerts</span>
                    {loadingMetrics && <RefreshCw size={12} className="animate-spin text-muted" />}
                  </div>
                  <BellRing size={18} className="text-blue" />
                </div>
                <div className="text-2xl font-bold text-slate-900">
                  <AnimatedMetric value={alertMetrics.total_alerts ?? totalAlerts} fontSize={24} />
                </div>
                <div className="text-xs text-muted mt-1">
                  {alertMetrics.unread_alerts ?? 0} unread · {alertMetrics.active_critical ?? 0} critical
                </div>
              </CardBody>
            </InteractiveCard>

            <InteractiveCard
              spotlightColor="rgba(234, 88, 12, 0.15)"
              onClick={() => setActiveTab('incidents')}
              className="cursor-pointer"
            >
              <CardBody className="p-4">
                <div className="flex items-center justify-between mb-2">
                  <span className="text-xs font-semibold text-muted uppercase">Open Incidents</span>
                  <Archive size={18} className="text-orange" />
                </div>
                <div className="text-2xl font-bold text-slate-900">
                  <AnimatedMetric value={totalIncidents} fontSize={24} />
                </div>
                <div className="text-xs text-muted mt-1">
                  {incidents.filter((i) => i.status === 'investigating').length} active investigations
                </div>
              </CardBody>
            </InteractiveCard>

            <InteractiveCard
              spotlightColor="rgba(15, 157, 145, 0.15)"
              onClick={() => setActiveTab('evidence')}
              className="cursor-pointer"
            >
              <CardBody className="p-4">
                <div className="flex items-center justify-between mb-2">
                  <span className="text-xs font-semibold text-muted uppercase">Evidence Vault</span>
                  <FolderLock size={18} className="text-teal" />
                </div>
                <div className="text-2xl font-bold text-slate-900">
                  <AnimatedMetric value={totalEvidence} fontSize={24} />
                </div>
                <div className="text-xs text-muted mt-1">SHA-256 anchored artifacts</div>
              </CardBody>
            </InteractiveCard>

            <InteractiveCard
              spotlightColor="rgba(121, 82, 214, 0.15)"
              onClick={() => setActiveTab('reports')}
              className="cursor-pointer"
            >
              <CardBody className="p-4">
                <div className="flex items-center justify-between mb-2">
                  <span className="text-xs font-semibold text-muted uppercase">Reports Generated</span>
                  <FileText size={18} className="text-purple" />
                </div>
                <div className="text-2xl font-bold text-slate-900">
                  <AnimatedMetric value={totalReports} fontSize={24} />
                </div>
                <div className="text-xs text-muted mt-1">Downloadable PDF / JSON / CSV</div>
              </CardBody>
            </InteractiveCard>
          </div>

          {/* Quick Actions Panel */}
          <Card>
            <CardHeader
              icon={<ShieldAlert size={20} className="icon-blue" />}
              title="Incident Operations & Forensic Dispatch"
              subtitle="Synchronize alerts, initialize investigation dossiers, and audit evidence integrity"
            />
            <CardBody>
              <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                <div className="p-4 bg-slate-50 rounded-lg border border-slate-200 flex flex-col justify-between">
                  <div>
                    <h4 className="font-semibold text-slate-800 text-sm mb-1">Synchronize Threat Alerts</h4>
                    <p className="text-xs text-muted mb-4">
                      Polls all 8 detection modules for elevated findings and applies deterministic deduplication.
                    </p>
                  </div>
                  <Button
                    variant="outline"
                    size="sm"
                    icon={<RefreshCw size={14} className={syncingAlerts ? 'animate-spin' : ''} />}
                    onClick={handleSyncAlerts}
                    disabled={syncingAlerts}
                  >
                    {syncingAlerts ? 'Syncing...' : 'Sync Module Alerts'}
                  </Button>
                </div>

                <div className="p-4 bg-slate-50 rounded-lg border border-slate-200 flex flex-col justify-between">
                  <div>
                    <h4 className="font-semibold text-slate-800 text-sm mb-1">Create Incident Case File</h4>
                    <p className="text-xs text-muted mb-4">
                      Opens an official case dossier, assigns lead analyst, and initializes chronological evidence timeline.
                    </p>
                  </div>
                  <Button
                    variant="primary"
                    size="sm"
                    icon={<Plus size={14} />}
                    onClick={() => {
                      setIsCreateIncidentOpen(true);
                      setActiveTab('incidents');
                    }}
                  >
                    Open New Incident
                  </Button>
                </div>

                <div className="p-4 bg-slate-50 rounded-lg border border-slate-200 flex flex-col justify-between">
                  <div>
                    <h4 className="font-semibold text-slate-800 text-sm mb-1">Capture Module Evidence</h4>
                    <p className="text-xs text-muted mb-4">
                      Persists forensic findings, OCR summaries, and spectral features to private SHA-256 vault.
                    </p>
                  </div>
                  <Button
                    variant="secondary"
                    size="sm"
                    icon={<FolderLock size={14} className={syncingEvidence ? 'animate-spin' : ''} />}
                    onClick={handleSyncEvidence}
                    disabled={syncingEvidence}
                  >
                    {syncingEvidence ? 'Capturing...' : 'Capture Evidence'}
                  </Button>
                </div>
              </div>
            </CardBody>
          </Card>

          {/* Recent Alerts & Incidents Split View */}
          <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
            <Card>
              <CardHeader
                icon={<BellRing size={18} className="icon-blue" />}
                title="Recent Priority Alerts"
                action={
                  <Button variant="ghost" size="sm" onClick={() => setActiveTab('alerts')} icon={<ArrowRight size={14} />}>
                    View All
                  </Button>
                }
              />
              <CardBody>
                {alerts.slice(0, 4).length === 0 ? (
                  <div className="text-center py-6 text-muted text-sm">No threat alerts recorded.</div>
                ) : (
                  <div className="divide-y divide-slate-100">
                    {alerts.slice(0, 4).map((a) => (
                      <div key={a.id} className="py-2.5 flex items-center justify-between">
                        <div>
                          <div className="flex items-center gap-2 mb-1">
                            <Badge variant={a.severity} size="sm">{a.severity.toUpperCase()}</Badge>
                            <span className="text-xs text-muted">{a.module_source || a.moduleSource}</span>
                          </div>
                          <div className="text-xs font-semibold text-slate-800">{a.title}</div>
                        </div>
                        <Button variant="outline" size="sm" onClick={() => handleOpenIncidentFromAlert(a)}>
                          Investigate
                        </Button>
                      </div>
                    ))}
                  </div>
                )}
              </CardBody>
            </Card>

            <Card>
              <CardHeader
                icon={<Archive size={18} className="icon-blue" />}
                title="Active Incident Cases"
                action={
                  <Button variant="ghost" size="sm" onClick={() => setActiveTab('incidents')} icon={<ArrowRight size={14} />}>
                    View All
                  </Button>
                }
              />
              <CardBody>
                {incidents.slice(0, 4).length === 0 ? (
                  <div className="text-center py-6 text-muted text-sm">No incident dossiers opened yet.</div>
                ) : (
                  <div className="divide-y divide-slate-100">
                    {incidents.slice(0, 4).map((inc) => (
                      <div key={inc.id} className="py-2.5 flex items-center justify-between">
                        <div>
                          <div className="flex items-center gap-2 mb-1">
                            <span className="text-xs font-mono font-bold text-blue">{inc.incident_number || inc.incidentNumber}</span>
                            <Badge variant={inc.status === 'resolved' ? 'safe' : 'warning'} size="sm">
                              {inc.status.toUpperCase()}
                            </Badge>
                          </div>
                          <div className="text-xs font-semibold text-slate-800">{inc.title}</div>
                        </div>
                        <Button
                          variant="ghost"
                          size="sm"
                          onClick={() => {
                            handleSelectIncident(inc);
                            setActiveTab('incidents');
                          }}
                        >
                          Details
                        </Button>
                      </div>
                    ))}
                  </div>
                )}
              </CardBody>
            </Card>
          </div>
        </div>
      )}

      {/* =================================================================== */}
      {/* TAB 2: UNIFIED THREAT ALERT INBOX */}
      {/* =================================================================== */}
      {activeTab === 'alerts' && (
        <Card>
          <CardHeader
            icon={<BellRing size={20} className="icon-blue" />}
            title={`Threat Alert Triage Inbox (${totalAlerts} items)`}
            subtitle="Centralized priority triage routing alerts across all 8 detection engines and unified risk assessment"
            action={
              <div className="flex items-center gap-2">
                <Button
                  variant="outline"
                  size="sm"
                  icon={<RefreshCw size={14} className={syncingAlerts ? 'animate-spin' : ''} />}
                  onClick={handleSyncAlerts}
                  disabled={syncingAlerts}
                >
                  {syncingAlerts ? 'Syncing...' : 'Sync Alerts'}
                </Button>
              </div>
            }
          />
          <CardBody>
            {/* Filter Bar */}
            <div className="bg-slate-50 p-3 rounded-lg border border-slate-200 mb-4 flex flex-wrap items-center gap-3">
              <div className="flex items-center gap-2">
                <Filter size={14} className="text-muted" />
                <span className="text-xs font-semibold text-muted">Filters:</span>
              </div>

              {/* Severity Toggle */}
              <select
                className="text-xs bg-white border border-slate-300 rounded px-2 py-1"
                value={alertSeverityFilter}
                onChange={(e) => setAlertSeverityFilter(e.target.value)}
              >
                <option value="all">All Severities</option>
                <option value="critical">Critical</option>
                <option value="high">High</option>
                <option value="medium">Medium</option>
                <option value="low">Low</option>
                <option value="informational">Informational</option>
              </select>

              {/* Module Filter */}
              <select
                className="text-xs bg-white border border-slate-300 rounded px-2 py-1"
                value={alertModuleFilter}
                onChange={(e) => setAlertModuleFilter(e.target.value)}
              >
                <option value="all">All Modules</option>
                <option value="document_verification">Document Verification</option>
                <option value="face_verification">Face Biometrics</option>
                <option value="deepfake_detection">Deepfake Media</option>
                <option value="phishing_detection">Phishing Detection</option>
                <option value="identity_exposure">Identity Exposure</option>
                <option value="payment_fraud">Payment Fraud</option>
                <option value="account_security">Account Security</option>
                <option value="privacy_protection">Privacy Protection</option>
                <option value="unified_risk">Unified Risk Assessment</option>
              </select>

              {/* Status Filter */}
              <select
                className="text-xs bg-white border border-slate-300 rounded px-2 py-1"
                value={alertStatusFilter}
                onChange={(e) => setAlertStatusFilter(e.target.value)}
              >
                <option value="all">All Statuses</option>
                <option value="new">New</option>
                <option value="acknowledged">Acknowledged</option>
                <option value="investigating">Investigating</option>
                <option value="resolved">Resolved</option>
                <option value="false_positive">False Positive</option>
              </select>

              {/* Search */}
              <div className="flex items-center gap-1 ml-auto">
                <Search size={14} className="text-muted" />
                <input
                  type="text"
                  placeholder="Search alert keywords..."
                  className="text-xs bg-white border border-slate-300 rounded px-2 py-1 w-44"
                  value={alertSearch}
                  onChange={(e) => setAlertSearch(e.target.value)}
                />
              </div>
            </div>

            {/* Alerts List */}
            {loadingAlerts ? (
              <div className="text-center py-10 text-muted">Loading unified alerts...</div>
            ) : alerts.length === 0 ? (
              <div className="empty-alerts-placeholder py-12 text-center">
                <CheckCircle2 size={36} className="text-safe mx-auto mb-2" />
                <h4 className="font-semibold text-slate-800 text-sm">No threat alerts matching your filter criteria.</h4>
                <p className="text-xs text-muted mt-1">Run 'Sync Alerts' to poll detection modules for elevated findings.</p>
              </div>
            ) : (
              <div className="space-y-3">
                {alerts.map((alert) => (
                  <div
                    key={alert.id}
                    className={`p-4 rounded-lg border transition-all ${
                      alert.status === 'resolved' || alert.status === 'false_positive'
                        ? 'bg-slate-50 border-slate-200 opacity-75'
                        : alert.severity === 'critical'
                        ? 'bg-red-50/40 border-red-200'
                        : 'bg-white border-slate-200 hover:border-blue-300'
                    }`}
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2 mb-2">
                      <div className="flex items-center gap-2">
                        <Badge variant={alert.severity} size="sm">
                          {(alert.normalized_severity || alert.severity).toUpperCase()}
                        </Badge>
                        <span className="text-xs font-semibold text-blue uppercase tracking-wider">
                          {(alert.module_source || alert.moduleSource || '').replace('_', ' ')}
                        </span>
                        {alert.is_experimental && (
                          <span className="text-xs bg-purple-100 text-purple-700 px-1.5 py-0.5 rounded font-mono">
                            Experimental Screening
                          </span>
                        )}
                        <Badge variant={alert.status === 'resolved' ? 'safe' : 'neutral'} size="sm">
                          {(alert.status || 'new').toUpperCase()}
                        </Badge>
                      </div>
                      <span className="text-xs text-muted font-mono">{alert.created_at || alert.timestamp}</span>
                    </div>

                    <h3 className="text-sm font-bold text-slate-900 mb-1">{alert.title}</h3>
                    <p className="text-xs text-slate-600 mb-2 leading-relaxed">{alert.summary}</p>

                    <div className="p-2 bg-slate-50 rounded border border-slate-200 mb-3 text-xs">
                      <strong className="text-slate-800">Recommended Action: </strong>
                      <span className="text-slate-700">{alert.recommended_action || alert.recommendedAction}</span>
                    </div>

                    {/* Actions bar */}
                    <div className="flex flex-wrap items-center justify-between gap-2 pt-2 border-t border-slate-100">
                      <div className="text-xs text-muted font-mono">
                        Ref: {alert.alert_id || `alt_${alert.id}`}
                      </div>

                      <div className="flex items-center gap-1.5">
                        {alert.status === 'new' && (
                          <Button variant="outline" size="sm" onClick={() => handleAcknowledge(alert.id)}>
                            Acknowledge
                          </Button>
                        )}
                        {alert.status !== 'investigating' && alert.status !== 'resolved' && (
                          <Button variant="outline" size="sm" onClick={() => handleInvestigate(alert.id)}>
                            Investigate
                          </Button>
                        )}
                        {alert.status !== 'resolved' && (
                          <Button variant="outline" size="sm" onClick={() => handleResolve(alert.id)}>
                            Resolve
                          </Button>
                        )}
                        {alert.status !== 'false_positive' && (
                          <Button variant="ghost" size="sm" onClick={() => handleFalsePositive(alert.id)}>
                            False Positive
                          </Button>
                        )}
                        <Button
                          variant="primary"
                          size="sm"
                          icon={<Archive size={12} />}
                          onClick={() => handleOpenIncidentFromAlert(alert)}
                        >
                          Escalate to Case
                        </Button>
                      </div>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </CardBody>
        </Card>
      )}

      {/* =================================================================== */}
      {/* TAB 3: INCIDENT MANAGEMENT */}
      {/* =================================================================== */}
      {activeTab === 'incidents' && (
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
          {/* Left Column: Incidents Directory */}
          <div className="lg:col-span-1 space-y-4">
            <Card>
              <CardHeader
                icon={<Archive size={18} className="icon-blue" />}
                title={`Case Files (${totalIncidents})`}
                action={
                  <Button variant="primary" size="sm" icon={<Plus size={14} />} onClick={() => setIsCreateIncidentOpen(true)}>
                    New Case
                  </Button>
                }
              />
              <CardBody>
                {/* Status Filter */}
                <div className="mb-3">
                  <select
                    className="w-full text-xs bg-slate-50 border border-slate-300 rounded px-2 py-1.5"
                    value={incidentStatusFilter}
                    onChange={(e) => setIncidentStatusFilter(e.target.value)}
                  >
                    <option value="all">All Case Statuses</option>
                    <option value="open">Open</option>
                    <option value="triaged">Triaged</option>
                    <option value="investigating">Investigating</option>
                    <option value="contained">Contained</option>
                    <option value="resolved">Resolved</option>
                    <option value="false_positive">False Positive</option>
                  </select>
                </div>

                {loadingIncidents ? (
                  <div className="text-center py-6 text-muted text-xs">Loading incident cases...</div>
                ) : incidents.length === 0 ? (
                  <div className="text-center py-8 text-muted text-xs">No incidents opened yet.</div>
                ) : (
                  <div className="space-y-2">
                    {incidents.map((inc) => {
                      const isSelected = selectedIncident?.id === inc.id;
                      return (
                        <div
                          key={inc.id}
                          className={`p-3 rounded-lg border cursor-pointer transition-all ${
                            isSelected
                              ? 'bg-blue-50/60 border-blue-400 shadow-sm'
                              : 'bg-white border-slate-200 hover:border-slate-300'
                          }`}
                          onClick={() => handleSelectIncident(inc)}
                        >
                          <div className="flex items-center justify-between mb-1">
                            <span className="text-xs font-mono font-bold text-slate-800">
                              {inc.incident_number || inc.incidentNumber}
                            </span>
                            <Badge variant={inc.status === 'resolved' ? 'safe' : 'warning'} size="sm">
                              {inc.status.toUpperCase()}
                            </Badge>
                          </div>
                          <div className="text-xs font-semibold text-slate-900 line-clamp-1">{inc.title}</div>
                          <div className="text-xs text-muted mt-1 flex items-center justify-between">
                            <span>{(inc.category || '').replace('_', ' ')}</span>
                            <span>{inc.created_at || inc.createdAt}</span>
                          </div>
                        </div>
                      );
                    })}
                  </div>
                )}
              </CardBody>
            </Card>

            {/* Create Incident Modal / Inline Card */}
            {isCreateIncidentOpen && (
              <Card>
                <CardHeader
                  icon={<Plus size={18} className="icon-blue" />}
                  title="Open New Incident Case"
                  subtitle="Assign case number and initialize investigation docket"
                  action={
                    <Button variant="ghost" size="sm" onClick={() => setIsCreateIncidentOpen(false)}>
                      Cancel
                    </Button>
                  }
                />
                <CardBody className="space-y-3">
                  <div>
                    <label className="text-xs font-semibold text-slate-700 block mb-1">Case Title</label>
                    <input
                      type="text"
                      className="w-full text-xs p-2 border border-slate-300 rounded"
                      placeholder="e.g., Targeted Typosquat Phishing Campaign"
                      value={newIncidentTitle}
                      onChange={(e) => setNewIncidentTitle(e.target.value)}
                    />
                  </div>
                  <div>
                    <label className="text-xs font-semibold text-slate-700 block mb-1">Incident Category</label>
                    <select
                      className="w-full text-xs p-2 border border-slate-300 rounded bg-white"
                      value={newIncidentCategory}
                      onChange={(e) => setNewIncidentCategory(e.target.value as IncidentCategory)}
                    >
                      <option value="identity_impersonation">Identity Impersonation</option>
                      <option value="credential_compromise">Credential Compromise</option>
                      <option value="phishing_related_account_threat">Phishing-Related Account Threat</option>
                      <option value="suspected_document_fraud">Suspected Document Fraud</option>
                      <option value="payment_fraud_investigation">Payment Fraud Investigation</option>
                      <option value="deepfake_investigation">Deepfake Investigation</option>
                      <option value="privacy_exposure">Privacy Exposure</option>
                      <option value="multiple_related_security_events">Multiple Related Security Events</option>
                    </select>
                  </div>
                  <div>
                    <label className="text-xs font-semibold text-slate-700 block mb-1">Severity</label>
                    <select
                      className="w-full text-xs p-2 border border-slate-300 rounded bg-white"
                      value={newIncidentSeverity}
                      onChange={(e) => setNewIncidentSeverity(e.target.value)}
                    >
                      <option value="critical">Critical</option>
                      <option value="warning">Warning / High</option>
                      <option value="info">Info / Low</option>
                    </select>
                  </div>
                  <div>
                    <label className="text-xs font-semibold text-slate-700 block mb-1">Investigation Scope & Description</label>
                    <textarea
                      className="w-full text-xs p-2 border border-slate-300 rounded"
                      rows={3}
                      placeholder="Describe initial threat vectors and scope of investigation..."
                      value={newIncidentDesc}
                      onChange={(e) => setNewIncidentDesc(e.target.value)}
                    />
                  </div>
                  <Button variant="primary" size="sm" onClick={handleCreateIncident} className="w-full">
                    Confirm & Initialize Case
                  </Button>
                </CardBody>
              </Card>
            )}
          </div>

          {/* Right Column: Active Incident Case File Detail */}
          <div className="lg:col-span-2 space-y-4">
            {selectedIncident ? (
              <Card>
                <CardHeader
                  icon={<FileText size={20} className="icon-blue" />}
                  title={
                    <div className="flex items-center gap-2">
                      <span className="font-mono text-blue font-bold">
                        {selectedIncident.incident_number || selectedIncident.incidentNumber}
                      </span>
                      <span>{selectedIncident.title}</span>
                    </div>
                  }
                  subtitle={`Lead Operations Desk: ${selectedIncident.lead_analyst || selectedIncident.leadAnalyst || 'Identity & Access Operations'}`}
                  action={
                    <div className="flex items-center gap-2">
                      <Badge variant={selectedIncident.severity} size="sm">
                        {selectedIncident.severity.toUpperCase()}
                      </Badge>
                      <Badge variant={selectedIncident.status === 'resolved' ? 'safe' : 'warning'} size="sm">
                        {selectedIncident.status.toUpperCase()}
                      </Badge>
                    </div>
                  }
                />

                <CardBody className="space-y-6">
                  {/* Master Cryptographic Anchor Box */}
                  <div className="p-3.5 bg-slate-50 border border-slate-200 rounded-lg">
                    <div className="flex items-center gap-2 text-xs font-semibold text-blue-700 mb-1">
                      <Hash size={14} />
                      <span>Master SHA-256 Case File Integrity Digest:</span>
                    </div>
                    <code className="text-xs text-navy font-mono break-all block mb-1 bg-white p-1.5 rounded border border-slate-200">
                      {selectedIncident.sha256_hash || selectedIncident.sha256Hash}
                    </code>
                    <span className="text-[11px] text-slate-500 block">
                      Forensically anchored to the MySQL audit ledger. Verifies that the case dossier timeline has not been silently altered.
                    </span>
                  </div>

                  {/* Lifecycle Status Controls */}
                  <div className="p-3 bg-slate-50 rounded-lg border border-slate-200">
                    <div className="text-xs font-semibold text-slate-700 mb-2">Lifecycle Management Status:</div>
                    <div className="flex flex-wrap items-center gap-2">
                      {(['open', 'triaged', 'investigating', 'contained', 'resolved', 'false_positive'] as IncidentLifecycleStatus[]).map((st) => (
                        <button
                          key={st}
                          className={`px-2.5 py-1 text-xs font-semibold rounded border transition-all ${
                            selectedIncident.status === st
                              ? 'bg-[#142B49] text-white border-[#142B49] shadow-sm'
                              : 'bg-white text-slate-700 border-slate-300 hover:bg-slate-100'
                          }`}
                          onClick={() => handleUpdateIncidentStatus(st)}
                        >
                          {st.toUpperCase()}
                        </button>
                      ))}
                    </div>
                  </div>

                  {/* Case Description */}
                  {selectedIncident.description && (
                    <div>
                      <h4 className="text-xs font-bold text-slate-800 uppercase tracking-wider mb-1">Case Scope:</h4>
                      <p className="text-xs text-slate-600 leading-relaxed bg-slate-50 p-3 rounded border border-slate-200">
                        {selectedIncident.description}
                      </p>
                    </div>
                  )}

                  {/* Linked Threat Alerts Table */}
                  <div>
                    <div className="flex items-center justify-between mb-2">
                      <h4 className="text-xs font-bold text-slate-800 uppercase tracking-wider">
                        Linked Threat Alerts ({selectedIncident.linked_alerts?.length || 0})
                      </h4>
                    </div>

                    {!selectedIncident.linked_alerts || selectedIncident.linked_alerts.length === 0 ? (
                      <div className="p-3 text-center text-xs text-muted bg-slate-50 rounded border border-slate-200">
                        No alerts associated with this case yet.
                      </div>
                    ) : (
                      <div className="overflow-x-auto border border-slate-200 rounded-lg">
                        <table className="w-full text-left text-xs">
                          <thead className="bg-slate-100 text-slate-700 border-b border-slate-200">
                            <tr>
                              <th className="p-2.5">Alert ID</th>
                              <th className="p-2.5">Module</th>
                              <th className="p-2.5">Title</th>
                              <th className="p-2.5">Severity</th>
                              <th className="p-2.5">Relationship Type</th>
                              <th className="p-2.5">Action</th>
                            </tr>
                          </thead>
                          <tbody className="divide-y divide-slate-100 bg-white">
                            {selectedIncident.linked_alerts.map((lnk) => (
                              <tr key={lnk.link_id}>
                                <td className="p-2.5 font-mono text-blue">#{lnk.alert_id}</td>
                                <td className="p-2.5 font-semibold text-slate-700">{lnk.module_source.replace('_', ' ')}</td>
                                <td className="p-2.5 text-slate-800">{lnk.title}</td>
                                <td className="p-2.5">
                                  <Badge variant={mapSeverityBadge(lnk.severity)} size="sm">{lnk.severity.toUpperCase()}</Badge>
                                </td>
                                <td className="p-2.5">
                                  <span
                                    className={`px-2 py-0.5 rounded text-[10px] font-semibold border ${
                                      lnk.relationship_type === 'directly_linked_association'
                                        ? 'bg-blue-50 text-blue-700 border-blue-200'
                                        : 'bg-amber-50 text-amber-700 border-amber-200'
                                    }`}
                                  >
                                    {lnk.relationship_type === 'directly_linked_association'
                                      ? 'Directly Linked Association'
                                      : 'Temporal Association'}
                                  </span>
                                </td>
                                <td className="p-2.5">
                                  <button
                                    type="button"
                                    className="text-red-600 hover:text-red-800 text-[11px] font-medium"
                                    onClick={() => handleRemoveAlert(lnk.alert_id)}
                                  >
                                    Unlink
                                  </button>
                                </td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    )}
                    <div className="flex items-center gap-2 mt-2 pt-2 border-t border-slate-100">
                      <input
                        type="number"
                        placeholder="Alert ID (e.g. 1)"
                        className="text-xs p-1 border border-slate-300 rounded w-28 bg-white"
                        value={linkAlertIdInput}
                        onChange={(e) => setLinkAlertIdInput(e.target.value)}
                      />
                      <select
                        className="text-xs p-1 border border-slate-300 rounded bg-white"
                        value={linkRelationshipType}
                        onChange={(e) => setLinkRelationshipType(e.target.value as any)}
                      >
                        <option value="directly_linked_association">Directly Linked</option>
                        <option value="temporal_association">Temporal Association</option>
                      </select>
                      <Button variant="outline" size="sm" onClick={handleLinkAlert}>
                        Link Alert
                      </Button>
                    </div>
                  </div>

                  {/* Investigation Timeline */}
                  <div>
                    <div className="flex items-center justify-between mb-2">
                      <h4 className="text-xs font-bold text-slate-800 uppercase tracking-wider">
                        Forensic Case Timeline ({selectedIncident.timeline?.length || 0} events)
                      </h4>
                      <Button variant="outline" size="sm" icon={<Plus size={12} />} onClick={() => setIsAddNoteOpen(true)}>
                        Add Note
                      </Button>
                    </div>

                    {/* Add Note Card Form */}
                    {isAddNoteOpen && (
                      <div className="p-3 bg-blue-50/50 rounded-lg border border-blue-200 mb-3 space-y-2">
                        <div className="text-xs font-bold text-blue-900">Add Investigation Note</div>
                        <input
                          type="text"
                          className="w-full text-xs p-1.5 border border-blue-300 rounded bg-white"
                          placeholder="Note title e.g. Customer Callback Completed"
                          value={newNoteTitle}
                          onChange={(e) => setNewNoteTitle(e.target.value)}
                        />
                        <textarea
                          className="w-full text-xs p-1.5 border border-blue-300 rounded bg-white"
                          rows={2}
                          placeholder="Record investigation findings, witness statements, or forensic observations..."
                          value={newNoteContent}
                          onChange={(e) => setNewNoteContent(e.target.value)}
                        />
                        <div className="flex justify-end gap-2">
                          <Button variant="ghost" size="sm" onClick={() => setIsAddNoteOpen(false)}>
                            Cancel
                          </Button>
                          <Button variant="primary" size="sm" onClick={handleAddNote}>
                            Save Note to Case
                          </Button>
                        </div>
                      </div>
                    )}

                    {/* Timeline Event Track */}
                    <div className="space-y-2 border-l-2 border-blue-200 pl-4 ml-2">
                      {selectedIncident.timeline?.map((step, idx) => (
                        <div key={idx} className="relative">
                          <div className="absolute -left-[21px] top-1.5 w-2.5 h-2.5 rounded-full bg-blue-600 border-2 border-white" />
                          <div className="p-2.5 bg-slate-50 rounded border border-slate-200">
                            <div className="flex items-center justify-between mb-1">
                              <span className="text-xs font-bold text-slate-800">
                                {step.title || step.event_type || 'Timeline Event'}
                              </span>
                              <span className="text-[10px] text-muted font-mono">
                                {step.event_occurred_at || step.timestamp}
                              </span>
                            </div>
                            <p className="text-xs text-slate-600">{step.description || step.event}</p>
                            {step.actor && (
                              <div className="text-[10px] text-muted mt-1">Logged by: {step.actor}</div>
                            )}
                          </div>
                        </div>
                      ))}
                    </div>
                  </div>
                </CardBody>
              </Card>
            ) : (
              <Card>
                <CardBody className="py-16 text-center text-muted">
                  <Archive size={32} className="mx-auto mb-2 opacity-50" />
                  <p className="text-sm">Select an incident from the directory to review its investigation dossier.</p>
                </CardBody>
              </Card>
            )}
          </div>
        </div>
      )}

      {/* =================================================================== */}
      {/* TAB 4: SECURE EVIDENCE CENTRE */}
      {/* =================================================================== */}
      {activeTab === 'evidence' && (
        <Card>
          <CardHeader
            icon={<FolderLock size={20} className="icon-blue" />}
            title={`Cryptographic Evidence Vault (${totalEvidence} artifacts)`}
            subtitle="Private isolated evidence storage anchoring forensic OCR, face similarities, deepfake FFTs, and payment ledgers"
            action={
              <div className="flex items-center gap-2">
                <Button
                  variant="outline"
                  size="sm"
                  icon={<RefreshCw size={14} className={syncingEvidence ? 'animate-spin' : ''} />}
                  onClick={handleSyncEvidence}
                  disabled={syncingEvidence}
                >
                  {syncingEvidence ? 'Capturing...' : 'Capture Module Evidence'}
                </Button>
              </div>
            }
          />
          <CardBody>
            {/* Filter Bar */}
            <div className="bg-slate-50 p-3 rounded-lg border border-slate-200 mb-4 flex flex-wrap items-center gap-3">
              <div className="flex items-center gap-2">
                <Filter size={14} className="text-muted" />
                <span className="text-xs font-semibold text-muted">Filter Vault:</span>
              </div>

              <select
                className="text-xs bg-white border border-slate-300 rounded px-2 py-1"
                value={evidenceModuleFilter}
                onChange={(e) => setEvidenceModuleFilter(e.target.value)}
              >
                <option value="all">All Modules</option>
                <option value="document_verification">Document Verification</option>
                <option value="deepfake_detection">Deepfake Media</option>
                <option value="phishing_detection">Phishing Detection</option>
                <option value="identity_exposure">Identity Exposure</option>
                <option value="payment_fraud">Payment Fraud</option>
                <option value="unified_risk">Unified Risk Engine</option>
              </select>

              <select
                className="text-xs bg-white border border-slate-300 rounded px-2 py-1"
                value={evidenceOriginFilter}
                onChange={(e) => setEvidenceOriginFilter(e.target.value)}
              >
                <option value="all">All Evidence Origins</option>
                <option value="system_generated">System Generated</option>
                <option value="user_submitted">User Submitted</option>
                <option value="externally_sourced">Externally Sourced</option>
                <option value="experimental_model_output">Experimental Model Output</option>
              </select>
            </div>

            {/* Evidence Table */}
            {loadingEvidence ? (
              <div className="text-center py-10 text-muted text-xs">Loading evidence records...</div>
            ) : evidenceList.length === 0 ? (
              <div className="py-12 text-center text-muted">
                <FolderLock size={36} className="text-teal mx-auto mb-2 opacity-60" />
                <h4 className="font-semibold text-slate-800 text-sm">No evidence artifacts stored yet.</h4>
                <p className="text-xs text-muted mt-1">Click 'Capture Module Evidence' to harvest forensic snapshots.</p>
              </div>
            ) : (
              <div className="overflow-x-auto border border-slate-200 rounded-lg">
                <table className="w-full text-left text-xs">
                  <thead className="bg-slate-100 text-slate-700 border-b border-slate-200">
                    <tr>
                      <th className="p-3">Evidence ID</th>
                      <th className="p-3">Title & Description</th>
                      <th className="p-3">Origin</th>
                      <th className="p-3">SHA-256 Digest</th>
                      <th className="p-3">Integrity Outcome</th>
                      <th className="p-3 text-right">Actions</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100 bg-white">
                    {evidenceList.map((item) => (
                      <tr key={item.id} className="hover:bg-slate-50/50">
                        <td className="p-3 font-mono font-bold text-blue whitespace-nowrap">
                          {item.evidence_id}
                        </td>
                        <td className="p-3">
                          <div className="font-semibold text-slate-900">{item.title}</div>
                          <div className="text-muted text-[11px] line-clamp-1">{item.description}</div>
                          <span className="text-[10px] text-muted">Module: {item.source_module.replace('_', ' ')}</span>
                        </td>
                        <td className="p-3 whitespace-nowrap">
                          <span className="px-2 py-0.5 rounded text-[10px] font-mono bg-slate-100 text-slate-700 border border-slate-200">
                            {item.evidence_origin.replace('_', ' ')}
                          </span>
                        </td>
                        <td className="p-3">
                          <code className="text-[11px] font-mono text-slate-700 bg-slate-50 px-1.5 py-0.5 rounded border border-slate-200">
                            {item.sha256_checksum.slice(0, 16)}...
                          </code>
                        </td>
                        <td className="p-3 whitespace-nowrap">
                          <span
                            className={`px-2 py-0.5 rounded text-[10px] font-bold border inline-flex items-center gap-1 ${
                              item.last_integrity_outcome === 'intact'
                                ? 'bg-emerald-50 text-emerald-700 border-emerald-200'
                                : item.last_integrity_outcome === 'checksum_mismatch'
                                ? 'bg-red-50 text-red-700 border-red-200'
                                : 'bg-slate-100 text-slate-600 border-slate-200'
                            }`}
                          >
                            {item.last_integrity_outcome === 'intact' && (
                              <StatusMark status="done" size={12} doneColor="#16A34A" />
                            )}
                            {item.last_integrity_outcome === 'checksum_mismatch' && (
                              <StatusMark status="failed" size={12} errorColor="#DC2626" />
                            )}
                            {item.last_integrity_outcome.toUpperCase()}
                          </span>
                        </td>
                        <td className="p-3 text-right whitespace-nowrap">
                          <div className="flex items-center justify-end gap-1">
                            {verifyingEvidenceId === item.evidence_id ? (
                              <div className="inline-flex items-center gap-1.5 px-2 py-1 bg-blue-50 border border-blue-200 rounded text-xs text-blue-700">
                                <StatusMark status="running" size={13} color="#175CD3" />
                                <span>Verifying...</span>
                              </div>
                            ) : (
                              <Button
                                variant="outline"
                                size="sm"
                                icon={<FileCheck2 size={12} />}
                                onClick={() => handleVerifyEvidence(item.evidence_id)}
                              >
                                Verify
                              </Button>
                            )}
                            <a
                              href={`/api/v1/evidence/${item.evidence_id}/download`}
                              className="px-2 py-1 text-xs border border-slate-300 rounded text-slate-700 hover:bg-slate-100 inline-flex items-center gap-1"
                              download
                            >
                              <Download size={12} />
                              <span>Download</span>
                            </a>
                            <Button
                              variant="ghost"
                              size="sm"
                              icon={<Eye size={12} />}
                              onClick={() => setSelectedEvidencePayload(item)}
                            >
                              Payload
                            </Button>
                            <Button
                              variant="ghost"
                              size="sm"
                              icon={<Trash2 size={12} className="text-red-500" />}
                              onClick={() => handleDeleteEvidence(item.id)}
                            />
                          </div>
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

      {/* Evidence Payload Viewer Modal */}
      {selectedEvidencePayload && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/50 p-4">
          <div className="bg-white rounded-lg shadow-xl max-w-2xl w-full max-h-[85vh] flex flex-col">
            <div className="p-4 border-b flex items-center justify-between">
              <div>
                <h3 className="text-sm font-bold text-slate-900">{selectedEvidencePayload.title}</h3>
                <span className="text-xs text-muted font-mono">{selectedEvidencePayload.evidence_id}</span>
              </div>
              <Button variant="ghost" size="sm" onClick={() => setSelectedEvidencePayload(null)}>
                Close
              </Button>
            </div>
            <div className="p-4 overflow-y-auto space-y-3">
              <div className="p-3 bg-slate-50 border border-slate-200 rounded text-slate-800 text-xs font-mono">
                <div className="text-blue-700 font-semibold mb-1">SHA-256 File Digest:</div>
                <div className="break-all font-mono text-navy bg-white p-1.5 rounded border border-slate-200">{selectedEvidencePayload.sha256_checksum}</div>
              </div>
              <pre className="p-3 bg-slate-50 border rounded text-xs font-mono text-slate-800 overflow-x-auto">
                {JSON.stringify(selectedEvidencePayload.evidence_payload, null, 2)}
              </pre>
            </div>
          </div>
        </div>
      )}

      {/* =================================================================== */}
      {/* TAB 5: FORENSIC TIMELINE */}
      {/* =================================================================== */}
      {activeTab === 'timeline' && (
        <Card>
          <CardHeader
            icon={<Clock size={20} className="icon-blue" />}
            title="Chronological Forensic Timeline"
            subtitle="Sequential event reconstruction separating detection observation timestamps from database ingestion timestamps"
          />
          <CardBody>
            <div className="p-4 bg-slate-50 rounded-lg border border-slate-200 mb-4 text-xs text-slate-700">
              <strong>Timezone Notice:</strong> All forensic events are preserved in standard Coordinated Universal Time (UTC) with cryptographic ledger digests and presented according to your configured user timezone.
            </div>

            {incidents.flatMap((i) => i.timeline || []).length === 0 ? (
              <div className="py-12 text-center text-muted text-xs">
                No chronological events recorded yet. Open an incident or synchronize alerts to generate timeline events.
              </div>
            ) : (
              <div className="space-y-3 border-l-2 border-blue-300 pl-4 ml-4">
                {incidents.flatMap((i) => i.timeline || []).map((ev, idx) => (
                  <div key={idx} className="relative">
                    <div className="absolute -left-[22px] top-1.5 w-3 h-3 rounded-full bg-blue-600 border-2 border-white" />
                    <div className="p-3 bg-white rounded border border-slate-200 shadow-sm">
                      <div className="flex items-center justify-between mb-1">
                        <span className="text-xs font-bold text-slate-900">{ev.title || ev.event_type || 'Forensic Event'}</span>
                        <span className="text-[10px] text-muted font-mono">{ev.event_occurred_at || ev.timestamp}</span>
                      </div>
                      <p className="text-xs text-slate-600">{ev.description || ev.event}</p>
                      <div className="flex items-center gap-3 mt-1.5 text-[10px] text-muted">
                        <span>Actor: <strong>{ev.actor || 'system'}</strong></span>
                        {ev.source_module && <span>Module: <strong>{ev.source_module}</strong></span>}
                        {ev.event_ingested_at && <span>Ingested: {ev.event_ingested_at}</span>}
                      </div>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </CardBody>
        </Card>
      )}

      {/* =================================================================== */}
      {/* TAB 6: SECURITY REPORT GENERATION CENTRE */}
      {/* =================================================================== */}
      {activeTab === 'reports' && (
        <div className="space-y-6">
          {/* 5-Stage Report Pipeline Stepper */}
          <WorkflowStepper
            steps={[
              { id: 'scope', label: '1. Select Scope', description: reportScope.replace('_', ' ').toUpperCase() },
              { id: 'target', label: '2. Target Scope ID', description: reportTargetId ? (reportTargetId.length > 14 ? reportTargetId.slice(0, 12) + '...' : reportTargetId) : 'All Resources' },
              { id: 'format', label: '3. Format Spec', description: reportFormat.toUpperCase() },
              { id: 'compile', label: '4. Forensic Compiler', description: generatingReport ? 'Compiling Dossier...' : 'ReportLab Ready' },
              { id: 'checksum', label: '5. SHA-256 Checksum', description: 'Integrity Seal' }
            ]}
            currentStep={generatingReport ? 4 : (reportsList.length > 0 ? 5 : (reportTargetId ? 3 : 2))}
          />

          <Card>
            <CardHeader
              icon={<FileText size={20} className="icon-blue" />}
              title="Generate Official Security Dossiers"
              subtitle="Produces server-side signed PDF dossiers, machine-readable JSON IOCs, and CSV forensic ledgers"
            />
            <CardBody>
              <div className="grid grid-cols-1 md:grid-cols-4 gap-4 p-4 bg-slate-50 rounded-lg border border-slate-200 mb-6">
                <div>
                  <label className="text-xs font-semibold text-slate-700 block mb-1">Report Scope</label>
                  <select
                    className="w-full text-xs p-2 border border-slate-300 rounded bg-white"
                    value={reportScope}
                    onChange={(e) => setReportScope(e.target.value as any)}
                  >
                    <option value="comprehensive_summary">Complete Security Summary</option>
                    <option value="incident">Incident Case Dossier</option>
                    <option value="alert">Individual Threat Alert</option>
                    <option value="unified_assessment">Unified Posture Assessment</option>
                  </select>
                </div>

                <div>
                  <label className="text-xs font-semibold text-slate-700 block mb-1">Target Reference ID</label>
                  <input
                    type="text"
                    className="w-full text-xs p-2 border border-slate-300 rounded bg-white"
                    placeholder={
                      reportScope === 'incident'
                        ? 'e.g. IDG-INC-20261103-XXXX'
                        : reportScope === 'alert'
                        ? 'e.g. alt_doc_1'
                        : 'Optional reference ID'
                    }
                    value={reportTargetId}
                    onChange={(e) => setReportTargetId(e.target.value)}
                  />
                </div>

                <div>
                  <label className="text-xs font-semibold text-slate-700 block mb-1">Export Format</label>
                  <select
                    className="w-full text-xs p-2 border border-slate-300 rounded bg-white"
                    value={reportFormat}
                    onChange={(e) => setReportFormat(e.target.value as any)}
                  >
                    <option value="pdf">Official Dossier (PDF)</option>
                    <option value="json">Machine-Readable IOCs (JSON)</option>
                    <option value="csv">Event Timeline Ledger (CSV)</option>
                  </select>
                </div>

                <div className="flex items-end">
                  <InteractiveAction magnetStrength={1.2} className="w-full" disabled={generatingReport}>
                    <Button
                      variant="primary"
                      size="md"
                      className="w-full"
                      icon={<Download size={14} className={generatingReport ? 'animate-spin' : ''} />}
                      onClick={handleGenerateReport}
                      disabled={generatingReport}
                    >
                      {generatingReport ? 'Compiling Report...' : 'Generate Report'}
                    </Button>
                  </InteractiveAction>
                </div>
              </div>

              {/* Generated Reports Table */}
              <h4 className="text-xs font-bold text-slate-800 uppercase tracking-wider mb-2">
                Exported Report Archive ({reportsList.length})
              </h4>

              {loadingReports ? (
                <div className="text-center py-8 text-muted text-xs">Loading report archive...</div>
              ) : reportsList.length === 0 ? (
                <div className="text-center py-8 text-muted text-xs">No reports generated yet. Click 'Generate Report' above.</div>
              ) : (
                <div className="overflow-x-auto border border-slate-200 rounded-lg">
                  <table className="w-full text-left text-xs">
                    <thead className="bg-slate-100 text-slate-700 border-b border-slate-200">
                      <tr>
                        <th className="p-3">Report ID</th>
                        <th className="p-3">Title & Scope</th>
                        <th className="p-3">Format</th>
                        <th className="p-3">File Size</th>
                        <th className="p-3">SHA-256 Digest</th>
                        <th className="p-3">Generated At</th>
                        <th className="p-3 text-right">Download</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-100 bg-white">
                      {reportsList.map((rep) => (
                        <tr key={rep.id} className="hover:bg-slate-50/50">
                          <td className="p-3 font-mono font-bold text-blue whitespace-nowrap">{rep.report_id}</td>
                          <td className="p-3">
                            <div className="font-semibold text-slate-900">{rep.title}</div>
                            <span className="text-[10px] text-muted uppercase tracking-wider">{rep.report_scope.replace('_', ' ')}</span>
                          </td>
                          <td className="p-3 whitespace-nowrap">
                            <span className="px-2 py-0.5 rounded text-[10px] font-mono bg-slate-100 text-slate-800 border">
                              {rep.report_format.toUpperCase()}
                            </span>
                          </td>
                          <td className="p-3 text-muted whitespace-nowrap">
                            {(rep.file_size / 1024).toFixed(1)} KB
                          </td>
                          <td className="p-3">
                            <code className="text-[11px] font-mono text-slate-700 bg-slate-50 px-1.5 py-0.5 rounded border border-slate-200">
                              {rep.integrity_hash.slice(0, 16)}...
                            </code>
                          </td>
                          <td className="p-3 text-muted whitespace-nowrap">{rep.generated_at}</td>
                          <td className="p-3 text-right whitespace-nowrap">
                            <a
                              href={`/api/v1/reports/${rep.report_id}/download`}
                              className="px-2.5 py-1 text-xs bg-blue-600 text-white font-medium rounded hover:bg-blue-700 shadow-sm inline-flex items-center gap-1 transition-colors"
                              download
                            >
                              <Download size={12} />
                              <span>Download</span>
                            </a>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </CardBody>
          </Card>

          {/* Statutory & Technical Disclosures Banner */}
          <div className="p-4 bg-slate-50 border border-slate-200 rounded-lg text-xs text-slate-600 space-y-1.5">
            <div className="font-bold text-slate-800 flex items-center gap-1.5 mb-1">
              <ShieldAlert size={14} className="text-blue" />
              <span>METHODOLOGY & STATUTORY LIMITATION DISCLOSURES</span>
            </div>
            <p>1. Heuristic Risk Notice: Detection models, OCR evaluations, and spectral analyses represent probabilistic risk screening heuristics, not conclusive judicial proof of fraud or forgery.</p>
            <p>2. Evidence Integrity: A matching SHA-256 checksum verifies file integrity against the registered database hash; it does not certify the authenticity of the underlying original document.</p>
            <p>3. Relationship Classification: Directly linked associations establish direct database or identifier matches; temporal associations indicate proximate occurrence and must be validated through manual review.</p>
            <p>4. Partial Assessments: Security assessments evaluating fewer than 5 active modules are provisional and do not represent a complete security audit.</p>
          </div>
        </div>
      )}
    </PageTransition>
  );
};

import React, { useState, useEffect } from 'react';
import { Card, CardHeader, CardBody } from '../components/common/Card';
import { Badge } from '../components/common/Badge';
import {
  Shield,
  ShieldCheck,
  AlertTriangle,
  CheckCircle2,
  Clock,
  RefreshCw,
  Layers,
  ArrowRight,
  Zap,
  Lock,
  CreditCard,
  UserCheck,
  Fingerprint,
  FileCheck,
  Camera,
  Eye,
  History,
  HelpCircle,
  ChevronDown,
  ChevronUp
} from 'lucide-react';
import {
  UnifiedRiskOverviewData,
  UnifiedRiskAssessmentSnapshot,
  UnifiedRiskSignal,
  UnifiedRiskEvidenceCorrelation,
  UnifiedModuleCoverageItem,
  NavigationItemKey
} from '../types';
import {
  fetchUnifiedRiskOverview,
  triggerUnifiedRiskAssessment,
  fetchUnifiedRiskHistory,
  fetchUnifiedRiskSignals,
  fetchUnifiedRiskCorrelations
} from '../services/api';
import PageTransition from '../components/common/PageTransition';
import SpotlightCard from '../components/SpotlightCard';
import Counter from '../components/Counter';
import Magnet from '../components/Magnet';

interface UnifiedRiskViewProps {
  onNavigate?: (tab: NavigationItemKey) => void;
}

export const UnifiedRiskView: React.FC<UnifiedRiskViewProps> = ({ onNavigate }) => {
  const [loading, setLoading] = useState<boolean>(true);
  const [reassessing, setReassessing] = useState<boolean>(false);
  const [overview, setOverview] = useState<UnifiedRiskOverviewData | null>(null);
  const [history, setHistory] = useState<UnifiedRiskAssessmentSnapshot[]>([]);
  const [signals, setSignals] = useState<UnifiedRiskSignal[]>([]);
  const [correlations, setCorrelations] = useState<UnifiedRiskEvidenceCorrelation[]>([]);
  const [selectedAssessmentId, setSelectedAssessmentId] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [activeTab, setActiveTab] = useState<'signals' | 'correlations' | 'history'>('signals');
  const [expandedSignals, setExpandedSignals] = useState<Record<string, boolean>>({});

  const loadData = async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await fetchUnifiedRiskOverview();
      if (res.error) {
        setError(res.error);
      } else if (res.data) {
        setOverview(res.data);
        const currentId = res.data.assessment?.assessment_id;
        if (currentId) {
          setSelectedAssessmentId(currentId);
          // Load signals and correlations for current assessment
          const [sigRes, corrRes, histRes] = await Promise.all([
            fetchUnifiedRiskSignals(currentId),
            fetchUnifiedRiskCorrelations(currentId),
            fetchUnifiedRiskHistory(10)
          ]);
          if (sigRes.data) setSignals(sigRes.data);
          if (corrRes.data) setCorrelations(corrRes.data);
          if (histRes.data) setHistory(histRes.data);
        }
      }
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : 'Failed to load risk assessment data.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadData();
  }, []);

  const handleReassess = async () => {
    setReassessing(true);
    setError(null);
    try {
      const res = await triggerUnifiedRiskAssessment();
      if (res.error) {
        setError(res.error);
      } else {
        await loadData();
      }
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : 'Re-assessment failed.');
    } finally {
      setReassessing(false);
    }
  };

  const handleSelectHistorical = async (assessment: UnifiedRiskAssessmentSnapshot) => {
    setSelectedAssessmentId(assessment.assessment_id);
    const [sigRes, corrRes] = await Promise.all([
      fetchUnifiedRiskSignals(assessment.assessment_id),
      fetchUnifiedRiskCorrelations(assessment.assessment_id)
    ]);
    if (sigRes.data) setSignals(sigRes.data);
    if (corrRes.data) setCorrelations(corrRes.data);
  };

  const toggleSignalExpand = (sigId: string) => {
    setExpandedSignals(prev => ({ ...prev, [sigId]: !prev[sigId] }));
  };

  const assessment = overview?.assessment;
  const coverage = overview?.module_coverage || {};

  const getTierBadge = (tier: string) => {
    switch (tier) {
      case 'critical':
        return <Badge variant="critical" size="md">CRITICAL RISK</Badge>;
      case 'high':
        return <Badge variant="warning" size="md">HIGH RISK</Badge>;
      case 'moderate':
        return <Badge variant="warning" size="md">MODERATE RISK</Badge>;
      case 'low':
        return <Badge variant="safe" size="md">LOW RISK</Badge>;
      default:
        return <Badge variant="info" size="md">INSUFFICIENT DATA</Badge>;
    }
  };

  const getCoverageBadge = (status: string) => {
    switch (status) {
      case 'evaluated':
      case 'evaluated_actionable':
        return <span className="status-pill status-pill-active">Evaluated (Actionable)</span>;
      case 'evaluated_clean':
        return <span className="status-pill status-pill-active" style={{ background: '#ecfdf5', color: '#065f46' }}>Evaluated (Clean)</span>;
      case 'never_assessed':
        return <span className="status-pill status-pill-inactive">Never Assessed</span>;
      case 'stale':
        return <span className="status-pill status-pill-stale">Stale (&gt;90d)</span>;
      case 'synthetic_only':
        return <span className="status-pill status-pill-inconclusive" style={{ background: '#f5f3ff', color: '#6d28d9' }}>Synthetic Only</span>;
      case 'inconclusive':
        return <span className="status-pill status-pill-inconclusive">Inconclusive Baseline</span>;
      default:
        return <span className="status-pill status-pill-inactive">Unavailable</span>;
    }
  };

  const moduleMeta: Record<string, { title: string; navKey?: NavigationItemKey; icon: React.ReactNode }> = {
    account_security: { title: 'Account Security', navKey: 'account-security', icon: <Lock size={18} className="icon-blue" /> },
    payment_fraud: { title: 'Payment Fraud', navKey: 'payment-fraud', icon: <CreditCard size={18} className="icon-emerald" /> },
    identity_exposure: { title: 'Identity Exposure', navKey: 'identity-theft', icon: <UserCheck size={18} className="icon-purple" /> },
    phishing_detection: { title: 'Phishing Detection', navKey: 'phishing-detection', icon: <Zap size={18} className="icon-amber" /> },
    document_verification: { title: 'Document Verification', navKey: 'document-verification', icon: <FileCheck size={18} className="icon-blue" /> },
    face_verification: { title: 'Face Verification', navKey: 'face-verification', icon: <Fingerprint size={18} className="icon-teal" /> },
    deepfake_detection: { title: 'Deepfake Screening', navKey: 'deepfake-detection', icon: <Camera size={18} className="icon-rose" /> },
    privacy_protection: { title: 'Privacy Protection', navKey: 'privacy-protection', icon: <Eye size={18} className="icon-indigo" /> },
  };

  if (loading) {
    return (
      <div className="module-page-container">
        <div className="loading-state-card">
          <RefreshCw className="animate-spin icon-blue mb-3" size={32} />
          <h3>Synthesizing Unified Cross-Module Risk Intelligence...</h3>
          <p className="text-muted">Ingesting normalized telemetry from all 8 detection and protection engines.</p>
        </div>
      </div>
    );
  }

  return (
    <PageTransition className="module-page-container">
      {/* Module Title Banner */}
      <div className="module-banner-header header-gradient-risk">
        <div className="module-meta-group">
          <Badge variant="info" size="md">Module 09</Badge>
          <span className="module-workflow-tag">CROSS-MODULE RISK INTELLIGENCE</span>
          <span className="module-status-tag">Evidence-Based Fusion v1</span>
          <span className="module-policy-tag">Policy {assessment?.policy_version || 'v1.0.0'}</span>
        </div>
        <div className="banner-title-row">
          <div>
            <h1 className="page-heading">Unified Explainable AI Risk Assessment Engine</h1>
            <p className="page-subheading">
              Evidence-based multi-domain fusion aggregating live telemetry from all eight operational modules.
              Deterministic attribution, cross-module threat chains, and zero fabricated risk scores.
            </p>
          </div>
          <Magnet magnetStrength={1.5} padding={25}>
            <button
              onClick={handleReassess}
              disabled={reassessing}
              className="btn btn-primary btn-reassess"
            >
              <RefreshCw size={16} className={reassessing ? 'animate-spin' : ''} />
              <span>{reassessing ? 'Assessing...' : 'Run On-Demand Assessment'}</span>
            </button>
          </Magnet>
        </div>
      </div>

      {error && (
        <div className="alert-banner alert-banner-danger mb-4">
          <AlertTriangle size={18} />
          <span>{error}</span>
        </div>
      )}

      {/* SECTION A: Overall Posture & Screening Score */}
      <div className="unified-posture-grid mb-4">
        <Card className="unified-score-card">
          <CardHeader
            icon={<Shield size={20} className="icon-blue" />}
            title="Unified Identity Security Screening Score"
            subtitle={`Deterministic, evidence-based cross-module risk fusion (Snapshot: ${assessment?.assessment_id || 'N/A'})`}
          />
          <CardBody>
            <div className="score-display-box">
              {assessment?.status === 'insufficient_data' ? (
                <div className="score-insufficient-box">
                  <div className="insufficient-badge">--</div>
                  <div className="score-meta">
                    <span className="score-label">Baseline Inconclusive</span>
                    <Badge variant="info" size="md">INSUFFICIENT DATA</Badge>
                    <span className="score-status-label text-muted">
                      Score: <strong>null</strong> (Insufficient telemetry)
                    </span>
                  </div>
                </div>
              ) : assessment?.status === 'partial' ? (
                <div className="score-active-box">
                  <div className={`score-circle score-circle-${assessment?.risk_tier || 'low'}`}>
                    <span className="score-number"><Counter value={assessment && assessment.risk_score !== null ? Math.round(assessment.risk_score) : 0} /></span>
                    <span className="score-max">/100</span>
                  </div>
                  <div className="score-meta">
                    <span className="score-label">Provisional Screening Score</span>
                    {getTierBadge(assessment?.risk_tier || 'low')}
                    <span className="score-status-label" style={{ color: '#d97706' }}>
                      Status: <strong>PROVISIONAL (PARTIAL COVERAGE)</strong>
                    </span>
                  </div>
                </div>
              ) : (
                <div className="score-active-box">
                  <div className={`score-circle score-circle-${assessment?.risk_tier || 'low'}`}>
                    <span className="score-number"><Counter value={assessment && assessment.risk_score !== null ? Math.round(assessment.risk_score) : 0} /></span>
                    <span className="score-max">/100</span>
                  </div>
                  <div className="score-meta">
                    <span className="score-label">Screening Score (Evaluated)</span>
                    {getTierBadge(assessment?.risk_tier || 'low')}
                    <span className="score-status-label">
                      Status: <strong>EVALUATED</strong>
                    </span>
                  </div>
                </div>
              )}

              <div className="narrative-box">
                <p className="narrative-text">{assessment?.summary_narrative}</p>
                <div className="narrative-stats">
                  <span><Clock size={14} className="inline mr-1" /> Evaluated: {assessment?.evaluated_at ? new Date(assessment.evaluated_at).toLocaleString() : 'Just now'}</span>
                  <span><Layers size={14} className="inline mr-1" /> Signals: {signals.length} analyzed</span>
                  <span><AlertTriangle size={14} className="inline mr-1" /> Active Threats: {assessment?.total_active_threats || 0}</span>
                </div>
              </div>
            </div>
          </CardBody>
        </Card>

        {/* Quick Remediation / Top Action Box */}
        <Card className="top-action-card">
          <CardHeader
            icon={<Zap size={20} className="icon-amber" />}
            title="Prescriptive Remediation Action"
            subtitle="Highest-priority security intervention"
          />
          <CardBody>
            {assessment?.recommendations && assessment.recommendations.length > 0 ? (
              <div className="recommendation-hero">
                <div className="recommendation-header">
                  <span className={`rec-priority-badge rec-priority-${assessment.recommendations[0].priority}`}>
                    {assessment.recommendations[0].priority.toUpperCase()} PRIORITY
                  </span>
                  <span className="rec-module-tag">{assessment.recommendations[0].linked_module}</span>
                </div>
                <h4 className="rec-title">{assessment.recommendations[0].title}</h4>
                <p className="rec-action">{assessment.recommendations[0].action}</p>
                <div className="rec-evidence-quote">
                  <HelpCircle size={14} className="inline mr-1 text-muted" />
                  <em>{assessment.recommendations[0].evidence}</em>
                </div>
              </div>
            ) : (
              <div className="clean-state-box">
                <ShieldCheck size={32} className="icon-emerald mb-2" />
                <p className="clean-title">All Systems Operating Cleanly</p>
                <p className="text-muted">No elevated threats or action items currently pending.</p>
              </div>
            )}
          </CardBody>
        </Card>
      </div>

      {/* SECTION B: Eight Module Coverage Cards */}
      <div className="section-title-row mb-2">
        <h3 className="section-title">
          <Layers size={18} className="icon-blue mr-2 inline" />
          Contributing Detection & Protection Engines (8 Modules)
        </h3>
        <span className="text-muted text-sm">Real-time telemetry and domain coverage status</span>
      </div>

      <div className="module-coverage-grid mb-4">
        {Object.entries(moduleMeta).map(([modKey, meta]) => {
          const item: UnifiedModuleCoverageItem = coverage[modKey] || {
            status: 'unavailable',
            record_count: 0,
            actionable_count: 0,
            last_activity_at: null,
            coverage_notes: 'Module telemetry unavailable.'
          };

          return (
            <SpotlightCard key={modKey} spotlightColor="rgba(99, 102, 241, 0.12)">
              <div className={`module-coverage-card coverage-card-${item.status}`} style={{ border: 'none', background: 'transparent' }}>
                <div className="coverage-card-header">
                  <div className="coverage-card-title">
                    {meta.icon}
                    <span>{meta.title}</span>
                  </div>
                  {getCoverageBadge(item.status)}
                </div>
                <div className="coverage-card-body">
                  <div className="coverage-stat-row">
                    <span className="stat-label">Records Analyzed:</span>
                    <span className="stat-val">{item.record_count}</span>
                  </div>
                  <div className="coverage-stat-row">
                    <span className="stat-label">Actionable Signals:</span>
                    <span className={`stat-val ${item.actionable_count > 0 ? 'text-amber' : ''}`}>
                      {item.actionable_count}
                    </span>
                  </div>
                  <p className="coverage-notes">{item.coverage_notes}</p>
                </div>
                <div className="coverage-card-footer">
                  <span className="coverage-last-seen">
                    {item.last_activity_at ? `Activity: ${new Date(item.last_activity_at).toLocaleDateString()}` : 'No prior events'}
                  </span>
                  {meta.navKey && onNavigate && (
                    <button
                      onClick={() => onNavigate(meta.navKey!)}
                      className="btn-card-link"
                      title={`Open ${meta.title}`}
                    >
                      <span>Inspect</span>
                      <ArrowRight size={12} className="inline ml-1" />
                    </button>
                  )}
                </div>
              </div>
            </SpotlightCard>
          );
        })}
      </div>

      {/* SECTION C & D: Intelligence Breakdown & Cross-Module Correlations */}
      <Card className="mb-4">
        <CardHeader
          icon={<History size={20} className="icon-blue" />}
          title="Evidence & Intelligence Ledger"
          subtitle="Inspect normalized signals, cross-domain threat chains, or historical snapshots"
        >
          <div className="tabs-header-group">
            <button
              className={`btn-tab ${activeTab === 'signals' ? 'btn-tab-active' : ''}`}
              onClick={() => setActiveTab('signals')}
            >
              Normalized Signals ({signals.length})
            </button>
            <button
              className={`btn-tab ${activeTab === 'correlations' ? 'btn-tab-active' : ''}`}
              onClick={() => setActiveTab('correlations')}
            >
              Correlated Threat Chains ({correlations.length})
            </button>
            <button
              className={`btn-tab ${activeTab === 'history' ? 'btn-tab-active' : ''}`}
              onClick={() => setActiveTab('history')}
            >
              Assessment History ({history.length})
            </button>
          </div>
        </CardHeader>
        <CardBody>
          {/* TAB 1: Normalized Signals */}
          {activeTab === 'signals' && (
            <div className="signals-table-container">
              {signals.length === 0 ? (
                <div className="empty-state-box">
                  <CheckCircle2 size={32} className="icon-emerald mb-2" />
                  <p>No actionable or informational signals recorded for this assessment.</p>
                </div>
              ) : (
                <div className="signals-list">
                  {signals.map(sig => {
                    const isExpanded = !!expandedSignals[sig.signal_id];
                    return (
                      <div key={sig.signal_id} className={`signal-row signal-severity-${sig.severity}`}>
                        <div className="signal-main-header" onClick={() => toggleSignalExpand(sig.signal_id)}>
                          <div className="signal-info-group">
                            <span className={`signal-severity-tag severity-${sig.severity}`}>
                              {sig.severity.toUpperCase()}
                            </span>
                            <span className="signal-module-tag">{sig.source_module}</span>
                            <h5 className="signal-title">{sig.signal_name}</h5>
                            {sig.is_experimental && (
                              <span className="signal-exp-tag">Experimental Screening</span>
                            )}
                            {sig.is_synthetic && (
                              <span className="signal-synthetic-tag">Synthetic / Excluded</span>
                            )}
                          </div>
                          <div className="signal-score-group">
                            <span className="signal-pts">
                              {sig.score_contribution > 0 ? `+${sig.score_contribution.toFixed(1)} pts` : '0 pts'}
                            </span>
                            <span className={`signal-status-pill status-${sig.signal_status}`}>
                              {sig.signal_status}
                            </span>
                            {isExpanded ? <ChevronUp size={16} /> : <ChevronDown size={16} />}
                          </div>
                        </div>

                        {isExpanded && (
                          <div className="signal-details-drawer">
                            <p className="signal-explanation">{sig.explanation}</p>
                            <div className="signal-meta-grid">
                              <div>
                                <span className="meta-label">Measurement Type:</span>
                                <span className="meta-value">{sig.measurement_type}</span>
                              </div>
                              <div>
                                <span className="meta-label">Measurement Direction:</span>
                                <span className="meta-value">{sig.measurement_direction}</span>
                              </div>
                              <div>
                                <span className="meta-label">Source Record:</span>
                                <span className="meta-value">{sig.source_record_type} ({sig.source_record_id})</span>
                              </div>
                              <div>
                                <span className="meta-label">Observed At:</span>
                                <span className="meta-value">{new Date(sig.observed_at).toLocaleString()}</span>
                              </div>
                            </div>
                            {sig.evidence_references && Object.keys(sig.evidence_references).length > 0 && (
                              <div className="signal-evidence-json">
                                <span className="meta-label">Evidence References:</span>
                                <pre>{JSON.stringify(sig.evidence_references, null, 2)}</pre>
                              </div>
                            )}
                          </div>
                        )}
                      </div>
                    );
                  })}
                </div>
              )}
            </div>
          )}

          {/* TAB 2: Correlated Threat Chains */}
          {activeTab === 'correlations' && (
            <div className="correlations-container">
              {correlations.length === 0 ? (
                <div className="empty-state-box">
                  <ShieldCheck size={32} className="icon-emerald mb-2" />
                  <h4>No Cross-Module Threat Chains Detected</h4>
                  <p className="text-muted">
                    No multi-domain attack patterns (such as correlated credential exposures followed by unauthorized logins,
                    or biometric mismatches on suspicious documents) were observed within matching temporal windows.
                  </p>
                </div>
              ) : (
                <div className="correlations-list">
                  {correlations.map(corr => (
                    <div key={corr.correlation_id} className={`correlation-card severity-${corr.severity}`}>
                      <div className="correlation-card-header">
                        <div className="correlation-title-box">
                          <span className={`correlation-rule-id`}>{corr.correlation_rule_id}</span>
                          <h4 className="correlation-title">{corr.rule_title}</h4>
                        </div>
                        <div className="correlation-boost-box">
                          <Badge variant={corr.severity === 'critical' ? 'critical' : 'warning'} size="md">
                            {corr.severity.toUpperCase()}
                          </Badge>
                          <span className="boost-tag">+{corr.risk_boost.toFixed(0)} Risk Boost</span>
                        </div>
                      </div>
                      <p className="correlation-explanation">{corr.explanation}</p>
                      <div className="contributing-modules-row">
                        <span className="text-xs text-muted mr-2">Fused Modules:</span>
                        {corr.contributing_modules.map(mod => (
                          <span key={mod} className="module-fusion-pill">{mod}</span>
                        ))}
                        {corr.relationship_type && (
                          <span
                            className="module-fusion-pill"
                            style={{
                              background: (corr.relationship_type === 'directly_linked_association' || corr.relationship_type === 'causal_relationship') ? '#eff6ff' : '#f8fafc',
                              color: (corr.relationship_type === 'directly_linked_association' || corr.relationship_type === 'causal_relationship') ? '#1d4ed8' : '#64748b',
                              border: '1px solid currentColor'
                            }}
                          >
                            {(corr.relationship_type === 'directly_linked_association' || corr.relationship_type === 'causal_relationship') ? 'Directly Linked Association' : 'Temporal Association'}
                          </span>
                        )}
                        {corr.relationship_confidence_category && (
                          <span className="text-xs text-muted ml-2">
                            Confidence: <strong>{corr.relationship_confidence_category.toUpperCase()}</strong>
                          </span>
                        )}
                      </div>
                      {corr.contributing_event_ids && corr.contributing_event_ids.length > 0 && (
                        <div className="text-xs text-muted mt-1 mb-2">
                          <span>Contributing Event IDs: </span>
                          <code>{corr.contributing_event_ids.join(', ')}</code>
                        </div>
                      )}
                      {corr.evidence_references && Object.keys(corr.evidence_references).length > 0 && (
                        <div className="correlation-evidence-box">
                          <span className="meta-label">Linked Evidence Identifiers:</span>
                          <pre>{JSON.stringify(corr.evidence_references, null, 2)}</pre>
                        </div>
                      )}
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}

          {/* TAB 3: Historical Snapshots */}
          {activeTab === 'history' && (
            <div className="history-table-container">
              {history.length === 0 ? (
                <div className="empty-state-box">
                  <Clock size={32} className="icon-blue mb-2" />
                  <p>No historical assessment runs recorded yet.</p>
                </div>
              ) : (
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Evaluated At</th>
                      <th>Assessment ID</th>
                      <th>Status</th>
                      <th>Risk Score</th>
                      <th>Tier</th>
                      <th>Signals Analyzed</th>
                      <th>Active Threats</th>
                      <th>Actions</th>
                    </tr>
                  </thead>
                  <tbody>
                    {history.map(h => (
                      <tr
                        key={h.assessment_id}
                        className={h.assessment_id === selectedAssessmentId ? 'row-selected' : ''}
                      >
                        <td>{new Date(h.evaluated_at).toLocaleString()}</td>
                        <td className="font-mono text-xs">{h.assessment_id}</td>
                        <td>
                          <span className={`status-pill status-pill-${h.status}`}>{h.status}</span>
                        </td>
                        <td className="font-semibold">
                          {h.risk_score !== null ? `${Math.round(h.risk_score)}/100` : 'N/A'}
                        </td>
                        <td>{getTierBadge(h.risk_tier)}</td>
                        <td>{h.total_signals_analyzed}</td>
                        <td>{h.total_active_threats}</td>
                        <td>
                          <button
                            onClick={() => handleSelectHistorical(h)}
                            className="btn btn-secondary btn-sm"
                          >
                            View
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </div>
          )}
        </CardBody>
      </Card>

      {/* SECTION E: Prescriptive Recommendations List */}
      <Card>
        <CardHeader
          icon={<ShieldCheck size={20} className="icon-emerald" />}
          title="Prescriptive Security Recommendations"
          subtitle="Actionable, evidence-linked remediation roadmap"
        />
        <CardBody>
          {assessment?.recommendations && assessment.recommendations.length > 0 ? (
            <div className="recommendations-grid">
              {assessment.recommendations.map(rec => (
                <div key={rec.recommendation_id} className={`recommendation-item priority-${rec.priority}`}>
                  <div className="rec-item-header">
                    <span className={`rec-priority-badge rec-priority-${rec.priority}`}>
                      {rec.priority.toUpperCase()}
                    </span>
                    <span className="rec-module-tag">{rec.linked_module}</span>
                  </div>
                  <h4 className="rec-item-title">{rec.title}</h4>
                  <p className="rec-item-action">{rec.action}</p>
                  <div className="rec-item-evidence">
                    <HelpCircle size={14} className="inline mr-1 text-muted" />
                    <span>Evidence: {rec.evidence}</span>
                  </div>
                </div>
              ))}
            </div>
          ) : (
            <p className="text-muted">No recommendations generated.</p>
          )}
        </CardBody>
      </Card>
    </PageTransition>
  );
};

export default UnifiedRiskView;

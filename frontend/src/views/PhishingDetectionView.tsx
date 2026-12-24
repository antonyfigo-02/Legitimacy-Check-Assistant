import React, { useState, useEffect } from 'react';
import { Card, CardHeader, CardBody } from '../components/common/Card';
import { Badge } from '../components/common/Badge';
import { Button } from '../components/common/Button';
import { RiskScoreIndicator } from '../components/common/RiskScoreIndicator';
import {
  Link2,
  MessageSquare,
  QrCode,
  ShieldAlert,
  Search,
  AlertTriangle,
  RotateCw,
  CheckCircle2,
  Database,
  History,
  Info
} from 'lucide-react';
import { ApiPhishingScanRecord } from '../types';
import { scanPhishingContent, fetchPhishingHistory } from '../services/api';
import PageTransition from '../components/common/PageTransition';
import SpotlightCard from '../components/SpotlightCard';
import StatusMark from '../components/StatusMark';
import Magnet from '../components/Magnet';

interface PresetPayload {
  label: string;
  type: 'url' | 'sms' | 'email' | 'qr_code';
  content: string;
  category: string;
}

const PRESET_PAYLOADS: PresetPayload[] = [
  {
    label: 'Spoofed Bank Portal',
    type: 'url',
    content: 'http://chase-security-verify.xyz/login',
    category: 'Brand Impersonation & High-Abuse TLD'
  },
  {
    label: 'Direct IP Host Phishing',
    type: 'url',
    content: 'http://192.168.1.100/admin-login',
    category: 'IP-Based Obfuscation'
  },
  {
    label: 'Urgent Smishing Scam',
    type: 'sms',
    content: 'URGENT: Your account has been suspended within 24 hours. Enter your password and PIN now to verify.',
    category: 'Urgency & Credential Harvesting'
  },
  {
    label: 'USPS Package Smishing',
    type: 'sms',
    content: 'USPS: Package delivery failed. Reschedule immediately at http://usps-parcel-tracking.xyz/reschedule',
    category: 'Delivery Scam with Embedded Link'
  },
  {
    label: 'Legitimate Safe Website',
    type: 'url',
    content: 'https://www.google.com',
    category: 'Verified Safe Endpoint'
  }
];

export const PhishingDetectionView: React.FC = () => {
  const [scanType, setScanType] = useState<'url' | 'sms' | 'email' | 'qr_code'>('url');
  const [inputVal, setInputVal] = useState<string>('http://chase-security-verify.xyz/login');
  const [validationError, setValidationError] = useState<string | null>(null);
  const [isScanning, setIsScanning] = useState<boolean>(false);
  const [activeResult, setActiveResult] = useState<ApiPhishingScanRecord | null>(null);
  
  // History state from MySQL
  const [history, setHistory] = useState<ApiPhishingScanRecord[]>([]);
  const [isLoadingHistory, setIsLoadingHistory] = useState<boolean>(false);
  const [historyFilter, setHistoryFilter] = useState<'all' | 'critical' | 'warning' | 'safe'>('all');

  const filteredHistory = history.filter((item) => {
    if (historyFilter === 'all') return true;
    if (historyFilter === 'critical') return item.severity === 'critical';
    if (historyFilter === 'warning') return item.severity === 'warning';
    if (historyFilter === 'safe') return item.severity === 'safe';
    return true;
  });

  const loadHistory = async () => {
    setIsLoadingHistory(true);
    const res = await fetchPhishingHistory(15);
    setIsLoadingHistory(false);
    if (res.data) {
      setHistory(res.data);
      if (res.data.length > 0 && !activeResult) {
        setActiveResult(res.data[0]);
      }
    }
  };

  useEffect(() => {
    loadHistory();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const handleRunScan = async () => {
    const trimmed = inputVal.trim();
    if (!trimmed) {
      setValidationError('Please enter a suspicious URL, message body, or QR code destination to analyze.');
      return;
    }
    setValidationError(null);
    setIsScanning(true);

    const res = await scanPhishingContent(scanType, trimmed);
    setIsScanning(false);

    if (res.error) {
      setValidationError(res.error);
    } else if (res.data) {
      setActiveResult(res.data);
      // Prepend to history
      setHistory((prev) => [res.data!, ...prev.filter((item) => item.scan_id !== res.data!.scan_id)]);
    }
  };

  const handleSelectPreset = (preset: PresetPayload) => {
    setScanType(preset.type);
    setInputVal(preset.content);
    setValidationError(null);
  };

  const handleSelectHistoryItem = (item: ApiPhishingScanRecord) => {
    setActiveResult(item);
    setScanType(item.input_type);
    setInputVal(item.sanitized_input);
  };

  const isCritical = activeResult?.severity === 'critical';

  return (
    <PageTransition className="module-page-container">
      {/* Module Title Banner */}
      <div className="module-banner-header header-gradient-pink">
        <div className="module-meta-group">
          <Badge variant="critical" size="md">Module 04</Badge>
          <span className="module-workflow-tag">DETECT & PROTECT</span>
          <span className="module-status-tag">Live MySQL 8 API Engine</span>
        </div>
        <h1 className="page-heading">Phishing & Deceptive Communication Detection</h1>
        <p className="page-subheading">
          Real-time explainable security inspection evaluating suspicious URLs, Punycode lookalikes, IP hosts,
          urgent smishing language, and deceptive links stored directly in MySQL.
        </p>
      </div>

      <div className="module-two-col-layout">
        {/* Left Column: Input Form & Sample Chooser */}
        <div className="col-controls">
          <Card>
            <CardHeader
              icon={<Search size={20} className="icon-blue" />}
              title="Scanner Ingestion Console"
              subtitle="Submit a target communication payload for immediate security analysis"
            />
            <CardBody>
              {/* Type Switcher */}
              <div className="input-type-tabs">
                <button
                  className={`type-tab ${scanType === 'url' ? 'active' : ''}`}
                  onClick={() => { setScanType('url'); setValidationError(null); }}
                  type="button"
                >
                  <Link2 size={15} />
                  <span>URL Scan</span>
                </button>
                <button
                  className={`type-tab ${scanType === 'sms' ? 'active' : ''}`}
                  onClick={() => { setScanType('sms'); setValidationError(null); }}
                  type="button"
                >
                  <MessageSquare size={15} />
                  <span>SMS Text</span>
                </button>
                <button
                  className={`type-tab ${scanType === 'email' ? 'active' : ''}`}
                  onClick={() => { setScanType('email'); setValidationError(null); }}
                  type="button"
                >
                  <MessageSquare size={15} />
                  <span>Email Content</span>
                </button>
                <button
                  className={`type-tab ${scanType === 'qr_code' ? 'active' : ''}`}
                  onClick={() => { setScanType('qr_code'); setValidationError(null); }}
                  type="button"
                >
                  <QrCode size={15} />
                  <span>QR Destination</span>
                </button>
              </div>

              {/* Text Input / Textarea */}
              <div className="scanner-input-container">
                <label className="ds-label">
                  {scanType === 'url'
                    ? 'Target URL to inspect (will never be auto-opened):'
                    : scanType === 'qr_code'
                    ? 'Decoded QR Destination URL:'
                    : 'Suspicious Message Body / Headers:'}
                </label>
                <textarea
                  className="scanner-textarea"
                  rows={4}
                  value={inputVal}
                  onChange={(e) => {
                    setInputVal(e.target.value);
                    if (validationError) setValidationError(null);
                  }}
                  placeholder={
                    scanType === 'url'
                      ? 'https://example.com/login or bare hostname'
                      : 'Paste SMS or email body content...'
                  }
                />
              </div>

              {validationError && (
                <div className="scan-validation-error">
                  <AlertTriangle size={15} />
                  <span>{validationError}</span>
                </div>
              )}

              {isScanning && (
                <div style={{ padding: '10px 14px', background: '#F0F9FF', border: '1px solid #BAE6FD', borderRadius: 8, display: 'flex', alignItems: 'center', gap: 10, marginTop: 12 }}>
                  <StatusMark status="running" />
                  <span style={{ fontSize: '0.8125rem', color: '#0369A1', fontWeight: 500 }}>
                    Executing multi-factor phishing inspection (reputation, homograph, heuristic checks)...
                  </span>
                </div>
              )}

              <div style={{ marginTop: '12px' }}>
                <Magnet magnetStrength={1.5} padding={25}>
                  <Button
                    variant="primary"
                    size="md"
                    onClick={handleRunScan}
                    loading={isScanning}
                    icon={<Search size={16} />}
                  >
                    {isScanning ? 'Executing Security Analysis...' : 'Scan for Phishing Threats'}
                  </Button>
                </Magnet>
              </div>

              {/* Preset Chooser */}
              <div className="sample-records-selector">
                <span className="sample-heading">Load verified test scenarios:</span>
                <div className="sample-btn-stack">
                  {PRESET_PAYLOADS.map((preset, idx) => (
                    <button
                      key={idx}
                      className={`sample-select-btn ${inputVal === preset.content ? 'active' : ''}`}
                      onClick={() => handleSelectPreset(preset)}
                      disabled={isScanning}
                      type="button"
                    >
                      {preset.type === 'url' ? <Link2 size={16} /> : <MessageSquare size={16} />}
                      <div className="sample-btn-info">
                        <span className="sample-doc-name">{preset.label}</span>
                        <span className="sample-doc-meta text-truncate">{preset.category}</span>
                      </div>
                      <Badge variant={preset.label.includes('Safe') ? 'safe' : 'critical'} size="sm">
                        {preset.type.toUpperCase()}
                      </Badge>
                    </button>
                  ))}
                </div>
              </div>
            </CardBody>
          </Card>

          {/* Database History Card */}
          <Card style={{ marginTop: '16px' }}>
            <CardHeader
              icon={<History size={18} className="icon-blue" />}
              title="Recent Scans in MySQL"
              subtitle="Persisted audit records from phishing_scans table"
              action={
                <Button
                  variant="ghost"
                  size="sm"
                  onClick={loadHistory}
                  loading={isLoadingHistory}
                  icon={<RotateCw size={14} />}
                >
                  Refresh
                </Button>
              }
            />
            <CardBody>
              {/* Filter Pills */}
              <div style={{ display: 'flex', gap: 6, marginBottom: 12, flexWrap: 'wrap' }}>
                {(['all', 'critical', 'warning', 'safe'] as const).map((f) => (
                  <button
                    key={f}
                    type="button"
                    onClick={() => setHistoryFilter(f)}
                    style={{
                      padding: '3px 10px',
                      fontSize: '0.6875rem',
                      fontWeight: 600,
                      borderRadius: 12,
                      border: '1px solid',
                      cursor: 'pointer',
                      borderColor: historyFilter === f ? '#6366F1' : '#CBD5E1',
                      background: historyFilter === f ? '#EEF2FF' : '#FFF',
                      color: historyFilter === f ? '#4F46E5' : '#64748B'
                    }}
                  >
                    {f === 'all' ? `All (${history.length})` : f === 'critical' ? 'Phishing' : f === 'warning' ? 'Suspicious' : 'Safe'}
                  </button>
                ))}
              </div>

              {filteredHistory.length === 0 ? (
                <div style={{ padding: '16px', textAlign: 'center', color: '#64748B', fontSize: '0.8125rem' }}>
                  <Database size={24} style={{ margin: '0 auto 8px', opacity: 0.5 }} />
                  <p>{history.length === 0 ? 'No historical scans found in database yet.' : 'No scans match the selected filter.'}</p>
                  <p style={{ fontSize: '0.75rem', color: '#94A3B8' }}>Run a scan above to create your first persistent record.</p>
                </div>
              ) : (
                <div style={{ maxHeight: '280px', overflowY: 'auto' }}>
                  <table className="history-mini-table">
                    <thead>
                      <tr>
                        <th>Type</th>
                        <th>Target Preview</th>
                        <th>Score</th>
                        <th>Status</th>
                      </tr>
                    </thead>
                    <tbody>
                      {filteredHistory.map((item) => (
                        <tr
                          key={item.scan_id}
                          className={`history-row-clickable ${activeResult?.scan_id === item.scan_id ? 'history-row-selected' : ''}`}
                          onClick={() => handleSelectHistoryItem(item)}
                        >
                          <td>
                            <Badge variant="neutral" size="sm">
                              {item.input_type.toUpperCase()}
                            </Badge>
                          </td>
                          <td className="text-truncate" style={{ maxWidth: '160px' }} title={item.sanitized_input}>
                            {item.sanitized_input}
                          </td>
                          <td>
                            <span style={{ fontWeight: 600 }}>{item.risk_score}</span>
                          </td>
                          <td>
                            <Badge variant={item.severity} size="sm">
                              {item.classification}
                            </Badge>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </CardBody>
          </Card>
        </div>

        {/* Right Column: Scan Findings & Action Playbook */}
        <div className="col-results">
          {activeResult ? (
            <Card>
              <CardHeader
                icon={<ShieldAlert size={20} className="icon-blue" />}
                title={
                  <div className="doc-title-row">
                    <span>Threat Classification: {activeResult.threat_category}</span>
                    <Badge variant={activeResult.severity} size="md" dot>
                      {activeResult.classification.toUpperCase()}
                    </Badge>
                  </div>
                }
                subtitle={`Scan ID: ${activeResult.scan_id} · Timestamp: ${new Date(activeResult.created_at).toLocaleString()}`}
              />

              <CardBody>
                <div className="phishing-results-body">
                  {/* Risk Gauge Header wrapped in SpotlightCard */}
                  <SpotlightCard spotlightColor="rgba(236, 72, 153, 0.15)">
                    <div className={`metric-box ${isCritical ? 'metric-critical' : activeResult.severity === 'warning' ? 'metric-warning' : 'metric-safe'}`} style={{ border: 'none', background: 'transparent' }}>
                      <div className="metric-box-header">
                        <span className="metric-label">Composite Phishing Risk Score</span>
                        <RiskScoreIndicator score={activeResult.risk_score} variant="pill" size="md" />
                      </div>
                      <div className="metric-value">
                        {activeResult.risk_score} / 100
                      </div>
                      <div className="metric-caption">
                        {activeResult.classification === 'Critical' || activeResult.classification === 'High'
                          ? 'Elevated risk of deceptive credential harvesting or social engineering'
                          : activeResult.classification === 'Medium'
                          ? 'Elevated caution advised: Suspicious attributes detected'
                          : activeResult.classification === 'Inconclusive'
                          ? 'Evaluation inconclusive: Input lacks sufficient evaluatable data'
                          : 'No suspicious markers detected in evaluated input'}
                      </div>
                    </div>
                  </SpotlightCard>

                  {/* Sanitized Target Display (NEVER auto-opened) */}
                  <div className="sanitized-target-box">
                    <span className="sanitized-label">Evaluated Target (Sanitized & Defanged):</span>
                    <code className="sanitized-target-code">{activeResult.sanitized_input}</code>
                    <span className="sanitized-note">
                      Safe Sandbox Protocol: Malicious endpoints are defanged with [.] brackets and strictly blocked from execution.
                    </span>
                  </div>

                  {/* Summary Explanation */}
                  <div style={{ marginTop: '14px', padding: '10px 12px', background: '#F8FAFC', borderRadius: '6px', fontSize: '0.8125rem', color: '#334155', border: '1px solid #E2E8F0' }}>
                    <strong>Analysis Summary: </strong>
                    <span>{activeResult.explanation}</span>
                  </div>

                  {/* Detailed Detected Indicators */}
                  <h4 className="sub-section-title" style={{ marginTop: '16px' }}>
                    Detected Indicators ({activeResult.indicators.length}):
                  </h4>

                  {activeResult.indicators.length === 0 ? (
                    <div style={{ padding: '12px', background: '#F0FDF4', border: '1px solid #BBF7D0', borderRadius: '6px', display: 'flex', alignItems: 'center', gap: '8px', color: '#166534', fontSize: '0.8125rem' }}>
                      <CheckCircle2 size={16} />
                      <span>Clean Result: All heuristic checks (IP hostname, Punycode, brand spoofing, urgency patterns) passed without flags.</span>
                    </div>
                  ) : (
                    <div className="indicator-cards-list">
                      {activeResult.indicators.map((ind, idx) => (
                        <div key={idx} className="indicator-card-item">
                          <div className="indicator-header-row">
                            <div className="indicator-title-group">
                              <Badge variant={ind.severity} size="sm">
                                {ind.category}
                              </Badge>
                              <span className="indicator-name">{ind.name}</span>
                            </div>
                            <span className="indicator-score-tag">+{ind.score_impact} pts</span>
                          </div>
                          <p className="indicator-explanation">{ind.explanation}</p>
                        </div>
                      ))}
                    </div>
                  )}

                  {/* Action Playbook */}
                  <div className="remediation-playbook-box">
                    <div className="remediation-header">
                      <AlertTriangle size={18} className="text-warning" />
                      <span className="remediation-title">Recommended Protective Actions</span>
                    </div>
                    <div className="action-checklist-list">
                      {activeResult.recommended_actions.map((action, idx) => (
                        <div key={idx} className="action-checklist-item">
                          <CheckCircle2 size={14} style={{ color: '#D97706', marginTop: '2px', flexShrink: 0 }} />
                          <span>{action}</span>
                        </div>
                      ))}
                    </div>
                  </div>
                </div>
              </CardBody>
            </Card>
          ) : (
            <Card>
              <CardBody>
                <div style={{ padding: '32px', textAlign: 'center', color: '#64748B' }}>
                  <Info size={32} style={{ margin: '0 auto 12px', opacity: 0.5 }} />
                  <p style={{ fontWeight: 600, fontSize: '0.9375rem' }}>No Active Scan Selected</p>
                  <p style={{ fontSize: '0.8125rem' }}>Select an item from history or click "Scan for Phishing Threats" to evaluate an endpoint.</p>
                </div>
              </CardBody>
            </Card>
          )}
        </div>
      </div>
    </PageTransition>
  );
};

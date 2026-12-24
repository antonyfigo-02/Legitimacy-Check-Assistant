import React, { useState } from 'react';
import { Modal } from '../common/Modal';
import { Button } from '../common/Button';
import { Badge } from '../common/Badge';
import { RiskScoreIndicator } from '../common/RiskScoreIndicator';
import {
  ScanLine,
  RotateCcw,
  Link2,
  MessageSquare,
  Mail,
  ShieldCheck,
  AlertTriangle,
  ExternalLink
} from 'lucide-react';
import { ApiPhishingScanRecord, NavigationItemKey } from '../../types';
import { scanPhishingContent } from '../../services/api';

interface QuickScannerModalProps {
  isOpen: boolean;
  onClose: () => void;
  onNavigate?: (tab: NavigationItemKey) => void;
}

export const QuickScannerModal: React.FC<QuickScannerModalProps> = ({
  isOpen,
  onClose,
  onNavigate,
}) => {
  const [inputText, setInputText] = useState<string>('');
  const [inputType, setInputType] = useState<'url' | 'sms' | 'email'>('url');
  const [isScanning, setIsScanning] = useState<boolean>(false);
  const [result, setResult] = useState<ApiPhishingScanRecord | null>(null);
  const [scanError, setScanError] = useState<string | null>(null);

  // Pre-configured realistic test payloads that trigger real backend explainable heuristics
  const handleSelectSample = (type: 'url' | 'sms' | 'safe_url') => {
    setResult(null);
    setScanError(null);
    if (type === 'url') {
      setInputType('url');
      setInputText('http://paypa1-security-verification.xyz/account/login?ref=urgent');
    } else if (type === 'sms') {
      setInputType('sms');
      setInputText('URGENT: Your bank account has been suspended! Verify your credentials immediately at http://secure-update-id.top/auth to avoid irreversible account closure.');
    } else {
      setInputType('url');
      setInputText('https://github.com');
    }
  };

  const handleRunScan = async () => {
    const trimmed = inputText.trim();
    if (!trimmed) {
      setScanError('Please enter a URL or message to analyze.');
      return;
    }

    if (trimmed.length > 10000) {
      setScanError('Input exceeds maximum allowed length of 10,000 characters.');
      return;
    }

    setIsScanning(true);
    setScanError(null);

    try {
      // Execute genuine backend explainable phishing analysis
      const res = await scanPhishingContent(inputType, trimmed);
      if (res.error) {
        setScanError(res.error);
        setResult(null);
      } else if (res.data) {
        setResult(res.data);
      }
    } catch (err: unknown) {
      setScanError(err instanceof Error ? err.message : 'Network error connecting to scanning engine.');
      setResult(null);
    } finally {
      setIsScanning(false);
    }
  };

  const handleReset = () => {
    setInputText('');
    setResult(null);
    setScanError(null);
  };

  const handleNavigateToConsole = () => {
    onClose();
    if (onNavigate) {
      onNavigate('phishing-detection');
    }
  };

  const getSeverityBadgeVariant = (severity: string): 'safe' | 'warning' | 'critical' | 'primary' => {
    switch (severity?.toLowerCase()) {
      case 'critical':
        return 'critical';
      case 'high':
      case 'medium':
        return 'warning';
      case 'safe':
      case 'low':
        return 'safe';
      default:
        return 'primary';
    }
  };

  return (
    <Modal
      isOpen={isOpen}
      onClose={onClose}
      title={
        <div className="modal-title-with-icon">
          <ScanLine size={20} className="icon-blue" />
          <span>Real-Time Threat Scanner</span>
        </div>
      }
      subtitle="Paste a suspicious URL, SMS, or Email to analyze with IDGuard heuristics & threat intelligence"
      maxWidth="680px"
      footer={
        <div className="scanner-modal-footer">
          <div className="modal-disclaimer">
            <ShieldCheck size={14} className="icon-blue" />
            <span>Connected to live backend engine (POST /api/v1/phishing/scan)</span>
          </div>
          <div className="modal-footer-buttons">
            <Button variant="outline" size="sm" onClick={onClose}>
              Close
            </Button>
            {(result || inputText) && (
              <Button variant="ghost" size="sm" onClick={handleReset} icon={<RotateCcw size={14} />}>
                Reset
              </Button>
            )}
            <Button
              variant="primary"
              size="sm"
              onClick={handleRunScan}
              loading={isScanning}
              disabled={!inputText.trim()}
              icon={<ScanLine size={15} />}
            >
              Analyze Threat
            </Button>
          </div>
        </div>
      }
    >
      <div className="quick-scanner-body">
        {/* Input Format Selector & Sample buttons */}
        <div className="scanner-controls-row">
          <div className="input-type-tabs">
            <button
              className={`type-tab ${inputType === 'url' ? 'active' : ''}`}
              onClick={() => {
                setInputType('url');
                setScanError(null);
              }}
              type="button"
            >
              <Link2 size={14} />
              <span>Web URL</span>
            </button>
            <button
              className={`type-tab ${inputType === 'sms' ? 'active' : ''}`}
              onClick={() => {
                setInputType('sms');
                setScanError(null);
              }}
              type="button"
            >
              <MessageSquare size={14} />
              <span>SMS Message</span>
            </button>
            <button
              className={`type-tab ${inputType === 'email' ? 'active' : ''}`}
              onClick={() => {
                setInputType('email');
                setScanError(null);
              }}
              type="button"
            >
              <Mail size={14} />
              <span>Email Body</span>
            </button>
          </div>

          <div className="sample-chips">
            <span className="sample-label">Test Samples:</span>
            <button
              className="sample-chip chip-critical"
              onClick={() => handleSelectSample('url')}
              type="button"
            >
              Spoofed URL
            </button>
            <button
              className="sample-chip chip-critical"
              onClick={() => handleSelectSample('sms')}
              type="button"
            >
              Smishing SMS
            </button>
            <button
              className="sample-chip chip-safe"
              onClick={() => handleSelectSample('safe_url')}
              type="button"
            >
              Legitimate URL
            </button>
          </div>
        </div>

        {/* Text Area */}
        <div className="scanner-input-container">
          <textarea
            className="scanner-textarea"
            rows={4}
            placeholder={
              inputType === 'url'
                ? 'Enter or paste full URL (e.g., https://paypa1-security-check.xyz/login)...'
                : inputType === 'sms'
                ? 'Enter or paste suspicious SMS text message...'
                : 'Enter or paste suspicious email body text or headers...'
            }
            value={inputText}
            onChange={(e) => {
              setInputText(e.target.value);
              if (scanError) setScanError(null);
            }}
          />
        </div>

        {/* Scan Error Alert */}
        {scanError && (
          <div className="scan-error-banner" style={{
            marginTop: '12px',
            padding: '10px 14px',
            backgroundColor: '#FEF2F2',
            border: '1px solid #F87171',
            borderRadius: '6px',
            color: '#B91C1C',
            fontSize: '0.8125rem',
            display: 'flex',
            alignItems: 'center',
            gap: '8px'
          }}>
            <AlertTriangle size={16} />
            <span>{scanError}</span>
          </div>
        )}

        {/* Genuine Backend Scan Results Card */}
        {result && (
          <div className="scan-result-card" style={{ marginTop: '14px' }}>
            <div className="result-card-header">
              <div className="result-header-left">
                <span className="result-label">Model Classification:</span>
                <span className="result-classification">{result.classification}</span>
                <Badge variant={getSeverityBadgeVariant(result.severity)} size="sm" dot>
                  {result.severity.toUpperCase()}
                </Badge>
              </div>
              <RiskScoreIndicator
                score={result.risk_score}
                variant="pill"
                size="md"
              />
            </div>

            <div className="result-metrics-bar">
              <div className="res-metric">
                <span className="res-metric-name">Risk Score:</span>
                <strong className={`res-metric-val ${result.risk_score > 60 ? 'text-critical' : result.risk_score > 25 ? 'text-warning' : 'text-safe'}`}>
                  {result.risk_score} / 100
                </strong>
              </div>
              <div className="res-metric">
                <span className="res-metric-name">Threat Category:</span>
                <strong>{result.threat_category}</strong>
              </div>
              <div className="res-metric">
                <span className="res-metric-name">Scan Reference:</span>
                <code style={{ fontSize: '0.75rem' }}>{result.scan_id}</code>
              </div>
            </div>

            {/* Sanitized target display (inert, never auto-opened) */}
            <div style={{
              margin: '10px 0',
              padding: '8px 12px',
              backgroundColor: 'var(--color-bg-light)',
              borderRadius: '6px',
              fontSize: '0.75rem',
              color: 'var(--color-text-muted)',
              wordBreak: 'break-all'
            }}>
              <strong>Sanitized Target:</strong> {result.sanitized_input}
            </div>

            {/* Primary Explanation */}
            <p style={{
              fontSize: '0.8125rem',
              lineHeight: 1.4,
              color: 'var(--color-text-main)',
              margin: '8px 0 12px 0'
            }}>
              {result.explanation}
            </p>

            {/* Explainable Attribution Indicators */}
            {result.indicators && result.indicators.length > 0 && (
              <div className="result-factors-section">
                <span className="factors-title">Explainable Indicators Detected ({result.indicators.length}):</span>
                <div className="factors-list">
                  {result.indicators.map((ind, idx) => (
                    <div key={idx} className="factor-item">
                      <div className="factor-header">
                        <span className="factor-name">{ind.name}</span>
                        <Badge
                          variant={
                            ind.severity === 'critical' ? 'critical' :
                            ind.severity === 'warning' ? 'warning' : 'safe'
                          }
                          size="sm"
                        >
                          +{ind.score_impact} PTS • {ind.severity.toUpperCase()}
                        </Badge>
                      </div>
                      <p className="factor-desc">{ind.explanation}</p>
                    </div>
                  ))}
                </div>
              </div>
            )}

            {/* Recommended Actions */}
            {result.recommended_actions && result.recommended_actions.length > 0 && (
              <div style={{ marginTop: '12px' }}>
                <span style={{ fontSize: '0.75rem', fontWeight: 600, color: 'var(--color-text-muted)', textTransform: 'uppercase', letterSpacing: '0.04em' }}>
                  Recommended Remediation:
                </span>
                <ul style={{ margin: '6px 0 0 16px', padding: 0, fontSize: '0.8125rem', color: 'var(--color-text-main)' }}>
                  {result.recommended_actions.map((act, idx) => (
                    <li key={idx} style={{ marginBottom: '4px' }}>{act}</li>
                  ))}
                </ul>
              </div>
            )}

            {/* Link to full console */}
            {onNavigate && (
              <div style={{ marginTop: '14px', paddingTop: '10px', borderTop: '1px solid var(--color-border)', display: 'flex', justifyContent: 'flex-end' }}>
                <button
                  type="button"
                  className="synthetic-link-btn"
                  onClick={handleNavigateToConsole}
                  style={{ display: 'inline-flex', alignItems: 'center', gap: '6px', fontSize: '0.8125rem' }}
                >
                  <span>Open Full Phishing Detection Console</span>
                  <ExternalLink size={13} />
                </button>
              </div>
            )}
          </div>
        )}
      </div>
    </Modal>
  );
};

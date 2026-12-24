import React, { useState, useEffect, useCallback } from 'react';
import { Card, CardHeader, CardBody } from '../components/common/Card';
import { Badge } from '../components/common/Badge';
import { Button } from '../components/common/Button';
import { Table, TableColumn } from '../components/common/Table';
import { RiskScoreIndicator } from '../components/common/RiskScoreIndicator';
import PageTransition from '../components/common/PageTransition';
import SpotlightCard from '../components/SpotlightCard';
import AnimatedMetric from '../components/common/AnimatedMetric';
import {
  CreditCard,
  AlertTriangle,
  CheckCircle2,
  ShieldAlert,
  ShieldCheck,
  FileSpreadsheet,
  Lock,
  Plus,
  UploadCloud,
  Download,
  RefreshCw,
  Trash2,
  X,
  Activity,
  Sliders,
  DollarSign,
  Layers,
  Info
} from 'lucide-react';
import {
  PaymentTransactionRecord,
  PaymentCustomerBaseline,
  PaymentSummaryStats,
  PaymentModelEvaluation
} from '../types';
import {
  analyzePaymentTransaction,
  analyzePaymentBatch,
  fetchPaymentHistory,
  updatePaymentReview,
  deletePaymentTransaction,
  fetchCustomerBaseline,
  fetchPaymentEvaluation,
  downloadPaymentExport,
  AnalyzePaymentPayload
} from '../services/api';

export const PaymentFraudView: React.FC = () => {
  // Main Data States
  const [transactions, setTransactions] = useState<PaymentTransactionRecord[]>([]);
  const [summary, setSummary] = useState<PaymentSummaryStats | null>(null);
  const [baseline, setBaseline] = useState<PaymentCustomerBaseline | null>(null);
  const [evaluation, setEvaluation] = useState<PaymentModelEvaluation | null>(null);
  const [selectedTx, setSelectedTx] = useState<PaymentTransactionRecord | null>(null);

  // Loading & Error States
  const [loading, setLoading] = useState<boolean>(true);
  const [actionLoading, setActionLoading] = useState<boolean>(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [successMsg, setSuccessMsg] = useState<string | null>(null);

  // Filter States
  const [filterClassification, setFilterClassification] = useState<string>('all');
  const [filterReviewStatus, setFilterReviewStatus] = useState<string>('all');
  const [searchQuery, setSearchQuery] = useState<string>('');

  // Modal Visibility States
  const [showManualModal, setShowManualModal] = useState<boolean>(false);
  const [showBatchModal, setShowBatchModal] = useState<boolean>(false);
  const [showBaselineModal, setShowBaselineModal] = useState<boolean>(false);
  const [showDiagnosticsModal, setShowDiagnosticsModal] = useState<boolean>(false);

  // Review Form State
  const [reviewerNotes, setReviewerNotes] = useState<string>('');

  // Manual Transaction Form State
  const [manualForm, setManualForm] = useState<AnalyzePaymentPayload>({
    transaction_reference: '',
    amount: 75.50,
    currency: 'USD',
    merchant_name: 'Online Retailer Store',
    merchant_category: 'general_retail',
    channel: 'card_not_present',
    country_code: 'US',
    is_card_present: false,
    device_reference: 'dev-chrome-mac-8901',
    payment_method: 'credit_card',
    transaction_timestamp: new Date().toISOString()
  });

  // Batch Upload State
  const [batchFile, setBatchFile] = useState<File | null>(null);
  const [batchProgress, setBatchProgress] = useState<string | null>(null);

  // Fetch all payment data
  const loadPaymentData = useCallback(async () => {
    setLoading(true);
    setErrorMsg(null);
    try {
      const [histRes, baseRes, evalRes] = await Promise.all([
        fetchPaymentHistory({
          classification: filterClassification,
          review_status: filterReviewStatus,
          limit: 100
        }),
        fetchCustomerBaseline(),
        fetchPaymentEvaluation()
      ]);

      if (histRes.data) {
        setTransactions(histRes.data.transactions);
        setSummary(histRes.data.summary);
        if (histRes.data.transactions.length > 0) {
          // If no transaction selected or current selection is not in list, select first
          setSelectedTx((prev) => {
            if (!prev) return histRes.data!.transactions[0];
            const found = histRes.data!.transactions.find((t) => t.id === prev.id || t.analysis_id === prev.analysis_id);
            return found || histRes.data!.transactions[0];
          });
        } else {
          setSelectedTx(null);
        }
      } else if (histRes.error) {
        setErrorMsg(histRes.error);
      }

      if (baseRes.data) {
        setBaseline(baseRes.data);
      }

      if (evalRes.data) {
        setEvaluation(evalRes.data);
      }
    } catch (err: unknown) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to connect to payment engine');
    } finally {
      setLoading(false);
    }
  }, [filterClassification, filterReviewStatus]);

  useEffect(() => {
    loadPaymentData();
  }, [loadPaymentData]);

  // Set review notes when selecting a transaction
  useEffect(() => {
    if (selectedTx) {
      setReviewerNotes(selectedTx.reviewer_notes || '');
    }
  }, [selectedTx]);

  // Handle Manual Transaction Submission
  const handleManualSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setActionLoading(true);
    setErrorMsg(null);
    setSuccessMsg(null);

    const payload: AnalyzePaymentPayload = {
      ...manualForm,
      amount: Number(manualForm.amount),
      transaction_timestamp: manualForm.transaction_timestamp || new Date().toISOString()
    };

    const res = await analyzePaymentTransaction(payload);
    setActionLoading(false);

    if (res.data) {
      setSuccessMsg(`Transaction ${res.data.transaction_reference} analyzed (${res.data.classification.toUpperCase()} risk)`);
      setShowManualModal(false);
      setSelectedTx(res.data);
      loadPaymentData();
    } else {
      setErrorMsg(res.error || 'Failed to submit transaction');
    }
  };

  // Quick Preset Helper
  const applyPreset = (preset: 'coffee' | 'velocity' | 'crypto' | 'travel') => {
    const now = new Date();
    if (preset === 'coffee') {
      setManualForm({
        transaction_reference: `TXN-POS-${Math.floor(1000 + Math.random() * 9000)}`,
        amount: 4.75,
        currency: 'USD',
        merchant_name: 'Metro Espresso Bar',
        merchant_category: 'restaurants',
        channel: 'pos_terminal',
        country_code: 'US',
        is_card_present: true,
        device_reference: 'terminal-pos-9921',
        payment_method: 'debit_card',
        transaction_timestamp: now.toISOString()
      });
    } else if (preset === 'velocity') {
      setManualForm({
        transaction_reference: `TXN-RAPID-${Math.floor(1000 + Math.random() * 9000)}`,
        amount: 250.00,
        currency: 'USD',
        merchant_name: 'Digital Vouchers Express',
        merchant_category: 'gift_cards',
        channel: 'card_not_present',
        country_code: 'US',
        is_card_present: false,
        device_reference: 'script-bot-agent',
        payment_method: 'credit_card',
        transaction_timestamp: now.toISOString()
      });
    } else if (preset === 'crypto') {
      setManualForm({
        transaction_reference: `TXN-CRYPTO-${Math.floor(1000 + Math.random() * 9000)}`,
        amount: 4500.00,
        currency: 'USD',
        merchant_name: 'BitExchange Offshore',
        merchant_category: 'cryptocurrency',
        channel: 'card_not_present',
        country_code: 'CY',
        is_card_present: false,
        device_reference: 'tor-exit-node-441',
        payment_method: 'credit_card',
        transaction_timestamp: now.toISOString()
      });
    } else if (preset === 'travel') {
      setManualForm({
        transaction_reference: `TXN-INTL-${Math.floor(1000 + Math.random() * 9000)}`,
        amount: 890.00,
        currency: 'USD',
        merchant_name: 'Shinjuku Camera Mall',
        merchant_category: 'electronics',
        channel: 'pos_terminal',
        country_code: 'JP',
        is_card_present: true,
        device_reference: 'pos-tokyo-11',
        payment_method: 'credit_card',
        transaction_timestamp: now.toISOString()
      });
    }
  };

  // Handle Batch Upload Submission
  const handleBatchSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!batchFile) return;

    setActionLoading(true);
    setBatchProgress('Uploading and parsing transaction batch...');
    setErrorMsg(null);

    const res = await analyzePaymentBatch(batchFile);
    setActionLoading(false);
    setBatchProgress(null);

    if (res.data) {
      setSuccessMsg(`Successfully processed ${res.data.total_processed} transactions: ${res.data.critical_risk_count} critical, ${res.data.high_risk_count} high risk.`);
      setShowBatchModal(false);
      setBatchFile(null);
      loadPaymentData();
    } else {
      setErrorMsg(res.error || 'Failed to process transaction batch');
    }
  };

  // Handle Review Status Action
  const handleReviewAction = async (status: 'flagged' | 'cleared' | 'escalated' | 'unreviewed') => {
    if (!selectedTx) return;
    setActionLoading(true);
    setErrorMsg(null);

    const res = await updatePaymentReview(selectedTx.analysis_id || selectedTx.id, status, reviewerNotes);
    setActionLoading(false);

    if (res.data) {
      setSelectedTx(res.data);
      setSuccessMsg(`Transaction marked as ${status.toUpperCase()}`);
      loadPaymentData();
    } else {
      setErrorMsg(res.error || 'Failed to update review status');
    }
  };

  // Handle Soft-Delete
  const handleDeleteTransaction = async (analysisIdOrId: string | number, e: React.MouseEvent) => {
    e.stopPropagation();
    if (!window.confirm('Remove this transaction from active screening ledger? (Soft-deletion will preserve audit trail)')) {
      return;
    }
    setActionLoading(true);
    const res = await deletePaymentTransaction(analysisIdOrId);
    setActionLoading(false);
    if (res.data && res.data.deleted) {
      setSuccessMsg('Transaction removed from active ledger');
      if (selectedTx && (selectedTx.analysis_id === analysisIdOrId || selectedTx.id === analysisIdOrId)) {
        setSelectedTx(null);
      }
      loadPaymentData();
    } else {
      setErrorMsg(res.error || 'Failed to delete transaction');
    }
  };

  // Filtered transactions in UI by text search
  const displayedTransactions = transactions.filter((tx) => {
    if (!searchQuery) return true;
    const q = searchQuery.toLowerCase();
    return (
      tx.transaction_reference.toLowerCase().includes(q) ||
      tx.merchant_name.toLowerCase().includes(q) ||
      tx.merchant_category.toLowerCase().includes(q) ||
      tx.country_code.toLowerCase().includes(q) ||
      tx.channel.toLowerCase().includes(q)
    );
  });

  // Table Columns Definition
  const columns: TableColumn<PaymentTransactionRecord>[] = [
    {
      key: 'tx',
      header: 'Transaction / Merchant',
      render: (tx) => (
        <div className="detection-artifact-cell">
          <div className="artifact-icon-box">
            <CreditCard size={15} className="icon-blue" />
          </div>
          <div className="artifact-details">
            <span className="artifact-preview font-bold">{tx.merchant_name}</span>
            <span className="artifact-source">
              {tx.transaction_reference} · {tx.channel.replace(/_/g, ' ')}
            </span>
          </div>
        </div>
      ),
    },
    {
      key: 'channel_geo',
      header: 'Channel & Geo',
      render: (tx) => (
        <div className="text-xs">
          <span className="font-semibold text-navy uppercase">{tx.country_code}</span>
          <span className="text-muted ml-1">
            ({tx.is_card_present ? 'Card Present' : 'CNP'})
          </span>
        </div>
      ),
    },
    {
      key: 'amount',
      header: 'Amount',
      align: 'right',
      render: (tx) => (
        <span className="text-navy font-bold text-mono">
          ${tx.amount.toFixed(2)} {tx.currency}
        </span>
      ),
    },
    {
      key: 'fraud_score',
      header: 'Risk Score',
      align: 'center',
      render: (tx) => (
        <RiskScoreIndicator score={tx.fraud_score} variant="pill" size="sm" showLabel={false} />
      ),
    },
    {
      key: 'classification',
      header: 'Tier',
      align: 'center',
      render: (tx) => {
        let variant: 'critical' | 'warning' | 'safe' | 'info' = 'safe';
        if (tx.classification === 'critical') variant = 'critical';
        else if (tx.classification === 'high') variant = 'critical';
        else if (tx.classification === 'medium') variant = 'warning';
        return (
          <Badge variant={variant} size="sm" dot>
            {tx.classification.toUpperCase()}
          </Badge>
        );
      },
    },
    {
      key: 'review_status',
      header: 'Review',
      align: 'center',
      render: (tx) => {
        let variant: 'critical' | 'warning' | 'safe' | 'info' = 'info';
        if (tx.review_status === 'flagged') variant = 'critical';
        else if (tx.review_status === 'escalated') variant = 'warning';
        else if (tx.review_status === 'cleared') variant = 'safe';
        return (
          <Badge variant={variant} size="sm">
            {tx.review_status.toUpperCase()}
          </Badge>
        );
      },
    },
    {
      key: 'timestamp',
      header: 'Time',
      align: 'right',
      render: (tx) => (
        <span className="timestamp-cell">
          {new Date(tx.transaction_timestamp || tx.created_at).toLocaleTimeString([], {
            hour: '2-digit',
            minute: '2-digit'
          })}
        </span>
      ),
    },
    {
      key: 'actions',
      header: '',
      align: 'right',
      render: (tx) => (
        <button
          className="btn-icon-subtle text-muted hover-critical"
          title="Remove from active ledger"
          onClick={(e) => handleDeleteTransaction(tx.analysis_id || tx.id, e)}
        >
          <Trash2 size={14} />
        </button>
      ),
    },
  ];

  return (
    <PageTransition className="module-page-container">
      {/* Module Title Banner */}
      <div className="module-banner-header header-gradient-teal">
        <div className="module-meta-group">
          <Badge variant="warning" size="md">Module 06</Badge>
          <span className="module-workflow-tag">FINANCIAL CRIME RISK ENGINE</span>
          <span className="module-status-tag">Operational Baseline Screening</span>
        </div>
        <h1 className="page-heading">Payment Fraud & Velocity Anomaly Detection</h1>
        <p className="page-subheading">
          Real-time transaction auditing, unsupervised Isolation Forest anomaly screening, 10-indicator
          explainable fraud scoring, and personalized customer behavioral profiling.
        </p>
      </div>

      {/* Security Mandate Banner */}
      <div className="consent-gate-card">
        <div className="consent-gate-icon">
          <Lock size={20} className="icon-blue" />
        </div>
        <div className="consent-gate-content">
          <strong>Zero Banking Credentials Policy & Safe Audit Boundaries</strong>
          <p>
            IDGuard NEVER collects, stores, or handles credit card numbers, CVVs, PINs, or online banking credentials.
            Risk scores represent statistical screening indices and do NOT execute real-time fund transfers or account blocks.
          </p>
        </div>
      </div>

      {/* Alert Notifications */}
      {errorMsg && (
        <div className="p-3 mb-4 rounded bg-red-50 border border-red-200 text-red-700 text-sm flex items-center justify-between">
          <span>{errorMsg}</span>
          <button className="dismiss-btn" onClick={() => setErrorMsg(null)}><X size={16} /></button>
        </div>
      )}
      {successMsg && (
        <div className="p-3 mb-4 rounded bg-green-50 border border-green-200 text-green-700 text-sm flex items-center justify-between">
          <span>{successMsg}</span>
          <button className="dismiss-btn" onClick={() => setSuccessMsg(null)}><X size={16} /></button>
        </div>
      )}

      {/* KPI Financial Overview Cards */}
      <div className="overview-stats-grid mb-4">
        <SpotlightCard spotlightColor="rgba(59, 130, 246, 0.15)">
          <Card style={{ border: 'none', background: 'transparent' }}>
            <CardBody>
              <div className="stat-card-inner">
                <div className="stat-icon-wrapper bg-blue-50 text-blue-600">
                  <DollarSign size={22} />
                </div>
                <div className="stat-details">
                  <span className="stat-label">Total Volume Audited</span>
                  <span className="stat-value">
                    <AnimatedMetric
                      prefix="$"
                      value={summary?.total_volume ? Number(summary.total_volume.toFixed(2)) : 0}
                      decimals={2}
                      fontSize={20}
                    />
                  </span>
                  <span className="stat-caption text-xs text-muted">
                    Across {summary?.total_count || 0} transaction records
                  </span>
                </div>
              </div>
            </CardBody>
          </Card>
        </SpotlightCard>

        <SpotlightCard spotlightColor="rgba(239, 68, 68, 0.15)">
          <Card style={{ border: 'none', background: 'transparent' }}>
            <CardBody>
              <div className="stat-card-inner">
                <div className="stat-icon-wrapper bg-red-50 text-red-600">
                  <AlertTriangle size={22} />
                </div>
                <div className="stat-details">
                  <span className="stat-label">Flagged Incidents</span>
                  <span className="stat-value text-red-600">
                    <AnimatedMetric
                      value={(summary?.critical_count || 0) + (summary?.high_count || 0)}
                      fontSize={20}
                      textColor="#DC2626"
                    />
                  </span>
                  <span className="stat-caption text-xs text-muted">
                    {summary?.critical_count || 0} Critical · {summary?.high_count || 0} High
                  </span>
                </div>
              </div>
            </CardBody>
          </Card>
        </SpotlightCard>

        <SpotlightCard spotlightColor="rgba(168, 85, 247, 0.15)">
          <Card style={{ border: 'none', background: 'transparent' }}>
            <CardBody>
              <div className="stat-card-inner">
                <div className="stat-icon-wrapper bg-purple-50 text-purple-600">
                  <Activity size={22} />
                </div>
                <div className="stat-details">
                  <span className="stat-label">Avg Anomaly Score</span>
                  <span className="stat-value">
                    <AnimatedMetric
                      value={summary?.avg_fraud_score ? Number(summary.avg_fraud_score.toFixed(1)) : 0}
                      decimals={1}
                      suffix=" / 100"
                      fontSize={20}
                    />
                  </span>
                  <span className="stat-caption text-xs text-muted">
                    Blended heuristic + Isolation Forest
                  </span>
                </div>
              </div>
            </CardBody>
          </Card>
        </SpotlightCard>

        <SpotlightCard spotlightColor="rgba(20, 184, 166, 0.15)">
          <Card style={{ border: 'none', background: 'transparent' }}>
            <CardBody>
              <div className="stat-card-inner">
                <div className="stat-icon-wrapper bg-teal-50 text-teal-600">
                  <Layers size={22} />
                </div>
                <div className="stat-details">
                  <span className="stat-label">Customer Baseline</span>
                  <span className="stat-value text-sm font-bold">
                    {baseline?.has_sufficient_data ? 'Personalized' : 'Generic Prior'}
                  </span>
                  <span className="stat-caption text-xs text-muted">
                    {baseline?.has_sufficient_data
                      ? `${baseline.transaction_count} txs (Avg $${baseline.mean_amount.toFixed(0)})`
                      : '< 5 historical txs observed'}
                  </span>
                </div>
              </div>
            </CardBody>
          </Card>
        </SpotlightCard>
      </div>

      {/* Control Actions Strip */}
      <div className="flex flex-wrap items-center justify-between gap-3 mb-4">
        <div className="flex items-center gap-2">
          <Button
            variant="primary"
            size="sm"
            onClick={() => {
              applyPreset('coffee');
              setShowManualModal(true);
            }}
          >
            <Plus size={15} className="mr-1" /> New Transaction
          </Button>

          <Button
            variant="secondary"
            size="sm"
            onClick={() => setShowBatchModal(true)}
          >
            <UploadCloud size={15} className="mr-1" /> Batch CSV Upload
          </Button>

          <Button
            variant="secondary"
            size="sm"
            onClick={() => setShowBaselineModal(true)}
          >
            <Layers size={15} className="mr-1" /> Customer Baseline
          </Button>

          <Button
            variant="secondary"
            size="sm"
            onClick={() => setShowDiagnosticsModal(true)}
          >
            <Sliders size={15} className="mr-1" /> Model Audit
          </Button>
        </div>

        <div className="flex items-center gap-2">
          <Button
            variant="secondary"
            size="sm"
            onClick={() => downloadPaymentExport('csv')}
            title="Export CSV Ledger"
          >
            <Download size={15} className="mr-1" /> Export CSV
          </Button>

          <Button
            variant="secondary"
            size="sm"
            onClick={() => loadPaymentData()}
            title="Refresh Ledger"
            disabled={loading}
          >
            <RefreshCw size={15} className={loading ? 'animate-spin' : ''} />
          </Button>
        </div>
      </div>

      {/* Two Column Layout: Ledger & Inspection */}
      <div className="module-two-col-layout">
        {/* Left Column: Transaction Ledger */}
        <div className="col-controls">
          <Card>
            <CardHeader
              icon={<FileSpreadsheet size={20} className="icon-blue" />}
              title="Transaction Stream & Ledger"
              subtitle={`Displaying ${displayedTransactions.length} of ${transactions.length} records`}
              action={
                <div className="flex items-center gap-2">
                  <input
                    type="text"
                    className="form-control text-xs py-1 px-2"
                    placeholder="Search merchant, ref..."
                    value={searchQuery}
                    onChange={(e) => setSearchQuery(e.target.value)}
                    style={{ width: '160px' }}
                  />
                  <select
                    className="form-control text-xs py-1 px-2"
                    value={filterReviewStatus}
                    onChange={(e) => setFilterReviewStatus(e.target.value)}
                    style={{ width: '110px' }}
                  >
                    <option value="all">All Reviews</option>
                    <option value="unreviewed">Unreviewed</option>
                    <option value="flagged">Flagged</option>
                    <option value="cleared">Cleared</option>
                    <option value="escalated">Escalated</option>
                  </select>
                  <div className="chart-timeframe-toggle">
                    <button
                      className={`toggle-pill ${filterClassification === 'all' ? 'active' : ''}`}
                      onClick={() => setFilterClassification('all')}
                    >
                      All
                    </button>
                    <button
                      className={`toggle-pill ${filterClassification === 'critical' ? 'active' : ''}`}
                      onClick={() => setFilterClassification('critical')}
                    >
                      Critical
                    </button>
                    <button
                      className={`toggle-pill ${filterClassification === 'high' ? 'active' : ''}`}
                      onClick={() => setFilterClassification('high')}
                    >
                      High
                    </button>
                  </div>
                </div>
              }
            />
            <CardBody className="no-pad-table">
              {loading && transactions.length === 0 ? (
                <div className="p-5 text-center text-muted">
                  <RefreshCw size={24} className="animate-spin mx-auto mb-2 text-primary" />
                  <p>Loading financial transactions...</p>
                </div>
              ) : displayedTransactions.length === 0 ? (
                <div className="p-5 text-center text-muted">
                  <CreditCard size={32} className="mx-auto mb-2 text-muted" />
                  <p className="font-semibold text-navy">No transactions match current filters</p>
                  <p className="text-xs text-muted mt-1">Submit a manual transaction or upload a batch CSV to begin screening.</p>
                </div>
              ) : (
                <Table
                  columns={columns}
                  data={displayedTransactions}
                  keyExtractor={(item) => String(item.analysis_id || item.id)}
                  onRowClick={(item) => setSelectedTx(item)}
                />
              )}
            </CardBody>
          </Card>
        </div>

        {/* Right Column: Selected Transaction Inspection Panel */}
        <div className="col-results">
          {selectedTx ? (
            <Card>
              <CardHeader
                icon={<ShieldAlert size={20} className="icon-blue" />}
                title={
                  <div className="doc-title-row">
                    <span>{selectedTx.transaction_reference}</span>
                    <Badge
                      variant={
                        selectedTx.classification === 'critical' || selectedTx.classification === 'high'
                          ? 'critical'
                          : selectedTx.classification === 'medium'
                            ? 'warning'
                            : 'safe'
                      }
                      size="md"
                      dot
                    >
                      {selectedTx.classification.toUpperCase()} RISK
                    </Badge>
                  </div>
                }
                subtitle={`Merchant: ${selectedTx.merchant_name} · $${selectedTx.amount.toFixed(2)} ${selectedTx.currency}`}
              />

              <CardBody>
                <div className="fraud-analysis-body">
                  {/* Explainable Risk Score Gauge */}
                  <div
                    className={`metric-box ${
                      selectedTx.fraud_score >= 85
                        ? 'metric-critical'
                        : selectedTx.fraud_score >= 60
                          ? 'metric-warning'
                          : 'metric-safe'
                    }`}
                  >
                    <span className="metric-label">Composite Fraud Anomaly Score</span>
                    <span className="metric-value">{selectedTx.fraud_score.toFixed(1)} / 100</span>
                    <span className="metric-caption">
                      75% Rule Heuristics ({selectedTx.detection_findings?.rule_score || 0} pts) + 25% Isolation Forest ({(selectedTx.detection_findings?.ml_anomaly_score || 0).toFixed(2)})
                    </span>
                  </div>

                  {/* Narrative Explanation */}
                  <div className="analysis-callout callout-info mb-3">
                    <Info size={18} className="text-blue-600 mt-0.5 flex-shrink-0" />
                    <div className="callout-text">
                      <strong>Risk Assessment Summary</strong>
                      <p className="text-xs text-navy mt-1">{selectedTx.explanation}</p>
                    </div>
                  </div>

                  {/* Observed Transaction Facts Grid */}
                  <div className="mb-4">
                    <span className="factors-title mb-2 block font-semibold text-xs text-navy uppercase tracking-wider">
                      Observed Transaction Facts
                    </span>
                    <div className="grid grid-cols-2 gap-2 text-xs">
                      <div className="p-2 rounded bg-slate-50 border border-slate-200">
                        <span className="text-muted block">Channel</span>
                        <span className="font-semibold text-navy uppercase">
                          {selectedTx.channel.replace(/_/g, ' ')}
                        </span>
                      </div>
                      <div className="p-2 rounded bg-slate-50 border border-slate-200">
                        <span className="text-muted block">Country / Region</span>
                        <span className="font-semibold text-navy">
                          {selectedTx.country_code} ({selectedTx.is_card_present ? 'Card Present' : 'Card Not Present'})
                        </span>
                      </div>
                      <div className="p-2 rounded bg-slate-50 border border-slate-200">
                        <span className="text-muted block">Merchant Category</span>
                        <span className="font-semibold text-navy capitalize">
                          {selectedTx.merchant_category.replace(/_/g, ' ')}
                        </span>
                      </div>
                      <div className="p-2 rounded bg-slate-50 border border-slate-200">
                        <span className="text-muted block">Rolling Velocity</span>
                        <span className="font-semibold text-navy">
                          {selectedTx.observed_facts?.velocity_window_count || 0} txs in 10-min window
                        </span>
                      </div>
                      <div className="p-2 rounded bg-slate-50 border border-slate-200">
                        <span className="text-muted block">Device Reference</span>
                        <span className="font-mono text-navy truncate block">
                          {selectedTx.device_reference || 'Not Provided (Unknown)'}
                        </span>
                      </div>
                      <div className="p-2 rounded bg-slate-50 border border-slate-200">
                        <span className="text-muted block">Payment Method</span>
                        <span className="font-semibold text-navy capitalize">
                          {selectedTx.payment_method.replace(/_/g, ' ')}
                        </span>
                      </div>
                    </div>
                  </div>

                  {/* Triggered Rule-Based Indicators */}
                  {selectedTx.detection_findings?.rule_based_findings && selectedTx.detection_findings.rule_based_findings.length > 0 ? (
                    <div className="risk-flags-section mb-4">
                      <span className="factors-title font-semibold text-xs text-navy uppercase tracking-wider block mb-2">
                        Triggered Fraud Indicators ({selectedTx.detection_findings.rule_based_findings.length}):
                      </span>
                      <div className="factors-list">
                        {selectedTx.detection_findings.rule_based_findings.map((item, idx) => (
                          <div key={idx} className="factor-item">
                            <div className="factor-header">
                              <span className="factor-name font-semibold text-navy">{item.indicator.replace(/_/g, ' ')}</span>
                              <Badge
                                variant={item.severity === 'critical' ? 'critical' : item.severity === 'high' ? 'warning' : 'safe'}
                                size="sm"
                              >
                                +{item.score_contribution} pts · {item.severity.toUpperCase()}
                              </Badge>
                            </div>
                            <p className="factor-desc text-xs text-muted mt-1">{item.explanation}</p>
                          </div>
                        ))}
                      </div>
                    </div>
                  ) : (
                    <div className="analysis-callout callout-safe mb-4">
                      <CheckCircle2 size={20} className="text-safe" />
                      <div className="callout-text">
                        <strong>No Risk Flags Triggered</strong>
                        <p className="text-xs">
                          Transaction metrics, velocity, and merchant profile align with cardholder baseline parameters.
                        </p>
                      </div>
                    </div>
                  )}

                  {/* Unknown Factors */}
                  {selectedTx.detection_findings?.unknown_factors && selectedTx.detection_findings.unknown_factors.length > 0 && (
                    <div className="p-2 mb-4 rounded bg-amber-50 border border-amber-200 text-amber-800 text-xs">
                      <span className="font-bold block mb-1">Unobserved Context Factors:</span>
                      <ul className="list-disc pl-4 space-y-0.5">
                        {selectedTx.detection_findings.unknown_factors.map((f, i) => (
                          <li key={i}>{f}</li>
                        ))}
                      </ul>
                    </div>
                  )}

                  {/* Recommended Security Actions */}
                  {selectedTx.recommended_actions && selectedTx.recommended_actions.length > 0 && (
                    <div className="remediation-playbook-box mb-4">
                      <div className="remediation-header">
                        <AlertTriangle size={18} className="text-warning" />
                        <span className="remediation-title">Actionable Recommendation</span>
                      </div>
                      <ul className="remediation-action-list text-xs">
                        {selectedTx.recommended_actions.map((act, i) => (
                          <li key={i} className="remediation-action-item">
                            <ShieldCheck size={14} className="text-teal-600 mt-0.5 flex-shrink-0" />
                            <span>{act}</span>
                          </li>
                        ))}
                      </ul>
                    </div>
                  )}

                  {/* Interactive Review Workflow */}
                  <div className="p-3 rounded bg-slate-50 border border-slate-200">
                    <span className="font-bold text-xs text-navy block mb-2">Review & Remediation Workflow</span>
                    <div className="flex items-center gap-2 mb-2">
                      <Button
                        variant={selectedTx.review_status === 'cleared' ? 'primary' : 'secondary'}
                        size="sm"
                        disabled={actionLoading}
                        onClick={() => handleReviewAction('cleared')}
                      >
                        <CheckCircle2 size={14} className="mr-1 text-green-600" /> Clear
                      </Button>
                      <Button
                        variant={selectedTx.review_status === 'flagged' ? 'primary' : 'secondary'}
                        size="sm"
                        disabled={actionLoading}
                        onClick={() => handleReviewAction('flagged')}
                      >
                        <AlertTriangle size={14} className="mr-1 text-red-600" /> Flag Fraud
                      </Button>
                      <Button
                        variant={selectedTx.review_status === 'escalated' ? 'primary' : 'secondary'}
                        size="sm"
                        disabled={actionLoading}
                        onClick={() => handleReviewAction('escalated')}
                      >
                        <ShieldAlert size={14} className="mr-1 text-amber-600" /> Escalate
                      </Button>
                    </div>

                    <div className="form-group">
                      <input
                        type="text"
                        className="form-control text-xs"
                        placeholder="Add investigation or reconciliation notes..."
                        value={reviewerNotes}
                        onChange={(e) => setReviewerNotes(e.target.value)}
                        onBlur={() => {
                          if (reviewerNotes !== (selectedTx.reviewer_notes || '')) {
                            handleReviewAction(selectedTx.review_status);
                          }
                        }}
                      />
                    </div>
                    {selectedTx.reviewed_at && (
                      <span className="text-xs text-muted block mt-1">
                        Reviewed at: {new Date(selectedTx.reviewed_at).toLocaleString()}
                      </span>
                    )}
                  </div>
                </div>
              </CardBody>
            </Card>
          ) : (
            <Card>
              <CardBody>
                <div className="empty-selection-placeholder p-5 text-center">
                  <CreditCard size={36} className="text-muted mx-auto mb-2" />
                  <h3 className="text-sm font-semibold text-navy">No Transaction Selected</h3>
                  <p className="text-xs text-muted mt-1">
                    Select a transaction from the ledger to inspect 10-indicator explainable metrics, velocity, and baseline comparisons.
                  </p>
                </div>
              </CardBody>
            </Card>
          )}
        </div>
      </div>

      {/* MODAL 1: Manual Transaction Analysis Entry */}
      {showManualModal && (
        <div className="modal-backdrop">
          <div className="modal-content-card" style={{ maxWidth: '640px' }}>
            <div className="modal-header">
              <h3 className="modal-title">Manual Payment Transaction Analysis</h3>
              <button className="modal-close-btn" onClick={() => setShowManualModal(false)}>
                <X size={18} />
              </button>
            </div>
            <form onSubmit={handleManualSubmit}>
              <div className="modal-body" style={{ maxHeight: '70vh', overflowY: 'auto' }}>
                {/* Presets Strip */}
                <div className="mb-3 p-2 bg-slate-50 border border-slate-200 rounded">
                  <span className="text-xs font-semibold text-navy block mb-1.5">Load Simulation Scenario:</span>
                  <div className="flex flex-wrap gap-1.5">
                    <button
                      type="button"
                      className="btn-pill-subtle text-xs"
                      onClick={() => applyPreset('coffee')}
                    >
                      ☕ Standard Retail ($4.75)
                    </button>
                    <button
                      type="button"
                      className="btn-pill-subtle text-xs"
                      onClick={() => applyPreset('velocity')}
                    >
                      ⚡ Rapid Velocity Burst
                    </button>
                    <button
                      type="button"
                      className="btn-pill-subtle text-xs"
                      onClick={() => applyPreset('crypto')}
                    >
                      🪙 High-Risk Crypto ($4,500)
                    </button>
                    <button
                      type="button"
                      className="btn-pill-subtle text-xs"
                      onClick={() => applyPreset('travel')}
                    >
                      ✈️ Impossible Travel (Tokyo)
                    </button>
                  </div>
                </div>

                <div className="grid grid-cols-2 gap-3">
                  <div className="form-group">
                    <label className="form-label text-xs">Transaction Reference</label>
                    <input
                      type="text"
                      className="form-control text-xs"
                      value={manualForm.transaction_reference}
                      onChange={(e) => setManualForm({ ...manualForm, transaction_reference: e.target.value })}
                      placeholder="e.g. TXN-100294"
                      required
                    />
                  </div>

                  <div className="form-group">
                    <label className="form-label text-xs">Amount</label>
                    <div className="flex gap-1">
                      <input
                        type="number"
                        step="0.01"
                        min="0.01"
                        className="form-control text-xs"
                        value={manualForm.amount}
                        onChange={(e) => setManualForm({ ...manualForm, amount: parseFloat(e.target.value) || 0 })}
                        required
                      />
                      <select
                        className="form-control text-xs"
                        style={{ width: '85px' }}
                        value={manualForm.currency}
                        onChange={(e) => setManualForm({ ...manualForm, currency: e.target.value })}
                      >
                        <option value="USD">USD</option>
                        <option value="EUR">EUR</option>
                        <option value="GBP">GBP</option>
                        <option value="INR">INR</option>
                        <option value="CAD">CAD</option>
                        <option value="AUD">AUD</option>
                        <option value="JPY">JPY</option>
                        <option value="SGD">SGD</option>
                        <option value="AED">AED</option>
                      </select>
                    </div>
                  </div>
                </div>

                <div className="grid grid-cols-2 gap-3 mt-2">
                  <div className="form-group">
                    <label className="form-label text-xs">Merchant Name</label>
                    <input
                      type="text"
                      className="form-control text-xs"
                      value={manualForm.merchant_name}
                      onChange={(e) => setManualForm({ ...manualForm, merchant_name: e.target.value })}
                      required
                    />
                  </div>

                  <div className="form-group">
                    <label className="form-label text-xs">Merchant Sector</label>
                    <select
                      className="form-control text-xs"
                      value={manualForm.merchant_category}
                      onChange={(e) => setManualForm({ ...manualForm, merchant_category: e.target.value })}
                    >
                      <option value="general_retail">General Retail</option>
                      <option value="groceries">Groceries</option>
                      <option value="electronics">Electronics</option>
                      <option value="restaurants">Restaurants & Dining</option>
                      <option value="travel">Airlines & Travel</option>
                      <option value="cryptocurrency">Cryptocurrency Exchange</option>
                      <option value="wire_transfer">Wire & Remittance</option>
                      <option value="gambling">Gambling & Wagering</option>
                      <option value="gift_cards">Digital Gift Cards</option>
                      <option value="luxury_jewelry">Luxury Jewelry</option>
                    </select>
                  </div>
                </div>

                <div className="grid grid-cols-2 gap-3 mt-2">
                  <div className="form-group">
                    <label className="form-label text-xs">Channel</label>
                    <select
                      className="form-control text-xs"
                      value={manualForm.channel}
                      onChange={(e) => setManualForm({ ...manualForm, channel: e.target.value })}
                    >
                      <option value="card_not_present">Card Not Present (CNP Online)</option>
                      <option value="pos_terminal">POS Physical Terminal</option>
                      <option value="wire_transfer">Wire Transfer</option>
                      <option value="peer_to_peer">Peer to Peer (P2P)</option>
                    </select>
                  </div>

                  <div className="form-group">
                    <label className="form-label text-xs">Country (ISO 2-letter)</label>
                    <input
                      type="text"
                      maxLength={2}
                      className="form-control text-xs uppercase"
                      value={manualForm.country_code}
                      onChange={(e) => setManualForm({ ...manualForm, country_code: e.target.value.toUpperCase() })}
                      required
                    />
                  </div>
                </div>

                <div className="grid grid-cols-2 gap-3 mt-2">
                  <div className="form-group">
                    <label className="form-label text-xs">Device Reference</label>
                    <input
                      type="text"
                      className="form-control text-xs"
                      value={manualForm.device_reference || ''}
                      onChange={(e) => setManualForm({ ...manualForm, device_reference: e.target.value })}
                      placeholder="e.g. dev-browser-1234"
                    />
                  </div>

                  <div className="form-group">
                    <label className="form-label text-xs">Payment Method</label>
                    <select
                      className="form-control text-xs"
                      value={manualForm.payment_method}
                      onChange={(e) => setManualForm({ ...manualForm, payment_method: e.target.value })}
                    >
                      <option value="credit_card">Credit Card (Synthetic Instrument)</option>
                      <option value="debit_card">Debit Card</option>
                      <option value="bank_transfer">Direct Bank Transfer</option>
                      <option value="crypto_wallet">Crypto Wallet</option>
                    </select>
                  </div>
                </div>

                <div className="mt-3">
                  <label className="checkbox-label text-xs">
                    <input
                      type="checkbox"
                      checked={manualForm.is_card_present}
                      onChange={(e) => setManualForm({ ...manualForm, is_card_present: e.target.checked })}
                    />
                    <span className="checkbox-text font-semibold ml-1 text-navy">
                      Card is Physically Present (EMV chip or contactless tapped at POS)
                    </span>
                  </label>
                </div>
              </div>

              <div className="modal-footer">
                <Button variant="secondary" size="sm" type="button" onClick={() => setShowManualModal(false)}>
                  Cancel
                </Button>
                <Button variant="primary" size="sm" type="submit" disabled={actionLoading}>
                  {actionLoading ? 'Analyzing...' : 'Run Fraud Analysis'}
                </Button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* MODAL 2: Batch CSV Upload */}
      {showBatchModal && (
        <div className="modal-backdrop">
          <div className="modal-content-card" style={{ maxWidth: '580px' }}>
            <div className="modal-header">
              <h3 className="modal-title">Batch Payment Transaction Upload</h3>
              <button className="modal-close-btn" onClick={() => setShowBatchModal(false)}>
                <X size={18} />
              </button>
            </div>
            <form onSubmit={handleBatchSubmit}>
              <div className="modal-body">
                <div className="p-3 mb-3 bg-slate-50 border border-slate-200 rounded text-xs text-muted">
                  <strong className="text-navy block mb-1">Expected CSV Column Structure:</strong>
                  <code>transaction_reference, amount, currency, merchant_name, merchant_category, channel, country_code, is_card_present, device_reference, payment_method, transaction_timestamp</code>
                </div>

                <div className="form-group mb-3">
                  <label className="form-label text-xs">Select CSV Transaction File (Max 500 records)</label>
                  <input
                    type="file"
                    accept=".csv"
                    className="form-control text-xs"
                    onChange={(e) => setBatchFile(e.target.files ? e.target.files[0] : null)}
                    required
                  />
                </div>

                {batchProgress && (
                  <div className="p-2 mb-3 bg-blue-50 border border-blue-200 text-blue-700 text-xs flex items-center gap-2">
                    <RefreshCw size={14} className="animate-spin" />
                    <span>{batchProgress}</span>
                  </div>
                )}
              </div>

              <div className="modal-footer">
                <Button variant="secondary" size="sm" type="button" onClick={() => setShowBatchModal(false)}>
                  Cancel
                </Button>
                <Button variant="primary" size="sm" type="submit" disabled={!batchFile || actionLoading}>
                  {actionLoading ? 'Processing Batch...' : 'Upload & Screen Batch'}
                </Button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* MODAL 3: Customer Baseline Profile Inspector */}
      {showBaselineModal && (
        <div className="modal-backdrop">
          <div className="modal-content-card" style={{ maxWidth: '600px' }}>
            <div className="modal-header">
              <h3 className="modal-title">Customer Behavioral Baseline Profile</h3>
              <button className="modal-close-btn" onClick={() => setShowBaselineModal(false)}>
                <X size={18} />
              </button>
            </div>
            <div className="modal-body">
              {baseline ? (
                <div>
                  <div className="mb-3 p-3 rounded bg-slate-50 border border-slate-200">
                    <span className="text-xs text-muted block">Profile Mode</span>
                    <strong className="text-sm text-navy uppercase">{baseline.baseline_mode.replace(/_/g, ' ')}</strong>
                    <p className="text-xs text-muted mt-1">
                      {baseline.has_sufficient_data
                        ? 'Synthesized from your historical payment transactions (minimum 5 required).'
                        : 'Insufficient historical data (< 5 transactions). Generic industry priors are applied until more transactions are recorded.'}
                    </p>
                  </div>

                  <div className="grid grid-cols-2 gap-3 mb-3 text-xs">
                    <div className="p-2 bg-slate-50 rounded border border-slate-200">
                      <span className="text-muted block">Mean Amount</span>
                      <strong className="text-navy text-sm">${baseline.mean_amount.toFixed(2)}</strong>
                    </div>
                    <div className="p-2 bg-slate-50 rounded border border-slate-200">
                      <span className="text-muted block">Median Amount</span>
                      <strong className="text-navy text-sm">${baseline.median_amount.toFixed(2)}</strong>
                    </div>
                    <div className="p-2 bg-slate-50 rounded border border-slate-200">
                      <span className="text-muted block">Max Historical Amount</span>
                      <strong className="text-navy text-sm">${baseline.max_amount.toFixed(2)}</strong>
                    </div>
                    <div className="p-2 bg-slate-50 rounded border border-slate-200">
                      <span className="text-muted block">Observed Transactions</span>
                      <strong className="text-navy text-sm">{baseline.transaction_count}</strong>
                    </div>
                  </div>

                  <div className="mb-2">
                    <span className="text-xs font-semibold text-navy block mb-1">Frequent Merchants:</span>
                    <div className="flex flex-wrap gap-1">
                      {baseline.frequent_merchants && baseline.frequent_merchants.length > 0 ? (
                        baseline.frequent_merchants.map((m, i) => (
                          <span key={i} className="text-xs px-2 py-0.5 rounded bg-blue-50 text-blue-700 font-mono">
                            {m}
                          </span>
                        ))
                      ) : (
                        <span className="text-xs text-muted">None recorded</span>
                      )}
                    </div>
                  </div>

                  <div className="mb-2">
                    <span className="text-xs font-semibold text-navy block mb-1">Frequent Countries:</span>
                    <div className="flex flex-wrap gap-1">
                      {baseline.frequent_countries && baseline.frequent_countries.length > 0 ? (
                        baseline.frequent_countries.map((c, i) => (
                          <span key={i} className="text-xs px-2 py-0.5 rounded bg-teal-50 text-teal-700 font-bold">
                            {c}
                          </span>
                        ))
                      ) : (
                        <span className="text-xs text-muted">None recorded</span>
                      )}
                    </div>
                  </div>
                </div>
              ) : (
                <p className="text-xs text-muted">Baseline profile not available.</p>
              )}
            </div>
            <div className="modal-footer">
              <Button variant="secondary" size="sm" onClick={() => setShowBaselineModal(false)}>
                Close
              </Button>
            </div>
          </div>
        </div>
      )}

      {/* MODAL 4: Model Diagnostics & Evaluation */}
      {showDiagnosticsModal && (
        <div className="modal-backdrop">
          <div className="modal-content-card" style={{ maxWidth: '640px' }}>
            <div className="modal-header">
              <h3 className="modal-title">AI Anomaly Model Audit & Diagnostics</h3>
              <button className="modal-close-btn" onClick={() => setShowDiagnosticsModal(false)}>
                <X size={18} />
              </button>
            </div>
            <div className="modal-body">
              {evaluation ? (
                <div>
                  <div className="p-3 mb-3 bg-purple-50 border border-purple-200 rounded text-xs text-purple-900">
                    <strong>Model Architecture: {evaluation.model_type}</strong>
                    <p className="mt-1">
                      Multivariate unsupervised anomaly detector trained on {evaluation.training_samples.toLocaleString()} synthetic
                      transactions with {evaluation.contamination_rate * 100}% contamination rate. Evaluated against severe class imbalance ({evaluation.imbalance_ratio}).
                    </p>
                  </div>

                  <div className="grid grid-cols-4 gap-2 mb-3 text-center text-xs">
                    <div className="p-2 bg-slate-50 border rounded">
                      <span className="text-muted block">Precision</span>
                      <strong className="text-sm text-navy">{(evaluation.precision * 100).toFixed(1)}%</strong>
                    </div>
                    <div className="p-2 bg-slate-50 border rounded">
                      <span className="text-muted block">Recall</span>
                      <strong className="text-sm text-navy">{(evaluation.recall * 100).toFixed(1)}%</strong>
                    </div>
                    <div className="p-2 bg-slate-50 border rounded">
                      <span className="text-muted block">F1-Score</span>
                      <strong className="text-sm text-navy">{evaluation.f1_score.toFixed(3)}</strong>
                    </div>
                    <div className="p-2 bg-slate-50 border rounded">
                      <span className="text-muted block">False Pos Rate</span>
                      <strong className="text-sm text-navy">{(evaluation.false_positive_rate * 100).toFixed(1)}%</strong>
                    </div>
                  </div>

                  {/* Confusion Matrix Table */}
                  <div className="p-3 bg-slate-50 border rounded mb-3">
                    <span className="text-xs font-bold text-navy block mb-2">Confusion Matrix (Test Evaluation Set):</span>
                    <div className="grid grid-cols-2 gap-2 text-xs text-center">
                      <div className="p-2 bg-green-50 text-green-800 rounded">
                        <span className="block text-muted">True Negatives</span>
                        <strong className="text-sm">{evaluation.confusion_matrix.true_negatives}</strong>
                      </div>
                      <div className="p-2 bg-red-50 text-red-800 rounded">
                        <span className="block text-muted">False Positives</span>
                        <strong className="text-sm">{evaluation.confusion_matrix.false_positives}</strong>
                      </div>
                      <div className="p-2 bg-amber-50 text-amber-800 rounded">
                        <span className="block text-muted">False Negatives</span>
                        <strong className="text-sm">{evaluation.confusion_matrix.false_negatives}</strong>
                      </div>
                      <div className="p-2 bg-blue-50 text-blue-800 rounded">
                        <span className="block text-muted">True Positives</span>
                        <strong className="text-sm">{evaluation.confusion_matrix.true_positives}</strong>
                      </div>
                    </div>
                  </div>

                  <div className="text-xs text-muted">
                    <strong className="text-navy block mb-1">Engineered Feature Vectors:</strong>
                    <code>{evaluation.features.join(', ')}</code>
                  </div>
                </div>
              ) : (
                <p className="text-xs text-muted">Diagnostic metrics loading...</p>
              )}
            </div>
            <div className="modal-footer">
              <Button variant="secondary" size="sm" onClick={() => setShowDiagnosticsModal(false)}>
                Close
              </Button>
            </div>
          </div>
        </div>
      )}
    </PageTransition>
  );
};

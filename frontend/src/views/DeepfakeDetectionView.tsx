import React, { useState, useEffect, useRef } from 'react';
import { Card, CardHeader, CardBody } from '../components/common/Card';
import { Badge } from '../components/common/Badge';
import { Button } from '../components/common/Button';
import { useAuth } from '../context/AuthContext';
import {
  Video,
  ImageIcon,
  Upload,
  Film,
  Sparkles,
  Layers,
  ShieldAlert,
  CheckCircle2,
  AlertTriangle,
  History,
  Trash2,
  Cpu,
  RefreshCw,
  Download,
  FileText,
  Clock,
  Activity,
  ChevronDown,
  ChevronUp,
  X
} from 'lucide-react';
import {
  DeepfakeAnalysisRecord,
  DeepfakeModelStatus,
  VideoFrameTimelineItem
} from '../types';
import {
  fetchDeepfakeModelStatus,
  analyzeDeepfakeMedia,
  fetchDeepfakeHistory,
  downloadDeepfakeReport,
  deleteDeepfakeAnalysis
} from '../services/api';
import StatusMark from '../components/StatusMark';
import SpotlightCard from '../components/SpotlightCard';
import Counter from '../components/Counter';
import PageTransition from '../components/common/PageTransition';

export const DeepfakeDetectionView: React.FC = () => {
  const { user } = useAuth();

  // Mode: image or video
  const [activeTab, setActiveTab] = useState<'image' | 'video'>('image');

  // Media upload state
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [previewUrl, setPreviewUrl] = useState<string | null>(null);
  const [isDragging, setIsDragging] = useState<boolean>(false);
  const fileInputRef = useRef<HTMLInputElement>(null);

  // Analysis state
  const [isAnalyzing, setIsAnalyzing] = useState<boolean>(false);
  const [analysisStatus, setAnalysisStatus] = useState<string>('Ready for analysis');
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [successMessage, setSuccessMessage] = useState<string | null>(null);

  // Active analysis result & History
  const [activeResult, setActiveResult] = useState<DeepfakeAnalysisRecord | null>(null);
  const [history, setHistory] = useState<DeepfakeAnalysisRecord[]>([]);
  const [isLoadingHistory, setIsLoadingHistory] = useState<boolean>(false);

  // Model diagnostics state
  const [modelStatus, setModelStatus] = useState<DeepfakeModelStatus | null>(null);
  const [showModelDetails, setShowModelDetails] = useState<boolean>(false);

  // Load model status and user history on mount
  useEffect(() => {
    loadModelStatus();
    if (user) {
      loadHistory();
    }
  }, [user]);

  // Clean up object URLs when unmounting or changing files
  useEffect(() => {
    return () => {
      if (previewUrl && previewUrl.startsWith('blob:')) {
        URL.revokeObjectURL(previewUrl);
      }
    };
  }, [previewUrl]);

  const loadModelStatus = async () => {
    const res = await fetchDeepfakeModelStatus();
    if (res.data) {
      setModelStatus(res.data);
    }
  };

  const loadHistory = async () => {
    setIsLoadingHistory(true);
    const res = await fetchDeepfakeHistory(25);
    if (res.data) {
      setHistory(res.data);
      // Select most recent if no active result
      if (!activeResult && res.data.length > 0) {
        setActiveResult(res.data[0]);
      }
    }
    setIsLoadingHistory(false);
  };

  const handleFileSelect = (file: File) => {
    setErrorMessage(null);
    setSuccessMessage(null);

    // Validate size
    const isVideo = file.type.startsWith('video/') || file.name.toLowerCase().endsWith('.mp4');
    const maxSize = isVideo ? 50 * 1024 * 1024 : 10 * 1024 * 1024;
    if (file.size > maxSize) {
      setErrorMessage(`File exceeds maximum permitted size of ${isVideo ? '50MB' : '10MB'}.`);
      return;
    }

    if (isVideo && activeTab !== 'video') {
      setActiveTab('video');
    } else if (!isVideo && activeTab !== 'image') {
      setActiveTab('image');
    }

    if (previewUrl && previewUrl.startsWith('blob:')) {
      URL.revokeObjectURL(previewUrl);
    }

    setSelectedFile(file);
    const url = URL.createObjectURL(file);
    setPreviewUrl(url);
  };

  const handleDragOver = (e: React.DragEvent) => {
    e.preventDefault();
    setIsDragging(true);
  };

  const handleDragLeave = (e: React.DragEvent) => {
    e.preventDefault();
    setIsDragging(false);
  };

  const handleDrop = (e: React.DragEvent) => {
    e.preventDefault();
    setIsDragging(false);
    if (e.dataTransfer.files && e.dataTransfer.files.length > 0) {
      handleFileSelect(e.dataTransfer.files[0]);
    }
  };

  const handleClearFile = () => {
    if (previewUrl && previewUrl.startsWith('blob:')) {
      URL.revokeObjectURL(previewUrl);
    }
    setSelectedFile(null);
    setPreviewUrl(null);
    setErrorMessage(null);
    if (fileInputRef.current) {
      fileInputRef.current.value = '';
    }
  };

  const handleAnalyze = async () => {
    if (!selectedFile) {
      setErrorMessage('Please select an image or video file to analyze.');
      return;
    }

    setIsAnalyzing(true);
    setErrorMessage(null);
    setSuccessMessage(null);
    setAnalysisStatus('Uploading media file...');

    const timer1 = setTimeout(() => {
      setAnalysisStatus('Executing Vision Transformer neural inference...');
    }, 400);

    const timer2 = setTimeout(() => {
      setAnalysisStatus('Computing 2D FFT spectral frequencies & Error Level Analysis...');
    }, 900);

    const timer3 = setTimeout(() => {
      setAnalysisStatus('Synthesizing forensic indicators & temporal statistics...');
    }, 1500);

    try {
      const res = await analyzeDeepfakeMedia(selectedFile);

      clearTimeout(timer1);
      clearTimeout(timer2);
      clearTimeout(timer3);

      if (res.error) {
        setErrorMessage(res.error);
        setAnalysisStatus('Analysis failed');
      } else if (res.data) {
        setActiveResult(res.data);
        setSuccessMessage('Forensic analysis completed successfully.');
        setAnalysisStatus('Analysis complete');
        loadHistory();
      }
    } catch (err) {
      clearTimeout(timer1);
      clearTimeout(timer2);
      clearTimeout(timer3);
      setErrorMessage(err instanceof Error ? err.message : 'Analysis failed unexpectedly');
      setAnalysisStatus('Analysis failed');
    } finally {
      setIsAnalyzing(false);
    }
  };

  const handleDeleteDossier = async (targetId: string | number) => {
    if (!window.confirm('Are you sure you wish to permanently delete this forensic analysis dossier (Right to Erasure)?')) {
      return;
    }
    const res = await deleteDeepfakeAnalysis(targetId);
    if (res.error) {
      setErrorMessage(res.error);
    } else {
      setSuccessMessage('Forensic dossier erased from database.');
      if (activeResult && (activeResult.id === targetId || activeResult.analysis_id === targetId)) {
        setActiveResult(null);
      }
      loadHistory();
    }
  };

  const handleDownloadReport = async (targetId: string | number) => {
    const success = await downloadDeepfakeReport(targetId);
    if (!success) {
      setErrorMessage('Failed to download forensic report dossier.');
    }
  };

  // Helper formatting
  const getRiskBadgeVariant = (risk?: string): 'safe' | 'warning' | 'critical' | 'neutral' => {
    switch (risk) {
      case 'high_suspicion':
        return 'critical';
      case 'medium_suspicion':
        return 'warning';
      case 'low_suspicion':
        return 'safe';
      default:
        return 'neutral';
    }
  };

  const formatRiskLabel = (risk?: string): string => {
    switch (risk) {
      case 'high_suspicion':
        return 'HIGH SUSPICION (SYNTHETIC)';
      case 'medium_suspicion':
        return 'MEDIUM SUSPICION (ELEVATED)';
      case 'low_suspicion':
        return 'LOW SUSPICION (AUTHENTIC)';
      case 'inconclusive':
        return 'INCONCLUSIVE';
      default:
        return 'UNKNOWN';
    }
  };

  const findings = activeResult?.findings || {};
  const modelPred = findings.model_prediction;
  const forensicObs = findings.forensic_observations;
  const videoMeta = findings.video_metadata;
  const temporalStats = findings.temporal_statistics;
  const timeline: VideoFrameTimelineItem[] = findings.timeline || [];

  return (
    <PageTransition className="module-page-container">
      {/* Module Title Banner */}
      <div className="module-banner-header header-gradient-lavender">
        <div className="module-meta-group">
          <Badge variant="warning" size="md">Module 03</Badge>
          <span className="module-workflow-tag">DETECT & EXPOSE</span>
          <span className="module-status-tag">ViT Neural + FFT Forensics</span>
        </div>
        <div className="banner-title-row">
          <div>
            <h1 className="page-heading">Deepfake & Synthetic Media Detection</h1>
            <p className="page-subheading">
              Forensic inspection of video clips and still images for Generative Adversarial Network (GAN)
              synthesis, diffusion artifacts, temporal facial warping, and spectral anomalies.
            </p>
          </div>
          <div className="banner-actions">
            <button
              className="model-status-pill-btn"
              onClick={() => setShowModelDetails(!showModelDetails)}
              title="Click to view AI model weights and forensic specifications"
            >
              <Cpu size={14} className={modelStatus?.ready ? 'text-safe' : 'text-warning'} />
              <span>{modelStatus?.ready ? 'ViT Engine Ready' : 'Model Checking...'}</span>
              {showModelDetails ? <ChevronUp size={14} /> : <ChevronDown size={14} />}
            </button>
          </div>
        </div>

        {/* Expandable Model Specs Drawer */}
        {showModelDetails && modelStatus && (
          <div className="model-specs-drawer">
            <div className="model-specs-grid">
              <div className="model-spec-item">
                <span className="spec-label">Model Architecture</span>
                <span className="spec-value">{modelStatus.model?.name || 'ViT-Base Patch16-224 (Image Classifier)'}</span>
              </div>
              <div className="model-spec-item">
                <span className="spec-label">Weights Checksum (SHA-256)</span>
                <span className="spec-value mono-text" title={modelStatus.model?.sha256}>
                  {modelStatus.model?.sha256 ? `${modelStatus.model.sha256.substring(0, 16)}...` : 'N/A'}
                  {modelStatus.model?.sha256_match && (
                    <Badge variant="safe" size="sm" style={{ marginLeft: 6 }}>VERIFIED</Badge>
                  )}
                </span>
              </div>
              <div className="model-spec-item">
                <span className="spec-label">Inference Runtime</span>
                <span className="spec-value">
                  {modelStatus.device?.primary || 'CPU'} ({modelStatus.device?.runtime || 'ONNX Runtime'})
                </span>
              </div>
              <div className="model-spec-item">
                <span className="spec-label">Provisional Thresholds</span>
                <span className="spec-value">
                  Med &ge; {modelStatus.thresholds?.medium_suspicion} · High &ge; {modelStatus.thresholds?.high_suspicion}
                </span>
              </div>
            </div>
          </div>
        )}
      </div>

      {/* Global Alerts */}
      {errorMessage && (
        <div className="alert-banner alert-critical" style={{ marginBottom: 16 }}>
          <AlertTriangle size={18} />
          <span>{errorMessage}</span>
          <button className="alert-close-btn" onClick={() => setErrorMessage(null)}>
            <X size={14} />
          </button>
        </div>
      )}
      {successMessage && (
        <div className="alert-banner alert-safe" style={{ marginBottom: 16 }}>
          <CheckCircle2 size={18} />
          <span>{successMessage}</span>
          <button className="alert-close-btn" onClick={() => setSuccessMessage(null)}>
            <X size={14} />
          </button>
        </div>
      )}

      {/* Experimental Forensic Model Advisory Banner */}
      <div style={{
        background: '#FFFBEB',
        border: '1px solid #FDE68A',
        borderRadius: 8,
        padding: '10px 14px',
        marginBottom: 16,
        display: 'flex',
        alignItems: 'flex-start',
        gap: 10,
        fontSize: '0.8125rem',
        color: '#92400E'
      }}>
        <AlertTriangle size={16} className="text-amber-600 flex-shrink-0 mt-0.5" />
        <div>
          <strong>Experimental Forensic Model Disclosure:</strong> Deepfake and synthetic media classifications are derived from heuristic frequency-domain analysis (FFT) and vision transformer representations on sampled frames. Scores represent anomaly heuristics rather than definitive proof of artificial generation. Video analysis performs discrete keyframe sampling and does not compute continuous temporal 3D biological deformation.
        </div>
      </div>

      {/* Main Two-Column Layout */}
      <div className="module-two-col-layout">
        {/* Left Column: Media Upload & Controls */}
        <div className="col-controls">
          <Card>
            <CardHeader
              icon={<Video size={20} className="icon-blue" />}
              title="Media Ingestion & Forensic Intake"
              subtitle="Upload an image (JPG, PNG, WebP) or video clip (MP4 &le;60s) for multi-tier inspection"
            />
            <CardBody>
              {/* Mode Selection Tabs */}
              <div className="deepfake-mode-tabs">
                <button
                  type="button"
                  className={`deepfake-tab-btn ${activeTab === 'image' ? 'active' : ''}`}
                  onClick={() => {
                    setActiveTab('image');
                    handleClearFile();
                  }}
                  disabled={isAnalyzing}
                >
                  <ImageIcon size={16} />
                  <span>Image Inspection (10MB)</span>
                </button>
                <button
                  type="button"
                  className={`deepfake-tab-btn ${activeTab === 'video' ? 'active' : ''}`}
                  onClick={() => {
                    setActiveTab('video');
                    handleClearFile();
                  }}
                  disabled={isAnalyzing}
                >
                  <Film size={16} />
                  <span>Video Clip Analysis (50MB)</span>
                </button>
              </div>

              {/* Upload Dropzone */}
              <div
                className={`deepfake-dropzone ${isDragging ? 'dragging' : ''}`}
                onDragOver={handleDragOver}
                onDragLeave={handleDragLeave}
                onDrop={handleDrop}
                onClick={() => fileInputRef.current?.click()}
              >
                <input
                  ref={fileInputRef}
                  type="file"
                  accept={activeTab === 'video' ? 'video/mp4' : 'image/jpeg,image/png,image/webp'}
                  style={{ display: 'none' }}
                  onChange={(e) => {
                    if (e.target.files && e.target.files.length > 0) {
                      handleFileSelect(e.target.files[0]);
                    }
                  }}
                />

                {previewUrl ? (
                  <div className="media-preview-container" onClick={(e) => e.stopPropagation()}>
                    {activeTab === 'video' ? (
                      <video
                        controls
                        src={previewUrl}
                        className="deepfake-player-video"
                      />
                    ) : (
                      <img
                        src={previewUrl}
                        alt="Preview"
                        className="deepfake-preview-image"
                      />
                    )}
                    <div className="media-file-meta-row" style={{ marginTop: 8 }}>
                      <span className="file-name-label">{selectedFile?.name}</span>
                      <button
                        type="button"
                        className="btn-link-danger"
                        onClick={handleClearFile}
                        disabled={isAnalyzing}
                        style={{ fontSize: '0.75rem', marginLeft: 8 }}
                      >
                        Remove
                      </button>
                    </div>
                  </div>
                ) : (
                  <div className="dropzone-empty-prompt">
                    <Upload size={32} className="icon-blue" style={{ marginBottom: 8 }} />
                    <span className="dropzone-primary-text">
                      Drag & drop your {activeTab === 'video' ? 'MP4 video' : 'image file'} here
                    </span>
                    <span className="dropzone-sub-text">
                      or click to browse from your device
                    </span>
                    <span className="dropzone-limit-note">
                      {activeTab === 'video'
                        ? 'MP4 format · Max 50MB · Duration up to 60s'
                        : 'JPG, PNG, WebP · Max 10MB · Min 100x100px'}
                    </span>
                  </div>
                )}
              </div>

              {/* Action Buttons & Status */}
              <div style={{ marginTop: 16 }}>
                {isAnalyzing && (
                  <div style={{ display: 'flex', alignItems: 'center', gap: 12, padding: '12px 16px', background: '#F0F9FF', border: '1px solid #BAE6FD', borderRadius: 8, marginBottom: 12 }}>
                    <StatusMark status="running" />
                    <div>
                      <div style={{ fontSize: '0.8125rem', fontWeight: 600, color: '#0369A1' }}>Forensic AI Inference Active</div>
                      <div style={{ fontSize: '0.75rem', color: '#0284C7' }}>{analysisStatus}</div>
                    </div>
                  </div>
                )}
                <Button
                  variant="primary"
                  onClick={handleAnalyze}
                  disabled={!selectedFile || isAnalyzing}
                  style={{ width: '100%' }}
                >
                  {isAnalyzing ? (
                    <>
                      <RefreshCw size={16} className="spin-icon" style={{ marginRight: 8 }} />
                      <span>{analysisStatus}</span>
                    </>
                  ) : (
                    <>
                      <Sparkles size={16} style={{ marginRight: 8 }} />
                      <span>Execute Deepfake Inspection</span>
                    </>
                  )}
                </Button>
              </div>

              {/* Technical Pipeline Notice */}
              <div className="notice-box-muted" style={{ marginTop: 16 }}>
                <Activity size={14} className="text-muted" />
                <span style={{ fontSize: '0.75rem', color: '#64748B' }}>
                  Pipeline employs 256-dim ViT classification, 2D FFT Discrete Cosine Energy analysis,
                  ELA compression gradients, and temporal video timeline aggregation.
                </span>
              </div>
            </CardBody>
          </Card>
        </div>

        {/* Right Column: Forensic Results & Verdict */}
        <div className="col-results">
          {activeResult ? (
            <Card>
              <CardHeader
                icon={<Layers size={20} className="icon-blue" />}
                title={
                  <div className="doc-title-row" style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                    <span>Forensic Analysis Verdict</span>
                    <Badge variant={getRiskBadgeVariant(activeResult.risk_classification)} size="md" dot>
                      {formatRiskLabel(activeResult.risk_classification)}
                    </Badge>
                  </div>
                }
                subtitle={`Dossier #${activeResult.analysis_id || activeResult.id} · Analyzed on ${activeResult.created_at || 'Recently'}`}
              />
              <CardBody>
                <div className="deepfake-results-body">
                  {/* Calibrated Manipulation Gauge wrapped in SpotlightCard */}
                  <SpotlightCard spotlightColor="rgba(239, 68, 68, 0.15)">
                    <div
                      className={`metric-box ${
                        activeResult.risk_classification === 'high_suspicion'
                          ? 'metric-critical'
                          : activeResult.risk_classification === 'medium_suspicion'
                          ? 'metric-warning'
                          : 'metric-safe'
                      }`}
                      style={{ border: 'none', background: 'transparent' }}
                    >
                      <div className="metric-box-header">
                        <span className="metric-label">Manipulation Index</span>
                        {activeResult.risk_classification === 'high_suspicion' ? (
                          <ShieldAlert size={18} className="text-critical" />
                        ) : activeResult.risk_classification === 'medium_suspicion' ? (
                          <AlertTriangle size={18} className="text-warning" />
                        ) : (
                          <CheckCircle2 size={18} className="text-safe" />
                        )}
                      </div>
                      <div className="metric-value">
                        <Counter value={activeResult.manipulation_score} /> <span style={{ fontSize: '1rem', fontWeight: 500 }}>/ 100</span>
                      </div>

                      {/* Calibrated Threshold Visual Bar */}
                      <div className="threshold-meter-track" style={{ marginTop: 8 }}>
                        <div
                          className="threshold-meter-fill"
                          style={{
                            width: `${Math.min(100, Math.max(0, activeResult.manipulation_score))}%`,
                            backgroundColor:
                              activeResult.manipulation_score >= 70
                                ? '#DC2626'
                                : activeResult.manipulation_score >= 40
                                ? '#D97706'
                                : '#16A34A',
                          }}
                        />
                      </div>
                      <div className="threshold-labels-row">
                        <span>0 (Authentic)</span>
                        <span style={{ color: '#D97706' }}>40 (Elevated)</span>
                        <span style={{ color: '#DC2626' }}>70 (High)</span>
                        <span>100</span>
                      </div>

                      <div className="metric-caption" style={{ marginTop: 6 }}>
                        Confidence Score: {activeResult.confidence_score}% · Model Score: {Number(activeResult.model_score).toFixed(4)}
                      </div>
                    </div>
                  </SpotlightCard>

                  {/* Forensic Attribution Explanation */}
                  <div
                    className={`analysis-callout ${
                      activeResult.risk_classification === 'high_suspicion'
                        ? 'callout-critical'
                        : activeResult.risk_classification === 'medium_suspicion'
                        ? 'callout-warning'
                        : 'callout-safe'
                    }`}
                    style={{ marginTop: 14 }}
                  >
                    <div className="callout-text">
                      <strong>Forensic Attribution:</strong>
                      <p style={{ marginTop: 4 }}>{activeResult.explanation}</p>
                    </div>
                  </div>

                  {/* Forensic Quadrant (4 distinct analysis panels) */}
                  <h4 className="sub-section-title" style={{ marginTop: 16 }}>Multi-Spectral Forensic Quadrant</h4>
                  <div className="forensic-quadrant-grid">
                    {/* Quadrant 1: ViT Model */}
                    <div className="forensic-panel">
                      <div className="forensic-panel-title">
                        <Cpu size={14} className="icon-blue" />
                        <span>Vision Transformer (ViT)</span>
                      </div>
                      <div className="forensic-panel-body">
                        <div className="metric-row">
                          <span className="metric-sublabel">P(Synthetic):</span>
                          <strong>
                            {modelPred ? `${Math.round(modelPred.p_deepfake * 100)}%` : 'N/A'}
                          </strong>
                        </div>
                        <div className="metric-row">
                          <span className="metric-sublabel">P(Authentic):</span>
                          <span>
                            {modelPred ? `${Math.round(modelPred.p_realism * 100)}%` : 'N/A'}
                          </span>
                        </div>
                        <div className="metric-row">
                          <span className="metric-sublabel">Architecture:</span>
                          <span style={{ fontSize: '0.6875rem' }}>
                            {modelPred?.architecture || 'ViT Patch16-224'}
                          </span>
                        </div>
                      </div>
                    </div>

                    {/* Quadrant 2: 2D FFT Spectral Analysis */}
                    <div className="forensic-panel">
                      <div className="forensic-panel-title">
                        <Activity size={14} className="icon-blue" />
                        <span>Spectral 2D FFT</span>
                      </div>
                      <div className="forensic-panel-body">
                        <div className="metric-row">
                          <span className="metric-sublabel">High-Freq Energy:</span>
                          <strong>
                            {forensicObs?.spectral_frequency?.high_frequency_energy_ratio !== undefined
                              ? `${(forensicObs.spectral_frequency.high_frequency_energy_ratio * 100).toFixed(2)}%`
                              : 'N/A'}
                          </strong>
                        </div>
                        <div className="metric-row">
                          <span className="metric-sublabel">Spectral Anomaly:</span>
                          {forensicObs?.spectral_frequency?.spectral_anomaly_detected ? (
                            <Badge variant="critical" size="sm">ANOMALOUS</Badge>
                          ) : (
                            <Badge variant="safe" size="sm">NORMAL</Badge>
                          )}
                        </div>
                        <div className="metric-row">
                          <span className="metric-sublabel">Spectral Score:</span>
                          <span>{forensicObs?.spectral_frequency?.score ?? 'N/A'} / 100</span>
                        </div>
                      </div>
                    </div>

                    {/* Quadrant 3: Error Level Analysis (ELA) */}
                    <div className="forensic-panel">
                      <div className="forensic-panel-title">
                        <Layers size={14} className="icon-blue" />
                        <span>Compression (ELA)</span>
                      </div>
                      <div className="forensic-panel-body">
                        <div className="metric-row">
                          <span className="metric-sublabel">Difference Mean:</span>
                          <strong>
                            {forensicObs?.compression_ela?.ela_mean_difference !== undefined
                              ? forensicObs.compression_ela.ela_mean_difference.toFixed(2)
                              : 'N/A'}
                          </strong>
                        </div>
                        <div className="metric-row">
                          <span className="metric-sublabel">Resave Inconsistency:</span>
                          {forensicObs?.compression_ela?.ela_anomaly_detected ? (
                            <Badge variant="warning" size="sm">FLAGGED</Badge>
                          ) : (
                            <Badge variant="safe" size="sm">COHERENT</Badge>
                          )}
                        </div>
                        <div className="metric-row">
                          <span className="metric-sublabel">Compression Score:</span>
                          <span>{forensicObs?.compression_ela?.score ?? 'N/A'} / 100</span>
                        </div>
                      </div>
                    </div>

                    {/* Quadrant 4: Boundary & Texture Consistency */}
                    <div className="forensic-panel">
                      <div className="forensic-panel-title">
                        <Sparkles size={14} className="icon-blue" />
                        <span>Texture Gradients</span>
                      </div>
                      <div className="forensic-panel-body">
                        <div className="metric-row">
                          <span className="metric-sublabel">Texture Ratio:</span>
                          <strong>
                            {forensicObs?.boundary_consistency?.texture_ratio !== undefined
                              ? forensicObs.boundary_consistency.texture_ratio.toFixed(2)
                              : 'N/A'}
                          </strong>
                        </div>
                        <div className="metric-row">
                          <span className="metric-sublabel">Boundary Discontinuity:</span>
                          {forensicObs?.boundary_consistency?.boundary_discontinuity ? (
                            <Badge variant="critical" size="sm">DISCONTINUOUS</Badge>
                          ) : (
                            <Badge variant="safe" size="sm">NATURAL</Badge>
                          )}
                        </div>
                        <div className="metric-row">
                          <span className="metric-sublabel">Face Detected:</span>
                          <span>{forensicObs?.face_detected ? 'Yes' : 'No'}</span>
                        </div>
                      </div>
                    </div>
                  </div>

                  {/* Metadata Audit & Editing Traces */}
                  <div className="metadata-audit-card" style={{ marginTop: 14 }}>
                    <div className="audit-header" style={{ display: 'flex', alignItems: 'center', gap: 6, marginBottom: 6 }}>
                      <FileText size={14} className="icon-blue" />
                      <strong style={{ fontSize: '0.8125rem' }}>Embedded Metadata & Editor Audit</strong>
                    </div>
                    {forensicObs?.metadata_audit?.ai_generation_markers &&
                    forensicObs.metadata_audit.ai_generation_markers.length > 0 ? (
                      <div className="metadata-tag-group">
                        <Badge variant="critical" size="sm">AI GENERATION TAGS</Badge>
                        <span style={{ fontSize: '0.75rem', marginLeft: 6 }}>
                          {forensicObs.metadata_audit.ai_generation_markers.join(', ')}
                        </span>
                      </div>
                    ) : null}
                    {forensicObs?.metadata_audit?.editor_post_processing_markers &&
                    forensicObs.metadata_audit.editor_post_processing_markers.length > 0 ? (
                      <div className="metadata-tag-group" style={{ marginTop: 4 }}>
                        <Badge variant="neutral" size="sm">EDITOR SOFTWARE (POST-PROCESSING)</Badge>
                        <span style={{ fontSize: '0.75rem', marginLeft: 6, color: '#64748B' }}>
                          {forensicObs.metadata_audit.editor_post_processing_markers.join(', ')} (Note: Editing alone is not deepfake proof)
                        </span>
                      </div>
                    ) : null}
                    {!forensicObs?.metadata_audit?.ai_generation_markers?.length &&
                     !forensicObs?.metadata_audit?.editor_post_processing_markers?.length && (
                      <span style={{ fontSize: '0.75rem', color: '#64748B' }}>
                        No suspicious AI generative software tags or metadata anomalies identified.
                      </span>
                    )}
                  </div>

                  {/* Video Frame Timeline (if video) */}
                  {timeline.length > 0 && (
                    <div className="timeline-container">
                      <div className="timeline-header">
                        <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                          <Film size={16} className="icon-blue" />
                          <strong style={{ fontSize: '0.8125rem' }}>Temporal Video Frame Timeline ({timeline.length} Sampled Frames)</strong>
                        </div>
                        {videoMeta && (
                          <span style={{ fontSize: '0.6875rem', color: '#64748B' }}>
                            {videoMeta.duration_seconds}s duration · {videoMeta.resolution} · {videoMeta.fps} fps
                          </span>
                        )}
                      </div>

                      {temporalStats && (
                        <div className="timeline-stats-summary" style={{ fontSize: '0.75rem', color: '#475569', marginBottom: 8 }}>
                          Mean Score: <strong>{temporalStats.mean_frame_score}</strong> · 75th Percentile: <strong>{temporalStats.p75_frame_score}</strong> · Max Frame: <strong>{temporalStats.max_frame_score}</strong> · Variance &sigma;: <strong>{temporalStats.temporal_variance_std}</strong>
                        </div>
                      )}

                      <div className="timeline-track">
                        {timeline.map((frame, idx) => (
                          <div
                            key={idx}
                            className={`timeline-frame-card ${
                              frame.suspicion === 'high'
                                ? 'suspicious-high'
                                : frame.suspicion === 'medium'
                                ? 'suspicious-medium'
                                : ''
                            }`}
                          >
                            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                              <span style={{ fontWeight: 600 }}>#{frame.frame_index}</span>
                              <Badge
                                variant={
                                  frame.suspicion === 'high'
                                    ? 'critical'
                                    : frame.suspicion === 'medium'
                                    ? 'warning'
                                    : 'safe'
                                }
                                size="sm"
                              >
                                {frame.suspicion.toUpperCase()}
                              </Badge>
                            </div>
                            <span style={{ color: '#64748B' }}>{frame.timestamp_sec.toFixed(1)}s</span>
                            <div>
                              <span>Score: <strong>{frame.score}</strong></span>
                            </div>
                            {frame.spectral_anomaly && (
                              <Badge variant="critical" size="sm">FFT PEAK</Badge>
                            )}
                          </div>
                        ))}
                      </div>
                    </div>
                  )}

                  {/* Recommended Actions */}
                  {activeResult.recommended_actions && activeResult.recommended_actions.length > 0 && (
                    <div className="actions-section" style={{ marginTop: 16 }}>
                      <strong style={{ fontSize: '0.8125rem', color: '#334155' }}>Recommended Security Actions:</strong>
                      <ul className="rec-actions-list" style={{ marginTop: 6, paddingLeft: 18, fontSize: '0.75rem', color: '#475569' }}>
                        {activeResult.recommended_actions.map((act, i) => (
                          <li key={i} style={{ marginBottom: 4 }}>{act}</li>
                        ))}
                      </ul>
                    </div>
                  )}

                  {/* Action Bar: Download Report with SHA-256 Integrity Checksum & Erasure */}
                  <div className="dossier-actions-bar" style={{ display: 'flex', gap: 10, marginTop: 18 }}>
                    <Button
                      variant="secondary"
                      size="sm"
                      onClick={() => handleDownloadReport(activeResult.analysis_id || activeResult.id)}
                      title="Forensic Report with SHA-256 Integrity Checksum"
                    >
                      <Download size={14} style={{ marginRight: 6 }} />
                      <span>Download Forensic Report (.txt)</span>
                    </Button>
                    <Button
                      variant="danger"
                      size="sm"
                      onClick={() => handleDeleteDossier(activeResult.analysis_id || activeResult.id)}
                    >
                      <Trash2 size={14} style={{ marginRight: 6 }} />
                      <span>Erase Dossier</span>
                    </Button>
                  </div>
                </div>
              </CardBody>
            </Card>
          ) : (
            <Card>
              <CardBody>
                <div className="empty-analysis-prompt" style={{ textAlign: 'center', padding: '48px 24px' }}>
                  <ShieldAlert size={48} className="icon-blue" style={{ marginBottom: 12, opacity: 0.6 }} />
                  <h3 style={{ fontSize: '1.125rem', fontWeight: 600, color: '#1E293B', marginBottom: 6 }}>
                    No Active Forensic Dossier
                  </h3>
                  <p style={{ fontSize: '0.8125rem', color: '#64748B', maxWidth: 420, margin: '0 auto' }}>
                    Upload a high-resolution portrait or video clip on the left, or select a previously analyzed
                    investigation dossier from your history below to inspect its multi-spectral breakdown.
                  </p>
                </div>
              </CardBody>
            </Card>
          )}
        </div>
      </div>

      {/* Historical Forensic Dossiers Table */}
      <div className="module-history-section" style={{ marginTop: 24 }}>
        <Card>
          <CardHeader
            icon={<History size={20} className="icon-blue" />}
            title="Forensic Investigation History & Audit Archive"
            subtitle="Securely isolated cryptographic records of your synthetic media evaluations (Right to Erasure supported)"
          />
          <CardBody>
            {isLoadingHistory ? (
              <div style={{ textAlign: 'center', padding: 24, color: '#64748B' }}>
                <RefreshCw size={20} className="spin-icon" style={{ marginBottom: 8 }} />
                <div>Loading historical dossiers...</div>
              </div>
            ) : history.length === 0 ? (
              <div style={{ textAlign: 'center', padding: 32, color: '#64748B' }}>
                <Clock size={24} style={{ marginBottom: 8, opacity: 0.5 }} />
                <div>No historical deepfake forensic analyses recorded yet.</div>
              </div>
            ) : (
              <div className="table-responsive">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Dossier ID</th>
                      <th>Media File</th>
                      <th>Type</th>
                      <th>Manipulation Index</th>
                      <th>Risk Classification</th>
                      <th>Timestamp</th>
                      <th>Actions</th>
                    </tr>
                  </thead>
                  <tbody>
                    {history.map((item) => (
                      <tr key={item.id} className={activeResult?.id === item.id ? 'active-row' : ''}>
                        <td className="mono-text">#{item.analysis_id || item.id}</td>
                        <td style={{ fontWeight: 500 }}>{item.file_name}</td>
                        <td>
                          <Badge variant={item.media_type === 'video' ? 'primary' : 'neutral'} size="sm">
                            {item.media_type.toUpperCase()}
                          </Badge>
                        </td>
                        <td>
                          <span
                            style={{
                              fontWeight: 700,
                              color:
                                item.manipulation_score >= 70
                                  ? '#DC2626'
                                  : item.manipulation_score >= 40
                                  ? '#D97706'
                                  : '#16A34A',
                            }}
                          >
                            {item.manipulation_score}%
                          </span>
                        </td>
                        <td>
                          <Badge variant={getRiskBadgeVariant(item.risk_classification)} size="sm">
                            {formatRiskLabel(item.risk_classification)}
                          </Badge>
                        </td>
                        <td style={{ fontSize: '0.75rem', color: '#64748B' }}>
                          {item.created_at}
                        </td>
                        <td>
                          <div style={{ display: 'flex', gap: 6 }}>
                            <Button
                              variant="secondary"
                              size="sm"
                              onClick={() => setActiveResult(item)}
                            >
                              Inspect
                            </Button>
                            <Button
                              variant="secondary"
                              size="sm"
                              onClick={() => handleDownloadReport(item.analysis_id || item.id)}
                              title="Download Forensic Report with SHA-256 Integrity Checksum"
                            >
                              <Download size={12} />
                            </Button>
                            <Button
                              variant="danger"
                              size="sm"
                              onClick={() => handleDeleteDossier(item.analysis_id || item.id)}
                              title="Erase Dossier"
                            >
                              <Trash2 size={12} />
                            </Button>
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
      </div>
    </PageTransition>
  );
};

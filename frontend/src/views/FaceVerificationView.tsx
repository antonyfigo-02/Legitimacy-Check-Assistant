import React, { useState, useEffect, useRef } from 'react';
import { Card, CardHeader, CardBody } from '../components/common/Card';
import { Badge } from '../components/common/Badge';
import { Button } from '../components/common/Button';
import { useAuth } from '../context/AuthContext';
import {
  ScanFace,
  Camera,
  Upload,
  ShieldCheck,
  CheckCircle2,
  AlertTriangle,
  XCircle,
  History,
  Lock,
  Trash2,
  Cpu,
  Info,
  RefreshCw,
  EyeOff,
  ImageIcon
} from 'lucide-react';
import { FaceVerificationRecord, FaceModelStatus } from '../types';
import {
  fetchFaceModelStatus,
  verifyFaceBiometrics,
  fetchFaceHistory,
  deleteFaceVerification
} from '../services/api';
import PageTransition from '../components/common/PageTransition';
import WorkflowStepper from '../components/common/WorkflowStepper';
import SpotlightCard from '../components/SpotlightCard';
import StatusMark from '../components/StatusMark';

export const FaceVerificationView: React.FC = () => {
  const { user } = useAuth();

  // Biometric consent state
  const [hasConsent, setHasConsent] = useState<boolean>(false);
  const [consentPurpose, setConsentPurpose] = useState<string>('identity_verification');

  // Input files and preview URLs
  const [docFile, setDocFile] = useState<File | null>(null);
  const [docPreview, setDocPreview] = useState<string | null>(null);
  const [isDocDragging, setIsDocDragging] = useState<boolean>(false);
  const docInputRef = useRef<HTMLInputElement>(null);

  const [selfieFile, setSelfieFile] = useState<File | null>(null);
  const [selfiePreview, setSelfiePreview] = useState<string | null>(null);
  const [isSelfieDragging, setIsSelfieDragging] = useState<boolean>(false);
  const selfieInputRef = useRef<HTMLInputElement>(null);

  // Analysis & Processing state
  const [isVerifying, setIsVerifying] = useState<boolean>(false);
  const [analysisStep, setAnalysisStep] = useState<string>('Ready for biometric verification');
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [successMessage, setSuccessMessage] = useState<string | null>(null);

  // Active result & Historical dossiers
  const [activeResult, setActiveResult] = useState<FaceVerificationRecord | null>(null);
  const [history, setHistory] = useState<FaceVerificationRecord[]>([]);
  const [isLoadingHistory, setIsLoadingHistory] = useState<boolean>(false);

  // Model diagnostics state
  const [modelStatus, setModelStatus] = useState<FaceModelStatus | null>(null);
  const [showModelDetails, setShowModelDetails] = useState<boolean>(false);

  // Load models status and verification history on mount
  useEffect(() => {
    loadModelStatus();
    if (user) {
      loadHistory();
    }
  }, [user]);

  const loadModelStatus = async () => {
    const res = await fetchFaceModelStatus();
    if (res.data) {
      setModelStatus(res.data);
    }
  };

  // Helper to normalize backend record into consistent frontend view model
  const normalizeRecord = (raw: any): FaceVerificationRecord => {
    if (!raw) return raw;
    const qa = raw.quality_assessment || {};
    const docQa = qa.document_portrait || raw.documentQuality || {};
    const selfieQa = qa.selfie || raw.selfieQuality || {};
    const docQual = docQa.quality || {};
    const selfieQual = selfieQa.quality || {};

    const rawCosine = raw.similarity_score !== undefined
      ? Number(raw.similarity_score)
      : (raw.cosineSimilarity !== undefined ? Number(raw.cosineSimilarity) : 0);

    const outcome = raw.decision_outcome || raw.matchOutcome || (raw.verdict === 'match' ? 'match_candidate' : 'no_match');

    return {
      id: String(raw.id || raw.verification_id || 'N/A'),
      documentPortraitName: docQa.file_name || raw.documentPortraitName || 'Document Portrait',
      selfieImageName: selfieQa.file_name || raw.selfieImageName || 'Comparison Image',
      hasUserConsent: Boolean(raw.has_user_consent ?? raw.hasUserConsent ?? true),
      consentReference: raw.consent?.reference || raw.consent_reference || raw.consentReference || `CONSENT-${raw.id}`,
      similarityScore: rawCosine >= 0 ? Math.min(100, Math.round(rawCosine * 1000) / 10) : 0,
      cosineSimilarity: rawCosine,
      calibratedThreshold: Number(raw.threshold_used || raw.calibratedThreshold || 0.363),
      matchOutcome: outcome as 'match_candidate' | 'no_match' | 'inconclusive',
      faceDetected: Boolean(docQa.face_detected && selfieQa.face_detected),
      documentQuality: {
        faces_detected: docQa.face_count ?? 1,
        blur_laplacian_variance: docQual.laplacian_variance ?? 200,
        blur_status: docQual.is_blurry ? 'blurry' : 'sharp',
        mean_illumination: docQual.mean_illumination ?? 120,
        lighting_status: (docQual.is_underexposed ? 'underexposed' : (docQual.is_overexposed ? 'overexposed' : 'adequate')),
        contrast_stddev: docQual.contrast_std ?? 45,
        contrast_status: docQual.is_low_contrast ? 'low_contrast' : 'adequate',
        passed: !docQual.is_blurry && !docQual.is_underexposed && !docQual.is_overexposed,
        rejection_reasons: []
      },
      selfieQuality: {
        faces_detected: selfieQa.face_count ?? 1,
        blur_laplacian_variance: selfieQual.laplacian_variance ?? 200,
        blur_status: selfieQual.is_blurry ? 'blurry' : 'sharp',
        mean_illumination: selfieQual.mean_illumination ?? 120,
        lighting_status: (selfieQual.is_underexposed ? 'underexposed' : (selfieQual.is_overexposed ? 'overexposed' : 'adequate')),
        contrast_stddev: selfieQual.contrast_std ?? 45,
        contrast_status: selfieQual.is_low_contrast ? 'low_contrast' : 'adequate',
        passed: !selfieQual.is_blurry && !selfieQual.is_underexposed && !selfieQual.is_overexposed,
        rejection_reasons: []
      },
      liveness: {
        status: raw.liveness?.status || 'not_verified_still_image',
        score: Number(raw.liveness?.score || 0.0),
        method: raw.liveness?.method || 'still_image_analysis',
        description: raw.liveness?.notice || raw.liveness?.description || 'Still 2D photograph analysis cannot verify presentation attacks.',
        advisory: raw.liveness?.notice || raw.liveness?.advisory || '2D still image comparison cannot evaluate presentation attacks (PAD). Active biological liveness, depth variation, and video playback defense are unverified.'
      },
      explanation: raw.explanation || '1:1 facial biometric analysis completed.',
      recommendedActions: raw.recommendedActions || (outcome === 'match_candidate'
        ? ['Verify secondary document attributes', 'Proceed with account authorization']
        : ['Request identity document re-capture', 'Initiate manual supervisory review']),
      privacyStatement: raw.disclaimer || 'Zero biometric template persistence. Ephemeral CPU inference.',
      timestamp: raw.created_at ? new Date(raw.created_at).toLocaleString() : (raw.timestamp || 'Just now')
    };
  };

  const loadHistory = async () => {
    setIsLoadingHistory(true);
    const res = await fetchFaceHistory(15);
    if (res.data && Array.isArray(res.data)) {
      const normalized = res.data.map(normalizeRecord);
      setHistory(normalized);
      if (!activeResult && normalized.length > 0) {
        setActiveResult(normalized[0]);
      }
    }
    setIsLoadingHistory(false);
  };

  // Document file selection handler
  const handleDocFileSelect = (file: File) => {
    if (!['image/jpeg', 'image/png', 'image/jpg'].includes(file.type)) {
      setErrorMessage('Unsupported file format. Please upload JPG or PNG images.');
      return;
    }
    if (file.size > 10 * 1024 * 1024) {
      setErrorMessage('Image size exceeds maximum limit of 10 MB.');
      return;
    }
    setDocFile(file);
    setDocPreview(URL.createObjectURL(file));
    setErrorMessage(null);
  };

  const handleRemoveDocFile = () => {
    setDocFile(null);
    setDocPreview(null);
    if (docInputRef.current) docInputRef.current.value = '';
  };

  // Selfie file selection handler
  const handleSelfieFileSelect = (file: File) => {
    if (!['image/jpeg', 'image/png', 'image/jpg'].includes(file.type)) {
      setErrorMessage('Unsupported file format. Please upload JPG or PNG images.');
      return;
    }
    if (file.size > 10 * 1024 * 1024) {
      setErrorMessage('Image size exceeds maximum limit of 10 MB.');
      return;
    }
    setSelfieFile(file);
    setSelfiePreview(URL.createObjectURL(file));
    setErrorMessage(null);
  };

  const handleRemoveSelfieFile = () => {
    setSelfieFile(null);
    setSelfiePreview(null);
    if (selfieInputRef.current) selfieInputRef.current.value = '';
  };

  // Run Biometric Verification
  const handleRunVerification = async () => {
    if (!hasConsent) {
      setErrorMessage('Mandatory biometric consent is required before performing facial verification.');
      return;
    }
    if (!docFile || !selfieFile) {
      setErrorMessage('Both a Document Portrait and a Comparison Image are required.');
      return;
    }

    setIsVerifying(true);
    setErrorMessage(null);
    setSuccessMessage(null);
    setAnalysisStep('Uploading images & validating file security...');

    try {
      setAnalysisStep('Assessing optical quality & YuNet face detection...');
      const res = await verifyFaceBiometrics(docFile, selfieFile, hasConsent, consentPurpose);

      if (res.error) {
        setErrorMessage(res.error);
        setIsVerifying(false);
        return;
      }

      if (res.data) {
        const normalized = normalizeRecord(res.data);
        setActiveResult(normalized);
        setSuccessMessage('Biometric 1:1 facial analysis completed successfully.');
        loadHistory();
      }
    } catch (err: unknown) {
      setErrorMessage(err instanceof Error ? err.message : 'Biometric verification encountered an error.');
    } finally {
      setIsVerifying(false);
      setAnalysisStep('Ready for biometric verification');
    }
  };

  // Delete Dossier (Right to Erasure)
  const handleDeleteDossier = async (verificationId: string) => {
    if (!window.confirm(`Revoke and purge biometric audit dossier ${verificationId}?`)) {
      return;
    }
    const res = await deleteFaceVerification(verificationId);
    if (res.data) {
      setHistory(prev => prev.filter(item => item.id !== verificationId));
      if (activeResult?.id === verificationId) {
        setActiveResult(null);
      }
      setSuccessMessage(`Biometric audit record ${verificationId} purged.`);
    } else {
      setErrorMessage(res.error || 'Failed to delete verification dossier.');
    }
  };

  // Outcome color mappings
  const getOutcomeBadge = (outcome: string) => {
    switch (outcome) {
      case 'match_candidate':
        return <Badge variant="safe" size="md" dot>MATCH CANDIDATE</Badge>;
      case 'no_match':
        return <Badge variant="critical" size="md" dot>NO MATCH</Badge>;
      case 'inconclusive':
      default:
        return <Badge variant="warning" size="md" dot>INCONCLUSIVE</Badge>;
    }
  };

  const workflowSteps = [
    { id: 'consent', label: 'DPDP Consent', description: hasConsent ? 'Recorded' : 'Consent Required' },
    { id: 'document', label: 'Reference ID', description: docFile ? (docFile.name.length > 16 ? docFile.name.substring(0, 14) + '...' : docFile.name) : 'Photo Intake' },
    { id: 'comparison', label: 'Comparison Image', description: selfieFile ? (selfieFile.name.length > 16 ? selfieFile.name.substring(0, 14) + '...' : selfieFile.name) : 'Comparison Intake' },
    { id: 'vectors', label: 'DNN Extraction', description: modelStatus?.ready ? 'YuNet + SFace' : 'DNN Engine' },
    { id: 'match', label: 'Match Verdict', description: activeResult ? activeResult.matchOutcome.replace('_', ' ').toUpperCase() : 'Pending' },
  ];
  const currentStep = activeResult ? 5 : isVerifying ? 4 : (docFile && selfieFile && hasConsent) ? 3 : (docFile || selfieFile) ? 2 : 1;

  return (
    <PageTransition className="module-page-container">
      {/* Module Title Banner */}
      <div className="module-banner-header header-gradient-cyan-blue">
        <div className="module-meta-group">
          <Badge variant="primary" size="md">Module 02</Badge>
          <span className="biometric-accent-tag">1:1 BIOMETRIC VERIFICATION</span>
          {modelStatus?.ready ? (
            <span className="model-pill-badge">
              <Cpu size={12} /> YuNet & SFace Ready (CPU DNN)
            </span>
          ) : (
            <span className="module-status-tag">Loading AI Models...</span>
          )}
        </div>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', flexWrap: 'wrap', gap: 12 }}>
          <div>
            <h1 className="page-heading">Facial Biometric & Similarity Verification</h1>
            <p className="page-subheading">
              1-to-1 facial comparison between credential portrait photos and comparison images using
              calibrated deep feature embeddings (YuNet detection + SFace recognition). Still-image face comparison only. Liveness is not verified. Ephemeral CPU processing with zero permanent template retention.
            </p>
          </div>
          <Button
            variant="outline"
            size="sm"
            icon={<Cpu size={14} />}
            onClick={() => setShowModelDetails(!showModelDetails)}
          >
            {showModelDetails ? 'Hide Model Details' : 'Model Provenance & Hashes'}
          </Button>
        </div>
      </div>

      {/* Interactive Workflow Pipeline */}
      <WorkflowStepper steps={workflowSteps} currentStep={currentStep} />

      {/* Model Diagnostics Drawer */}
      {showModelDetails && modelStatus && (
        <div style={{ marginBottom: 20 }}>
          <Card>
            <CardHeader
              icon={<Cpu size={18} className="icon-blue" />}
              title="Computer Vision AI Models & Calibration Diagnostics"
              subtitle="Pretrained OpenCV Zoo ONNX models with verified cryptographic SHA-256 integrity"
            />
            <CardBody>
              <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(320px, 1fr))', gap: 14 }}>
                <div style={{ padding: 12, background: '#F8FAFC', borderRadius: 8, border: '1px solid #E2E8F0', fontSize: '0.8125rem' }}>
                  <div style={{ fontWeight: 700, color: '#1E293B', marginBottom: 4 }}>
                    Detector: {modelStatus.yunet.model_name}
                  </div>
                  <div style={{ color: '#64748B', fontSize: '0.75rem' }}>
                    Framework: {modelStatus.yunet.framework} · License: {modelStatus.yunet.license}
                  </div>
                  <div style={{ marginTop: 6, fontFamily: 'monospace', fontSize: '0.6875rem', wordBreak: 'break-all' }}>
                    SHA-256: {modelStatus.yunet.sha256}
                  </div>
                  <div style={{ marginTop: 4 }}>
                    <Badge variant={modelStatus.yunet.sha256_match ? 'safe' : 'critical'} size="sm">
                      {modelStatus.yunet.sha256_match ? 'HASH VERIFIED' : 'INTEGRITY MISMATCH'}
                    </Badge>
                  </div>
                </div>

                <div style={{ padding: 12, background: '#F8FAFC', borderRadius: 8, border: '1px solid #E2E8F0', fontSize: '0.8125rem' }}>
                  <div style={{ fontWeight: 700, color: '#1E293B', marginBottom: 4 }}>
                    Recognizer: {modelStatus.sface.model_name}
                  </div>
                  <div style={{ color: '#64748B', fontSize: '0.75rem' }}>
                    Framework: {modelStatus.sface.framework} · License: {modelStatus.sface.license}
                  </div>
                  <div style={{ marginTop: 6, fontFamily: 'monospace', fontSize: '0.6875rem', wordBreak: 'break-all' }}>
                    SHA-256: {modelStatus.sface.sha256}
                  </div>
                  <div style={{ marginTop: 4, display: 'flex', gap: 8, alignItems: 'center' }}>
                    <Badge variant={modelStatus.sface.sha256_match ? 'safe' : 'critical'} size="sm">
                      {modelStatus.sface.sha256_match ? 'HASH VERIFIED' : 'INTEGRITY MISMATCH'}
                    </Badge>
                    <span style={{ fontSize: '0.75rem', color: '#64748B' }}>
                      Cosine Threshold: <strong>{modelStatus.calibrated_threshold}</strong> (FAR &lt; 0.1%)
                    </span>
                  </div>
                </div>
              </div>
            </CardBody>
          </Card>
        </div>
      )}

      {/* Mandatory Biometric Consent Gate */}
      <div className="consent-gate-card" style={{ borderColor: hasConsent ? '#6366F1' : '#CBD5E1' }}>
        <div className="consent-gate-icon">
          <Lock size={22} style={{ color: hasConsent ? '#6366F1' : '#64748B' }} />
        </div>
        <div className="consent-gate-content">
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 8 }}>
            <strong>Mandatory Biometric Processing & Privacy Consent (GDPR Art. 9 / BIPA Compliant)</strong>
            <span style={{ fontSize: '0.75rem', color: '#64748B' }}>
              Purpose: <strong>{consentPurpose.replace('_', ' ').toUpperCase()}</strong>
            </span>
          </div>
          <p style={{ margin: '6px 0 10px 0', fontSize: '0.8125rem', color: '#475569' }}>
            IDGuard strictly enforces explicit opt-in prior to extracting 128-dimensional facial embeddings.
            All facial data is processed ephemerally in volatile memory on local CPU. Raw facial images and embeddings
            are <strong>never permanently retained</strong> or pooled into identification databases. You retain an absolute right to erasure.
            <span style={{ display: 'block', marginTop: 4, fontWeight: 600, color: '#B45309' }}>
              Still-image face comparison only. Liveness is not verified.
            </span>
          </p>
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 12 }}>
            <label className="consent-checkbox-label" style={{ cursor: 'pointer', display: 'flex', alignItems: 'center', gap: 8 }}>
              <input
                type="checkbox"
                checked={hasConsent}
                onChange={(e) => setHasConsent(e.target.checked)}
                style={{ width: 18, height: 18, cursor: 'pointer', accentColor: '#6366F1' }}
              />
              <span style={{ fontWeight: 600, color: hasConsent ? '#1E293B' : '#64748B', fontSize: '0.8125rem' }}>
                I give explicit, informed consent for 1:1 facial biometric comparison for identity verification.
              </span>
            </label>

            <select
              value={consentPurpose}
              onChange={(e) => setConsentPurpose(e.target.value)}
              style={{ padding: '4px 8px', borderRadius: 4, border: '1px solid #CBD5E1', fontSize: '0.75rem', background: '#FFF' }}
            >
              <option value="identity_verification">Identity Verification</option>
              <option value="credential_reauthentication">Credential Re-authentication</option>
              <option value="fraud_investigation">Fraud Investigation</option>
            </select>
          </div>
        </div>
      </div>

      {/* Processing Status Feedback */}
      {isVerifying && (
        <div style={{ padding: '14px 18px', background: 'rgba(239, 246, 255, 0.9)', border: '1px solid #BFDBFE', borderRadius: 10, display: 'flex', alignItems: 'center', gap: 14, marginBottom: 16 }}>
          <StatusMark status="running" />
          <div>
            <div style={{ fontSize: '0.875rem', fontWeight: 600, color: '#1E40AF' }}>Biometric Extraction & Matching in Progress</div>
            <div style={{ fontSize: '0.75rem', color: '#3B82F6', marginTop: 2 }}>{analysisStep}</div>
          </div>
        </div>
      )}

      {/* Error / Success Notifications */}
      {errorMessage && (
        <div style={{ padding: '12px 16px', background: '#FEF2F2', border: '1px solid #FCA5A5', borderRadius: 8, color: '#991B1B', display: 'flex', alignItems: 'center', gap: 10, marginBottom: 16 }}>
          <AlertTriangle size={18} />
          <span style={{ fontSize: '0.8125rem', fontWeight: 500 }}>{errorMessage}</span>
        </div>
      )}

      {successMessage && (
        <div style={{ padding: '12px 16px', background: '#F0FDF4', border: '1px solid #86EFAC', borderRadius: 8, color: '#166534', display: 'flex', alignItems: 'center', gap: 10, marginBottom: 16 }}>
          <CheckCircle2 size={18} />
          <span style={{ fontSize: '0.8125rem', fontWeight: 500 }}>{successMessage}</span>
        </div>
      )}

      {/* Main 2-Column Work Area */}
      <div className="module-two-col-layout">
        {/* Left Column: Dual Dropzones & Controls */}
        <div className="col-controls">
          <Card>
            <CardHeader
              icon={<ScanFace size={20} className="icon-blue" />}
              title="1:1 Biometric Pair Input"
              subtitle="Upload Document Portrait and Comparison Image (JPG, JPEG, PNG, max 10MB)"
            />
            <CardBody>
              <div className="face-comparison-layout">
                {/* Source 1: Document Portrait */}
                <div className="face-image-panel">
                  <div className="face-panel-header">
                    <span>Source 1: Document Portrait</span>
                  </div>

                  <input
                    type="file"
                    ref={docInputRef}
                    accept="image/jpeg,image/png,image/jpg"
                    style={{ display: 'none' }}
                    onChange={(e) => {
                      if (e.target.files && e.target.files[0]) {
                        handleDocFileSelect(e.target.files[0]);
                      }
                    }}
                  />

                  <div
                    className={`face-dropzone ${isDocDragging ? 'dragging' : ''}`}
                    onDragOver={(e) => { e.preventDefault(); setIsDocDragging(true); }}
                    onDragLeave={() => setIsDocDragging(false)}
                    onDrop={(e) => {
                      e.preventDefault();
                      setIsDocDragging(false);
                      if (e.dataTransfer.files && e.dataTransfer.files[0]) {
                        handleDocFileSelect(e.dataTransfer.files[0]);
                      }
                    }}
                    onClick={() => docInputRef.current?.click()}
                  >
                    {docPreview ? (
                      <div style={{ position: 'relative', width: '100%', display: 'flex', flexDirection: 'column', alignItems: 'center' }}>
                        <img src={docPreview} alt="Document Portrait" className="face-preview-image" />
                        {isVerifying && (
                          <div className="face-scan-overlay">
                            <div className="face-scan-line" />
                          </div>
                        )}
                        <span className="face-file-name" style={{ marginTop: 8 }}>{docFile?.name}</span>
                        <span style={{ fontSize: '0.6875rem', color: '#94A3B8' }}>
                          {docFile ? `${(docFile.size / 1024).toFixed(1)} KB` : ''}
                        </span>
                      </div>
                    ) : (
                      <>
                        <div className="mock-portrait-avatar">
                          <ImageIcon size={44} style={{ color: '#94A3B8' }} />
                          <div className="scan-crosshair-overlay" />
                        </div>
                        <span style={{ fontSize: '0.8125rem', fontWeight: 600, color: '#334155', marginTop: 10 }}>
                          Select Document Photo
                        </span>
                        <span style={{ fontSize: '0.6875rem', color: '#94A3B8', marginTop: 4 }}>
                          Drop cropped ID portrait or click to browse
                        </span>
                      </>
                    )}
                  </div>

                  {docPreview && (
                    <div style={{ display: 'flex', gap: 8, marginTop: 8 }}>
                      <Button
                        variant="outline"
                        size="sm"
                        icon={<Upload size={14} />}
                        onClick={(e) => { e.stopPropagation(); docInputRef.current?.click(); }}
                      >
                        Change Photo
                      </Button>
                      <Button
                        variant="danger"
                        size="sm"
                        icon={<Trash2 size={14} />}
                        onClick={(e) => { e.stopPropagation(); handleRemoveDocFile(); }}
                      >
                        Remove Photo
                      </Button>
                    </div>
                  )}
                </div>

                {/* Source 2: Comparison Image */}
                <div className="face-image-panel">
                  <div className="face-panel-header">
                    <span>Source 2: Comparison Image</span>
                  </div>

                  <input
                    type="file"
                    ref={selfieInputRef}
                    accept="image/jpeg,image/png,image/jpg"
                    style={{ display: 'none' }}
                    onChange={(e) => {
                      if (e.target.files && e.target.files[0]) {
                        handleSelfieFileSelect(e.target.files[0]);
                      }
                    }}
                  />

                  <div
                    className={`face-dropzone ${isSelfieDragging ? 'dragging' : ''}`}
                    onDragOver={(e) => { e.preventDefault(); setIsSelfieDragging(true); }}
                    onDragLeave={() => setIsSelfieDragging(false)}
                    onDrop={(e) => {
                      e.preventDefault();
                      setIsSelfieDragging(false);
                      if (e.dataTransfer.files && e.dataTransfer.files[0]) {
                        handleSelfieFileSelect(e.dataTransfer.files[0]);
                      }
                    }}
                    onClick={() => selfieInputRef.current?.click()}
                  >
                    {selfiePreview ? (
                      <div style={{ position: 'relative', width: '100%', display: 'flex', flexDirection: 'column', alignItems: 'center' }}>
                        <img src={selfiePreview} alt="Comparison Image" className="face-preview-image" />
                        {isVerifying && (
                          <div className="face-scan-overlay">
                            <div className="face-scan-line" />
                          </div>
                        )}
                        <span className="face-file-name" style={{ marginTop: 8 }}>{selfieFile?.name}</span>
                        <span style={{ fontSize: '0.6875rem', color: '#94A3B8' }}>
                          {selfieFile ? `${(selfieFile.size / 1024).toFixed(1)} KB` : ''}
                        </span>
                      </div>
                    ) : (
                      <>
                        <div className="mock-portrait-avatar">
                          <Camera size={44} style={{ color: '#94A3B8' }} />
                          <div className="scan-crosshair-overlay" />
                        </div>
                        <span style={{ fontSize: '0.8125rem', fontWeight: 600, color: '#334155', marginTop: 10 }}>
                          Select Comparison Image
                        </span>
                        <span style={{ fontSize: '0.6875rem', color: '#94A3B8', marginTop: 4 }}>
                          Drop portrait capture or click to browse
                        </span>
                      </>
                    )}
                  </div>

                  {selfiePreview && (
                    <div style={{ display: 'flex', gap: 8, marginTop: 8 }}>
                      <Button
                        variant="outline"
                        size="sm"
                        icon={<Camera size={14} />}
                        onClick={(e) => { e.stopPropagation(); selfieInputRef.current?.click(); }}
                      >
                        Change Image
                      </Button>
                      <Button
                        variant="danger"
                        size="sm"
                        icon={<Trash2 size={14} />}
                        onClick={(e) => { e.stopPropagation(); handleRemoveSelfieFile(); }}
                      >
                        Remove Image
                      </Button>
                    </div>
                  )}
                </div>
              </div>

              {/* Action Button & Verification Progress */}
              <div style={{ marginTop: 16 }}>
                <Button
                  variant="primary"
                  size="lg"
                  style={{ width: '100%' }}
                  disabled={!hasConsent || !docFile || !selfieFile || isVerifying}
                  icon={isVerifying ? <RefreshCw size={18} className="animate-spin" /> : <ShieldCheck size={18} />}
                  onClick={handleRunVerification}
                >
                  {isVerifying ? analysisStep : 'Run 1:1 Biometric Verification'}
                </Button>

                {!hasConsent && (
                  <p style={{ fontSize: '0.75rem', color: '#DC2626', marginTop: 8, textAlign: 'center' }}>
                    * Biometric consent checkbox above must be ticked to activate verification.
                  </p>
                )}
              </div>
            </CardBody>
          </Card>
        </div>

        {/* Right Column: Verification Results */}
        <div className="col-results">
          {activeResult ? (
            <Card>
              <CardHeader
                icon={<ShieldCheck size={20} className="icon-blue" />}
                title={
                  <div className="doc-title-row" style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', width: '100%' }}>
                    <span>Biometric Comparison Dossier</span>
                    {getOutcomeBadge(activeResult.matchOutcome)}
                  </div>
                }
                subtitle={`Verification ID: ${activeResult.id} · ${activeResult.timestamp}`}
              />

              <CardBody>
                <div className="biometric-results-body">
                  {/* Calibrated Metric Box wrapped in SpotlightCard */}
                  <SpotlightCard spotlightColor="rgba(99, 102, 241, 0.15)">
                    <div className={`metric-box ${activeResult.matchOutcome === 'match_candidate' ? 'metric-safe' : activeResult.matchOutcome === 'no_match' ? 'metric-critical' : 'metric-warning'}`} style={{ border: 'none', background: 'transparent' }}>
                      <div className="metric-box-header">
                        <span className="metric-label">SFace Cosine Similarity</span>
                        {activeResult.matchOutcome === 'match_candidate' ? (
                          <CheckCircle2 size={20} className="text-safe" />
                        ) : activeResult.matchOutcome === 'no_match' ? (
                          <XCircle size={20} className="text-critical" />
                        ) : (
                          <AlertTriangle size={20} className="text-warning" />
                        )}
                      </div>

                      <div className="metric-value">
                        {activeResult.cosineSimilarity !== undefined
                          ? activeResult.cosineSimilarity.toFixed(4)
                          : (activeResult.similarityScore / 100).toFixed(4)}
                        <span style={{ fontSize: '0.875rem', fontWeight: 500, color: '#64748B', marginLeft: 8 }}>
                          ({activeResult.similarityScore.toFixed(1)}% Normalized)
                        </span>
                      </div>

                      <div className="metric-caption">
                        Calibrated Threshold: <strong>&ge; {activeResult.calibratedThreshold || 0.363}</strong> for Match Candidate (FAR &lt; 0.1%)
                      </div>
                    </div>
                  </SpotlightCard>

                  {/* Calibrated Threshold Visualizer Bar */}
                  <div className="biometric-meter-container">
                    <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '0.75rem', fontWeight: 600 }}>
                      <span style={{ color: '#DC2626' }}>0.00 (No Match)</span>
                      <span style={{ color: '#D97706' }}>Uncertain Margin [0.313 - 0.363]</span>
                      <span style={{ color: '#16A34A' }}>1.00 (Match Candidate)</span>
                    </div>

                    <div className="biometric-meter-bar-wrapper">
                      {/* Threshold Pin at 0.363 */}
                      <div className="biometric-threshold-pin" style={{ left: '36.3%' }}>
                        <span className="biometric-threshold-label">Threshold (0.363)</span>
                      </div>

                      {/* Current Score Fill */}
                      <div
                        className="biometric-meter-fill"
                        style={{
                          width: `${Math.max(2, Math.min(100, Math.max(0, activeResult.cosineSimilarity || (activeResult.similarityScore / 100)) * 100))}%`,
                          background: activeResult.matchOutcome === 'match_candidate'
                            ? 'linear-gradient(90deg, #6366F1, #16A34A)'
                            : activeResult.matchOutcome === 'no_match'
                            ? 'linear-gradient(90deg, #DC2626, #EF4444)'
                            : 'linear-gradient(90deg, #F59E0B, #D97706)'
                        }}
                      />
                    </div>

                    <p style={{ fontSize: '0.6875rem', color: '#64748B', marginTop: 14, lineHeight: 1.4 }}>
                      <Info size={12} style={{ display: 'inline', marginRight: 4 }} />
                      Cosine similarity is computed from 128-d deep facial embeddings mapped to a unit hypersphere.
                      <strong> Similarity represents metric proximity, not a mathematical probability of identity.</strong>
                    </p>
                  </div>

                  {/* Mandatory Liveness Advisory Banner */}
                  <div className="liveness-box" style={{ background: '#FFFBEB', borderColor: '#FDE68A' }}>
                    <div className="liveness-header">
                      <span className="liveness-title" style={{ color: '#92400E', display: 'flex', alignItems: 'center', gap: 6 }}>
                        <EyeOff size={16} /> Liveness Status: Still Image Analysis (Unverified)
                      </span>
                      <Badge variant="warning" size="sm">NOT VERIFIED (0.0)</Badge>
                    </div>
                    <p className="liveness-desc" style={{ color: '#78350F' }}>
                      <strong>Still-image face comparison only. Liveness is not verified.</strong> {activeResult.liveness?.advisory ||
                        '2D still image comparison cannot evaluate presentation attacks (PAD). Active biological liveness, depth variation, and video playback defense are unverified.'}
                    </p>
                  </div>

                  {/* Optical Quality Breakdown */}
                  <div style={{ marginTop: 16 }}>
                    <span style={{ fontSize: '0.75rem', fontWeight: 700, color: '#334155', textTransform: 'uppercase' }}>
                      Optical & Quality Pre-Check
                    </span>

                    <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 12, marginTop: 8 }}>
                      {/* Document Quality */}
                      <div style={{ padding: 10, background: '#F8FAFC', borderRadius: 6, border: '1px solid #E2E8F0' }}>
                        <span style={{ fontSize: '0.6875rem', fontWeight: 700, color: '#64748B' }}>DOCUMENT PORTRAIT</span>
                        <div className="quality-chips-grid">
                          <div className="quality-chip">
                            <span className="quality-chip-label">Face Count</span>
                            <span className={`quality-chip-value ${activeResult.documentQuality?.faces_detected === 1 ? 'quality-chip-pass' : 'quality-chip-fail'}`}>
                              {activeResult.documentQuality?.faces_detected ?? 1} Face
                            </span>
                          </div>
                          <div className="quality-chip">
                            <span className="quality-chip-label">Sharpness</span>
                            <span className={`quality-chip-value ${activeResult.documentQuality?.blur_status === 'sharp' ? 'quality-chip-pass' : 'quality-chip-warn'}`}>
                              {activeResult.documentQuality?.blur_status?.toUpperCase() ?? 'SHARP'}
                            </span>
                          </div>
                          <div className="quality-chip">
                            <span className="quality-chip-label">Lighting</span>
                            <span className={`quality-chip-value ${activeResult.documentQuality?.lighting_status === 'adequate' ? 'quality-chip-pass' : 'quality-chip-warn'}`}>
                              {activeResult.documentQuality?.lighting_status?.toUpperCase() ?? 'ADEQUATE'}
                            </span>
                          </div>
                        </div>
                      </div>

                      {/* Comparison Image Quality */}
                      <div style={{ padding: 10, background: '#F8FAFC', borderRadius: 6, border: '1px solid #E2E8F0' }}>
                        <span style={{ fontSize: '0.6875rem', fontWeight: 700, color: '#64748B' }}>COMPARISON IMAGE</span>
                        <div className="quality-chips-grid">
                          <div className="quality-chip">
                            <span className="quality-chip-label">Face Count</span>
                            <span className={`quality-chip-value ${activeResult.selfieQuality?.faces_detected === 1 ? 'quality-chip-pass' : 'quality-chip-fail'}`}>
                              {activeResult.selfieQuality?.faces_detected ?? 1} Face
                            </span>
                          </div>
                          <div className="quality-chip">
                            <span className="quality-chip-label">Sharpness</span>
                            <span className={`quality-chip-value ${activeResult.selfieQuality?.blur_status === 'sharp' ? 'quality-chip-pass' : 'quality-chip-warn'}`}>
                              {activeResult.selfieQuality?.blur_status?.toUpperCase() ?? 'SHARP'}
                            </span>
                          </div>
                          <div className="quality-chip">
                            <span className="quality-chip-label">Lighting</span>
                            <span className={`quality-chip-value ${activeResult.selfieQuality?.lighting_status === 'adequate' ? 'quality-chip-pass' : 'quality-chip-warn'}`}>
                              {activeResult.selfieQuality?.lighting_status?.toUpperCase() ?? 'ADEQUATE'}
                            </span>
                          </div>
                        </div>
                      </div>
                    </div>
                  </div>

                  {/* Explainable Decision Findings */}
                  <div className="analysis-callout callout-info" style={{ marginTop: 14 }}>
                    <div className="callout-text">
                      <strong>AI Explanation & Biometric Audit Trail:</strong>
                      <p style={{ marginTop: 4 }}>{activeResult.explanation}</p>
                      {activeResult.recommendedActions && activeResult.recommendedActions.length > 0 && (
                        <div style={{ marginTop: 8 }}>
                          <span style={{ fontWeight: 600, fontSize: '0.75rem' }}>Recommended Actions:</span>
                          <ul style={{ paddingLeft: 18, marginTop: 4, fontSize: '0.75rem' }}>
                            {activeResult.recommendedActions.map((act, i) => (
                              <li key={i}>{act}</li>
                            ))}
                          </ul>
                        </div>
                      )}
                    </div>
                  </div>

                  {/* Privacy & Consent Metadata */}
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginTop: 12, padding: '8px 12px', background: '#F8FAFC', borderRadius: 6, fontSize: '0.6875rem', color: '#64748B' }}>
                    <span>Consent Audit Ref: <code>{activeResult.consentReference || activeResult.id}</code></span>
                    <span>Zero Template Storage · Ephemeral Memory</span>
                  </div>
                </div>
              </CardBody>
            </Card>
          ) : (
            <Card>
              <CardBody>
                <div style={{ padding: '40px 20px', textAlign: 'center', color: '#64748B' }}>
                  <ScanFace size={48} style={{ color: '#CBD5E1', margin: '0 auto 12px auto' }} />
                  <h3 style={{ fontSize: '1rem', fontWeight: 600, color: '#334155', marginBottom: 6 }}>
                    No Biometric Verification Selected
                  </h3>
                  <p style={{ fontSize: '0.8125rem', maxWidth: 360, margin: '0 auto' }}>
                    Check mandatory consent and submit a Document Portrait and Comparison Image to trigger 1:1 facial biometric matching.
                  </p>
                </div>
              </CardBody>
            </Card>
          )}

          {/* Historical Verifications & Right-to-Erasure Section */}
          <div style={{ marginTop: 20 }}>
            <Card>
              <CardHeader
                icon={<History size={18} className="icon-blue" />}
                title={
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', width: '100%' }}>
                    <span>Verification Audit History</span>
                    <Button variant="ghost" size="sm" icon={<RefreshCw size={14} />} onClick={loadHistory}>
                      Refresh
                    </Button>
                  </div>
                }
                subtitle="Your chronological biometric dossiers with Right-to-Erasure controls"
              />
              <CardBody>
                {isLoadingHistory ? (
                  <p style={{ fontSize: '0.8125rem', color: '#64748B', textAlign: 'center', padding: 20 }}>
                    Loading biometric dossiers...
                  </p>
                ) : history.length === 0 ? (
                  <p style={{ fontSize: '0.8125rem', color: '#94A3B8', textAlign: 'center', padding: 20 }}>
                    No verification records found in your audit log.
                  </p>
                ) : (
                  <div className="history-list">
                    {history.map((record) => (
                      <div
                        key={record.id}
                        className={`history-item ${activeResult?.id === record.id ? 'active' : ''}`}
                        style={{
                          cursor: 'pointer',
                          borderLeft: activeResult?.id === record.id ? '3px solid #6366F1' : '1px solid #E2E8F0',
                          padding: '10px 14px'
                        }}
                        onClick={() => setActiveResult(record)}
                      >
                        <div style={{ display: 'flex', alignItems: 'center', gap: 10, flex: 1 }}>
                          <ScanFace size={18} style={{ color: '#6366F1' }} />
                          <div>
                            <div style={{ fontWeight: 600, fontSize: '0.8125rem', color: '#1E293B' }}>
                              Dossier #{record.id}
                            </div>
                            <div style={{ fontSize: '0.6875rem', color: '#64748B' }}>
                              {record.documentPortraitName} vs {record.selfieImageName} · {record.timestamp}
                            </div>
                          </div>
                        </div>

                        <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                          <span style={{ fontSize: '0.75rem', fontWeight: 600, color: '#334155' }}>
                            {record.similarityScore.toFixed(0)}%
                          </span>
                          {getOutcomeBadge(record.matchOutcome)}
                          <button
                            type="button"
                            title="Purge dossier (Right to Erasure)"
                            style={{
                              background: 'none',
                              border: 'none',
                              cursor: 'pointer',
                              color: '#94A3B8',
                              padding: 4,
                              borderRadius: 4
                            }}
                            onClick={(e) => {
                              e.stopPropagation();
                              handleDeleteDossier(record.id);
                            }}
                            onMouseEnter={(e) => (e.currentTarget.style.color = '#DC2626')}
                            onMouseLeave={(e) => (e.currentTarget.style.color = '#94A3B8')}
                          >
                            <Trash2 size={16} />
                          </button>
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </CardBody>
            </Card>
          </div>
        </div>
      </div>

    </PageTransition>
  );
};

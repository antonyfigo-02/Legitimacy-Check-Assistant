import React, { useState, useEffect, useRef } from 'react';
import { Card, CardHeader, CardBody } from '../components/common/Card';
import { Badge } from '../components/common/Badge';
import { Button } from '../components/common/Button';
import {
  FileText,
  UploadCloud,
  CheckCircle2,
  AlertTriangle,
  XCircle,
  FileCheck,
  Sparkles,
  Download,
  History,
  Shield,
  Search,
  FileQuestion,
  HelpCircle,
  Cpu,
  Info,
  ExternalLink,
  Trash2,
  ChevronDown,
  ChevronUp
} from 'lucide-react';
import { DocumentVerificationData, OcrEngineStatus } from '../types';
import {
  verifyDocument,
  fetchDocumentHistory,
  downloadDocumentReport,
  fetchDocumentProfiles,
  fetchOcrEngineStatus,
  DocumentProfilesResponse
} from '../services/api';
import { useAuth } from '../context/AuthContext';
import PageTransition from '../components/common/PageTransition';
import WorkflowStepper from '../components/common/WorkflowStepper';
import SpotlightCard from '../components/SpotlightCard';
import Counter from '../components/Counter';
import StatusMark from '../components/StatusMark';

export const DocumentVerificationView: React.FC = () => {
  const { user } = useAuth();

  // Profile and document type states
  const [profiles, setProfiles] = useState<DocumentProfilesResponse>({
    identity: {
      label: 'Identity Documents',
      types: ['passport', 'drivers_license', 'national_id', 'residence_permit'],
      default_type: 'passport'
    },
    educational: {
      label: 'Educational Certificates',
      types: ['degree_certificate', 'diploma', 'academic_transcript'],
      default_type: 'degree_certificate'
    },
    supporting: {
      label: 'Supporting Documents',
      types: ['utility_bill', 'bank_statement', 'tax_document', 'other_supporting'],
      default_type: 'utility_bill'
    }
  });
  const [selectedProfile, setSelectedProfile] = useState<'identity' | 'educational' | 'supporting'>('identity');
  const [selectedDocType, setSelectedDocType] = useState<string>('passport');

  // File upload and preview states
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [filePreviewUrl, setFilePreviewUrl] = useState<string | null>(null);
  const [isDragging, setIsDragging] = useState<boolean>(false);
  const fileInputRef = useRef<HTMLInputElement>(null);

  // Scanning progress and feedback states
  const [isUploading, setIsUploading] = useState<boolean>(false);
  const [uploadProgress, setUploadProgress] = useState<number>(0);
  const [analysisStep, setAnalysisStep] = useState<string>('Initializing analysis...');
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  // Active result and history states
  const [verificationResult, setVerificationResult] = useState<DocumentVerificationData | null>(null);
  const [historyRecords, setHistoryRecords] = useState<DocumentVerificationData[]>([]);
  const [isLoadingHistory, setIsLoadingHistory] = useState<boolean>(false);
  const [activeTab, setActiveTab] = useState<'authenticity' | 'ocr' | 'checks'>('authenticity');
  const [isDownloading, setIsDownloading] = useState<boolean>(false);
  const [isChecksExpanded, setIsChecksExpanded] = useState<boolean>(true);
  const [isOcrExpanded, setIsOcrExpanded] = useState<boolean>(true);
  const [ocrEngineStatus, setOcrEngineStatus] = useState<OcrEngineStatus | null>(null);
  const [showOcrGuide, setShowOcrGuide] = useState<boolean>(false);

  // Initial load: Fetch profiles, OCR engine status and history
  useEffect(() => {
    loadProfiles();
    loadOcrStatus();
    if (user) {
      loadHistory();
    }
  }, [user]);

  const loadOcrStatus = async () => {
    const res = await fetchOcrEngineStatus();
    if (res.data) {
      setOcrEngineStatus(res.data);
    }
  };

  // Update default document type when profile changes
  useEffect(() => {
    const prof = profiles[selectedProfile];
    if (prof) {
      setSelectedDocType(prof.default_type);
    }
  }, [selectedProfile, profiles]);

  const loadProfiles = async () => {
    const res = await fetchDocumentProfiles();
    if (res.data) {
      setProfiles(res.data);
    }
  };

  const loadHistory = async () => {
    setIsLoadingHistory(true);
    const res = await fetchDocumentHistory(15);
    if (res.data) {
      setHistoryRecords(res.data);
      if (!verificationResult && res.data.length > 0) {
        setVerificationResult(res.data[0]);
      }
    }
    setIsLoadingHistory(false);
  };

  // Drag and drop handlers
  const handleDragOver = (e: React.DragEvent) => {
    e.preventDefault();
    setIsDragging(true);
  };

  const handleDragLeave = () => {
    setIsDragging(false);
  };

  const handleDrop = (e: React.DragEvent) => {
    e.preventDefault();
    setIsDragging(false);
    if (e.dataTransfer.files && e.dataTransfer.files[0]) {
      handleFileSelected(e.dataTransfer.files[0]);
    }
  };

  const handleFileInputChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    if (e.target.files && e.target.files[0]) {
      handleFileSelected(e.target.files[0]);
    }
  };

  const handleFileSelected = (file: File) => {
    setErrorMessage(null);
    const validExtensions = ['.pdf', '.png', '.jpg', '.jpeg'];
    const fileName = file.name.toLowerCase();
    const isValidExt = validExtensions.some((ext) => fileName.endsWith(ext));

    if (!isValidExt) {
      setErrorMessage('Unsupported file format. Please upload a PDF, PNG, or JPG document.');
      return;
    }

    if (file.size > 10 * 1024 * 1024) {
      setErrorMessage('File size exceeds 10 MB limit. Please upload a compressed document.');
      return;
    }

    setSelectedFile(file);

    // Create thumbnail preview if image
    if (file.type.startsWith('image/')) {
      const url = URL.createObjectURL(file);
      setFilePreviewUrl(url);
    } else {
      setFilePreviewUrl(null);
    }
  };

  // Submit file for live verification
  const handleStartVerification = async () => {
    if (!selectedFile) {
      setErrorMessage('Please select or drag a document file to verify.');
      return;
    }

    if (!user) {
      setErrorMessage('You must be signed in to verify and save document records.');
      return;
    }

    setIsUploading(true);
    setUploadProgress(15);
    setAnalysisStep('Uploading and verifying binary magic bytes...');
    setErrorMessage(null);

    // Progress simulation while server processes
    const progressTimer = setInterval(() => {
      setUploadProgress((prev) => {
        if (prev < 40) {
          setAnalysisStep('Extracting OCR text layers and metadata streams...');
          return prev + 15;
        } else if (prev < 70) {
          setAnalysisStep('Running cross-field chronological consistency checks...');
          return prev + 15;
        } else if (prev < 90) {
          setAnalysisStep('Evaluating image forensics and tampering indicators...');
          return prev + 10;
        }
        return prev;
      });
    }, 250);

    const res = await verifyDocument(selectedFile, selectedProfile, selectedDocType);
    clearInterval(progressTimer);

    if (res.error) {
      setIsUploading(false);
      setUploadProgress(0);
      setErrorMessage(res.error);
    } else if (res.data) {
      setUploadProgress(100);
      setAnalysisStep('Analysis complete.');
      setTimeout(() => {
        setIsUploading(false);
        setVerificationResult(res.data!);
        // Prepend to history
        setHistoryRecords((prev) => [res.data!, ...prev.filter((d) => d.id !== res.data!.id)]);
      }, 300);
    }
  };

  // Handle report download
  const handleDownloadReport = async (recordId?: number) => {
    if (!recordId) return;
    setIsDownloading(true);
    await downloadDocumentReport(recordId);
    setIsDownloading(false);
  };

  // Helper formatting badges
  const getStatusBadge = (status: string) => {
    switch (status) {
      case 'verified':
        return <Badge variant="safe" size="md" dot>VERIFIED</Badge>;
      case 'suspicious':
        return <Badge variant="warning" size="md" dot>SUSPICIOUS</Badge>;
      case 'altered':
        return <Badge variant="critical" size="md" dot>ALTERED</Badge>;
      default:
        return <Badge variant="neutral" size="md" dot>INCONCLUSIVE</Badge>;
    }
  };

  const getRiskBadge = (level: string) => {
    switch (level) {
      case 'low':
        return <Badge variant="safe" size="sm">LOW RISK</Badge>;
      case 'medium':
        return <Badge variant="warning" size="sm">MEDIUM RISK</Badge>;
      case 'high':
        return <Badge variant="critical" size="sm">HIGH RISK</Badge>;
      case 'critical':
        return <Badge variant="critical" size="sm">CRITICAL</Badge>;
      default:
        return <Badge variant="neutral" size="sm">INCONCLUSIVE</Badge>;
    }
  };

  const workflowSteps = [
    { id: 'profile', label: 'Intake Profile', description: selectedProfile.toUpperCase() },
    { id: 'capture', label: 'Document File', description: selectedFile ? (selectedFile.name.length > 18 ? selectedFile.name.substring(0, 16) + '...' : selectedFile.name) : 'Upload Required' },
    { id: 'ocr', label: 'OCR Extraction', description: ocrEngineStatus?.available ? 'Tesseract Active' : 'Native PDF' },
    { id: 'forensics', label: 'Forensics', description: 'Tamper & Rules' },
    { id: 'verdict', label: 'Verdict & Report', description: verificationResult ? verificationResult.authenticity_status.toUpperCase() : 'Pending' },
  ];
  const currentStep = verificationResult ? 5 : isUploading ? 3 : selectedFile ? 2 : 1;

  return (
    <PageTransition className="module-page-container">
      {/* Module Title Banner */}
      <div className="module-banner-header header-gradient-blue">
        <div className="module-meta-group">
          <Badge variant="primary" size="md">Module 01</Badge>
          <span className="module-workflow-tag">PREVENT & DETECT</span>
          <span className="module-status-tag">Operational Backend API</span>
          {ocrEngineStatus && (
            ocrEngineStatus.available ? (
              <span className="badge-badge badge-safe" style={{ fontSize: '0.75rem', display: 'inline-flex', alignItems: 'center', gap: '0.35rem' }}>
                <Cpu size={12} />
                Tesseract OCR Active ({ocrEngineStatus.version})
              </span>
            ) : (
              <button
                type="button"
                onClick={() => setShowOcrGuide(!showOcrGuide)}
                style={{
                  background: '#FEF0C7',
                  border: '1px solid #FDB022',
                  color: '#B54708',
                  borderRadius: '12px',
                  padding: '2px 8px',
                  fontSize: '0.75rem',
                  fontWeight: 600,
                  display: 'inline-flex',
                  alignItems: 'center',
                  gap: '0.35rem',
                  cursor: 'pointer'
                }}
              >
                <Cpu size={12} />
                Native PDF Active · Scanned OCR Offline ({showOcrGuide ? 'Hide Setup' : 'Setup Guide'})
              </button>
            )
          )}
        </div>
        <h1 className="page-heading">Document Verification & Authenticity Analysis</h1>
        <p className="page-subheading">
          Automated multi-spectral document ingestion supporting Identity Documents, Educational Certificates,
          and Supporting Proofs. Analyzes OCR text streams, field chronologies, metadata forensics, and tampering indicators.
        </p>
      </div>

      {/* Interactive Workflow Pipeline */}
      <WorkflowStepper steps={workflowSteps} currentStep={currentStep} />

      {/* Host OCR Setup Instructions Callout */}
      {showOcrGuide && ocrEngineStatus && !ocrEngineStatus.available && (
        <div style={{
          background: '#FFFDF5',
          border: '1px solid #FEDF89',
          borderRadius: '8px',
          padding: '1rem 1.25rem',
          marginBottom: '1.5rem',
          fontSize: '0.85rem',
          color: '#344054'
        }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', marginBottom: '0.5rem' }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
              <Info size={18} style={{ color: '#D97706' }} />
              <strong style={{ color: '#B54708', fontSize: '0.9rem' }}>Host OCR Setup Instructions (Windows)</strong>
            </div>
            <button
              type="button"
              onClick={() => setShowOcrGuide(false)}
              style={{ background: 'none', border: 'none', color: '#667085', cursor: 'pointer', fontSize: '0.8rem' }}
            >
              Dismiss
            </button>
          </div>
          <p style={{ margin: '0 0 0.5rem', color: '#475467' }}>
            Native vector PDFs are parsed directly without external binaries. For standalone images (JPG/PNG) or scanned flat PDFs,
            genuine optical character recognition requires the 64-bit Tesseract OCR executable on Windows.
          </p>
          <ol style={{ margin: '0 0 0.75rem 1.25rem', padding: 0, color: '#344054', lineHeight: 1.5 }}>
            <li>Download the installer from: <a href="https://github.com/UB-Mannheim/tesseract/wiki" target="_blank" rel="noreferrer" style={{ color: '#175CD3', textDecoration: 'underline' }}>UB-Mannheim Tesseract Wiki <ExternalLink size={12} style={{ display: 'inline' }} /></a></li>
            <li>Run the installer and install to the default path: <code>C:\Program Files\Tesseract-OCR\tesseract.exe</code></li>
            <li>Or set <code>TESSERACT_CMD=&lt;path_to_tesseract.exe&gt;</code> in <code>backend/.env</code> and restart the backend.</li>
          </ol>
          <div style={{ fontSize: '0.75rem', color: '#667085' }}>
            Expected binary location: <code>{ocrEngineStatus.path}</code>
          </div>
        </div>
      )}

      {/* Main Two-Column Layout */}
      <div className="module-two-col-layout">
        {/* Left Column: Profile Selector, Upload Card & History */}
        <div className="col-controls">
          {/* Profile & Document Selection Card */}
          <Card>
            <CardHeader
              icon={<Shield size={20} className="icon-blue" />}
              title="Verification Profile & Document Type"
              subtitle="Select document category to configure appropriate extraction rules"
            />
            <CardBody>
              {/* Profile Selector Pills */}
              <div className="tab-pill-toggle" style={{ marginBottom: '1.25rem', width: '100%', display: 'flex' }}>
                <button
                  type="button"
                  className={`tab-toggle-btn ${selectedProfile === 'identity' ? 'active' : ''}`}
                  onClick={() => setSelectedProfile('identity')}
                  style={{ flex: 1, textAlign: 'center' }}
                >
                  Identity
                </button>
                <button
                  type="button"
                  className={`tab-toggle-btn ${selectedProfile === 'educational' ? 'active' : ''}`}
                  onClick={() => setSelectedProfile('educational')}
                  style={{ flex: 1, textAlign: 'center' }}
                >
                  Educational
                </button>
                <button
                  type="button"
                  className={`tab-toggle-btn ${selectedProfile === 'supporting' ? 'active' : ''}`}
                  onClick={() => setSelectedProfile('supporting')}
                  style={{ flex: 1, textAlign: 'center' }}
                >
                  Supporting
                </button>
              </div>

              {/* Document Type Dropdown */}
              <div style={{ marginBottom: '1.25rem' }}>
                <label className="text-secondary" style={{ fontSize: '0.85rem', fontWeight: 600, display: 'block', marginBottom: '0.4rem' }}>
                  Document Specific Type:
                </label>
                <select
                  value={selectedDocType}
                  onChange={(e) => setSelectedDocType(e.target.value)}
                  className="form-control"
                  style={{
                    width: '100%',
                    padding: '0.65rem 0.85rem',
                    borderRadius: '8px',
                    border: '1px solid #D0D5DD',
                    background: '#FFFFFF',
                    fontSize: '0.9rem',
                    color: '#142B49'
                  }}
                >
                  {profiles[selectedProfile]?.types.map((typeKey) => (
                    <option key={typeKey} value={typeKey}>
                      {typeKey.replace(/_/g, ' ').toUpperCase()}
                    </option>
                  ))}
                </select>
              </div>

              {/* Drag and Drop Zone */}
              <div
                className={`drag-drop-zone ${isDragging ? 'dragging' : ''}`}
                onDragOver={handleDragOver}
                onDragLeave={handleDragLeave}
                onDrop={handleDrop}
                onClick={() => fileInputRef.current?.click()}
                style={{
                  border: isDragging ? '2px dashed #175CD3' : '2px dashed #D0D5DD',
                  background: isDragging ? '#EFF4FF' : '#F9FAFB',
                  borderRadius: '10px',
                  padding: '2rem 1.5rem',
                  textAlign: 'center',
                  cursor: 'pointer',
                  transition: 'all 0.2s ease',
                  position: 'relative'
                }}
              >
                <input
                  type="file"
                  ref={fileInputRef}
                  onChange={handleFileInputChange}
                  accept=".pdf,.png,.jpg,.jpeg"
                  style={{ display: 'none' }}
                />

                {filePreviewUrl ? (
                  <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'center', gap: '0.75rem' }}>
                    <img
                      src={filePreviewUrl}
                      alt="Selected Preview"
                      style={{ maxWidth: '180px', maxHeight: '120px', borderRadius: '6px', border: '1px solid #E4E7EC', objectFit: 'cover' }}
                    />
                    <span style={{ fontSize: '0.85rem', fontWeight: 600, color: '#142B49' }}>
                      {selectedFile?.name} ({(selectedFile!.size / 1024).toFixed(1)} KB)
                    </span>
                    <span style={{ fontSize: '0.75rem', color: '#175CD3' }}>Click to replace file</span>
                  </div>
                ) : selectedFile ? (
                  <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'center', gap: '0.5rem' }}>
                    <FileText size={40} className="icon-blue" />
                    <span style={{ fontSize: '0.9rem', fontWeight: 600, color: '#142B49' }}>
                      {selectedFile.name}
                    </span>
                    <span style={{ fontSize: '0.8rem', color: '#475467' }}>
                      {(selectedFile.size / 1024).toFixed(1)} KB · {selectedFile.type || 'Document'}
                    </span>
                    <span style={{ fontSize: '0.75rem', color: '#175CD3', marginTop: '0.25rem' }}>Click or drop to replace</span>
                  </div>
                ) : (
                  <>
                    <UploadCloud size={40} className="upload-icon" style={{ color: '#175CD3', margin: '0 auto 0.75rem' }} />
                    <span className="upload-primary-text" style={{ display: 'block', fontWeight: 600, color: '#142B49', marginBottom: '0.25rem' }}>
                      Drag & drop document here, or browse
                    </span>
                    <span className="upload-hint-text" style={{ display: 'block', fontSize: '0.8rem', color: '#667085' }}>
                      Supports PDF, PNG, JPG (Strict 10MB maximum limit)
                    </span>
                  </>
                )}
              </div>

              {selectedFile && (
                <div style={{ marginTop: '0.75rem', display: 'flex', justifyContent: 'center' }}>
                  <button
                    type="button"
                    onClick={(e) => {
                      e.stopPropagation();
                      setSelectedFile(null);
                      setFilePreviewUrl(null);
                      if (fileInputRef.current) fileInputRef.current.value = '';
                    }}
                    style={{
                      display: 'inline-flex',
                      alignItems: 'center',
                      gap: '6px',
                      background: '#FEF3F2',
                      color: '#D92D20',
                      border: '1px solid #FECDCA',
                      borderRadius: '6px',
                      padding: '5px 12px',
                      fontSize: '0.8rem',
                      fontWeight: 600,
                      cursor: 'pointer'
                    }}
                  >
                    <Trash2 size={13} />
                    <span>Remove Document</span>
                  </button>
                </div>
              )}

              {/* Error Message */}
              {errorMessage && (
                <div style={{ marginTop: '1rem', padding: '0.75rem', borderRadius: '6px', background: '#FEF3F2', border: '1px solid #FECDCA', display: 'flex', gap: '0.5rem', alignItems: 'center' }}>
                  <XCircle size={18} style={{ color: '#D92D20', flexShrink: 0 }} />
                  <span style={{ fontSize: '0.85rem', color: '#B42318' }}>{errorMessage}</span>
                </div>
              )}

              {/* Verification Action Button */}
              <div style={{ marginTop: '1.25rem' }}>
                <Button
                  variant="primary"
                  onClick={handleStartVerification}
                  disabled={isUploading || !selectedFile}
                  style={{ width: '100%', justifyContent: 'center' }}
                >
                  {isUploading ? (
                    <>
                      <Sparkles size={16} className="spin" style={{ marginRight: '0.5rem' }} />
                      Verifying Document...
                    </>
                  ) : (
                    <>
                      <FileCheck size={16} style={{ marginRight: '0.5rem' }} />
                      Upload & Verify Document
                    </>
                  )}
                </Button>
              </div>
            </CardBody>
          </Card>

          {/* Verification History Dossiers */}
          <Card style={{ marginTop: '1.5rem' }}>
            <CardHeader
              icon={<History size={20} className="icon-blue" />}
              title="Recent Verification Dossiers"
              subtitle="Chronological audit history stored in MySQL"
              action={
                <button
                  type="button"
                  onClick={loadHistory}
                  disabled={isLoadingHistory}
                  style={{ background: 'none', border: 'none', color: '#175CD3', fontSize: '0.8rem', cursor: 'pointer', fontWeight: 600 }}
                >
                  Refresh
                </button>
              }
            />
            <CardBody>
              {isLoadingHistory ? (
                <div style={{ textAlign: 'center', padding: '1.5rem', color: '#667085', fontSize: '0.85rem' }}>
                  Loading dossiers...
                </div>
              ) : historyRecords.length === 0 ? (
                <div style={{ textAlign: 'center', padding: '1.5rem', color: '#667085', fontSize: '0.85rem' }}>
                  No documents verified yet. Upload your first document above.
                </div>
              ) : (
                <div className="sample-btn-stack" style={{ maxHeight: '320px', overflowY: 'auto' }}>
                  {historyRecords.map((rec) => (
                    <button
                      key={rec.id}
                      className={`sample-select-btn ${verificationResult?.id === rec.id ? 'active' : ''}`}
                      onClick={() => setVerificationResult(rec)}
                    >
                      <div className="sample-btn-icon">
                        <FileText size={18} />
                      </div>
                      <div className="sample-btn-info" style={{ textAlign: 'left' }}>
                        <span className="sample-doc-name">{rec.document_file_name}</span>
                        <span className="sample-doc-meta">
                          {rec.verification_profile.toUpperCase()} · {rec.document_type.replace(/_/g, ' ')}
                        </span>
                      </div>
                      {getStatusBadge(rec.authenticity_status)}
                    </button>
                  ))}
                </div>
              )}
            </CardBody>
          </Card>
        </div>

        {/* Right Column: Verification Results & Forensic Inspector */}
        <div className="col-results">
          {isUploading ? (
            <Card className="scanning-card">
              <CardBody>
                <div className="scanning-progress-box" style={{ padding: '2.5rem 1.5rem', textAlign: 'center', display: 'flex', flexDirection: 'column', alignItems: 'center' }}>
                  <StatusMark status="running" progress={uploadProgress} size={54} color="#175CD3" />
                  <h3 className="scanning-title" style={{ fontSize: '1.2rem', color: '#142B49', marginTop: '1rem', marginBottom: '0.5rem' }}>
                    Document Verification Pipeline Active
                  </h3>
                  <p className="scanning-subtitle" style={{ fontSize: '0.9rem', color: '#475467', marginBottom: '1.5rem' }}>
                    {analysisStep}
                  </p>
                  <div className="progress-bar-track" style={{ height: '8px', background: '#EAECF0', borderRadius: '4px', overflow: 'hidden', margin: '0 auto 0.75rem', width: '100%', maxWidth: '380px' }}>
                    <div
                      className="progress-bar-fill"
                      style={{ width: `${uploadProgress}%`, height: '100%', background: '#175CD3', transition: 'width 0.3s ease' }}
                    />
                  </div>
                  <span className="progress-text" style={{ fontSize: '0.8rem', color: '#667085', fontWeight: 600 }}>
                    {uploadProgress}% Completed
                  </span>
                </div>
              </CardBody>
            </Card>
          ) : verificationResult ? (
            <Card>
              <CardHeader
                icon={<FileCheck size={20} className="icon-blue" />}
                title={
                  <div className="doc-title-row" style={{ display: 'flex', alignItems: 'center', gap: '0.75rem', flexWrap: 'wrap' }}>
                    <span>{verificationResult.document_file_name}</span>
                    {getStatusBadge(verificationResult.authenticity_status)}
                    {getRiskBadge(verificationResult.risk_level)}
                  </div>
                }
                subtitle={
                  <div style={{ display: 'flex', gap: '1rem', alignItems: 'center', flexWrap: 'wrap', marginTop: '0.25rem' }}>
                    <span>SHA-256: <code style={{ fontSize: '0.75rem', background: '#F2F4F7', padding: '2px 4px', borderRadius: '4px' }}>{verificationResult.file_sha256.substring(0, 16)}...</code></span>
                    <span>Format: {verificationResult.file_format.toUpperCase()}</span>
                    <span>Profile: {verificationResult.verification_profile.toUpperCase()}</span>
                  </div>
                }
                action={
                  <div style={{ display: 'flex', gap: '0.5rem', alignItems: 'center' }}>
                    <Button
                      variant="outline"
                      size="sm"
                      onClick={() => handleDownloadReport(verificationResult.id)}
                      disabled={isDownloading}
                    >
                      <Download size={14} style={{ marginRight: '0.35rem' }} />
                      Export Report
                    </Button>
                  </div>
                }
              />

              <CardBody>
                {/* Metrics Highlights Bar */}
                <SpotlightCard
                  spotlightColor="rgba(23, 92, 211, 0.12)"
                  style={{
                    display: 'grid',
                    gridTemplateColumns: 'repeat(auto-fit, minmax(130px, 1fr))',
                    gap: '0.75rem',
                    marginBottom: '1.5rem',
                    padding: '1rem',
                    background: '#F8F9FA',
                    borderRadius: '8px',
                    border: '1px solid #EAECF0'
                  }}
                >
                  <div>
                    <span style={{ fontSize: '0.75rem', color: '#667085', display: 'block' }}>Risk Score</span>
                    <strong style={{ fontSize: '1.25rem', color: verificationResult.risk_score > 50 ? '#D92D20' : '#039855', display: 'inline-flex', alignItems: 'baseline', gap: '2px' }}>
                      <Counter value={verificationResult.risk_score} />
                      <span style={{ fontSize: '0.8rem', color: '#667085' }}>/ 100</span>
                    </strong>
                  </div>
                  <div>
                    <span style={{ fontSize: '0.75rem', color: '#667085', display: 'block' }}>OCR Confidence</span>
                    <strong style={{ fontSize: '1.25rem', color: '#175CD3' }}>
                      {verificationResult.ocr_confidence !== undefined ? `${verificationResult.ocr_confidence}%` : `${verificationResult.confidence_score}%`}
                    </strong>
                  </div>
                  <div>
                    <span style={{ fontSize: '0.75rem', color: '#667085', display: 'block' }}>OCR Quality</span>
                    <strong style={{ fontSize: '1.25rem', color: '#142B49' }}>
                      {verificationResult.ocr_quality_score}%
                    </strong>
                  </div>
                  <div>
                    <span style={{ fontSize: '0.75rem', color: '#667085', display: 'block' }}>Tamper Score</span>
                    <strong style={{ fontSize: '1.25rem', color: verificationResult.tamper_artifact_score > 30 ? '#D92D20' : '#475467' }}>
                      {verificationResult.tamper_artifact_score}%
                    </strong>
                  </div>
                  <div>
                    <span style={{ fontSize: '0.75rem', color: '#667085', display: 'block' }}>OCR Engine</span>
                    <strong style={{ fontSize: '0.95rem', color: '#344054', textTransform: 'capitalize' }}>
                      {verificationResult.ocr_engine ? verificationResult.ocr_engine.replace(/_/g, ' ') : 'native stream'}
                    </strong>
                  </div>
                </SpotlightCard>

                {/* Tab Pill Navigation */}
                <div className="tab-pill-toggle" style={{ marginBottom: '1.25rem' }}>
                  <button
                    type="button"
                    className={`tab-toggle-btn ${activeTab === 'authenticity' ? 'active' : ''}`}
                    onClick={() => setActiveTab('authenticity')}
                  >
                    Authenticity Verdict
                  </button>
                  <button
                    type="button"
                    className={`tab-toggle-btn ${activeTab === 'ocr' ? 'active' : ''}`}
                    onClick={() => setActiveTab('ocr')}
                  >
                    Extracted Fields ({Object.keys(verificationResult.ocr_extracted_fields || {}).length})
                  </button>
                  <button
                    type="button"
                    className={`tab-toggle-btn ${activeTab === 'checks' ? 'active' : ''}`}
                    onClick={() => setActiveTab('checks')}
                  >
                    Consistency & Tamper Checks ({verificationResult.consistency_checks?.length || 0})
                  </button>
                </div>

                {/* TAB 1: Authenticity Verdict & Explanation */}
                {activeTab === 'authenticity' && (
                  <div>
                    <div className={`analysis-callout ${verificationResult.authenticity_status === 'verified' ? 'callout-safe' : verificationResult.authenticity_status === 'inconclusive' ? '' : 'callout-critical'}`} style={{
                      padding: '1rem',
                      borderRadius: '8px',
                      background: verificationResult.authenticity_status === 'verified' ? '#ECFDF3' : verificationResult.authenticity_status === 'inconclusive' ? '#F9FAFB' : '#FEF3F2',
                      border: `1px solid ${verificationResult.authenticity_status === 'verified' ? '#A6F4C5' : verificationResult.authenticity_status === 'inconclusive' ? '#D0D5DD' : '#FECDCA'}`,
                      display: 'flex',
                      gap: '0.75rem',
                      marginBottom: '1.25rem'
                    }}>
                      {verificationResult.authenticity_status === 'verified' ? (
                        <CheckCircle2 size={24} style={{ color: '#039855', flexShrink: 0 }} />
                      ) : verificationResult.authenticity_status === 'inconclusive' ? (
                        <HelpCircle size={24} style={{ color: '#667085', flexShrink: 0 }} />
                      ) : (
                        <AlertTriangle size={24} style={{ color: '#D92D20', flexShrink: 0 }} />
                      )}
                      <div>
                        <strong style={{ fontSize: '0.95rem', color: '#142B49', display: 'block', marginBottom: '0.25rem' }}>
                          Analysis Assessment ({verificationResult.authenticity_status.toUpperCase()}):
                        </strong>
                        <p style={{ margin: 0, fontSize: '0.85rem', color: '#344054', lineHeight: 1.5 }}>
                          {verificationResult.explanation}
                        </p>
                      </div>
                    </div>

                    {/* Recommendations Checklist */}
                    <h4 className="sub-section-title" style={{ fontSize: '0.9rem', color: '#142B49', marginBottom: '0.5rem', fontWeight: 600 }}>
                      Recommended Security Actions:
                    </h4>
                    <ul style={{ margin: '0 0 1.25rem 1.25rem', padding: 0, fontSize: '0.85rem', color: '#475467', lineHeight: 1.6 }}>
                      {verificationResult.recommendations?.map((rec, i) => (
                        <li key={i}>{rec}</li>
                      ))}
                    </ul>

                    {/* Official Legal Disclaimer Box */}
                    <div style={{
                      background: '#FFF8E6',
                      border: '1px solid #FFE299',
                      borderRadius: '6px',
                      padding: '0.75rem 1rem',
                      fontSize: '0.8rem',
                      color: '#8A5D00',
                      lineHeight: 1.4
                    }}>
                      <strong>Notice:</strong> {verificationResult.disclaimer}
                    </div>
                  </div>
                )}

                {/* TAB 2: Extracted OCR Fields */}
                {activeTab === 'ocr' && (
                  <div>
                    <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: '1rem', flexWrap: 'wrap', gap: '8px' }}>
                      <div className="ocr-notice-bar" style={{ display: 'flex', gap: '0.5rem', alignItems: 'center', color: '#475467', fontSize: '0.85rem' }}>
                        <Search size={16} className="icon-blue" />
                        <span>Parsed Optical Character Recognition (OCR) fields from document face:</span>
                      </div>
                      <button
                        type="button"
                        onClick={() => setIsOcrExpanded(!isOcrExpanded)}
                        style={{
                          background: 'none',
                          border: 'none',
                          color: '#175CD3',
                          fontSize: '0.8rem',
                          cursor: 'pointer',
                          display: 'inline-flex',
                          alignItems: 'center',
                          gap: '4px',
                          fontWeight: 600,
                          flexShrink: 0
                        }}
                      >
                        {isOcrExpanded ? (
                          <>
                            <span>Collapse Fields</span>
                            <ChevronUp size={14} />
                          </>
                        ) : (
                          <>
                            <span>Expand Fields</span>
                            <ChevronDown size={14} />
                          </>
                        )}
                      </button>
                    </div>

                    {verificationResult.ocr_notice && (
                      <div style={{
                        padding: '0.75rem 1rem',
                        borderRadius: '6px',
                        background: '#EFF4FF',
                        border: '1px solid #D1E0FF',
                        color: '#175CD3',
                        fontSize: '0.85rem',
                        marginBottom: '1rem',
                        display: 'flex',
                        alignItems: 'center',
                        gap: '0.6rem'
                      }}>
                        <Info size={18} style={{ flexShrink: 0 }} />
                        <span>{verificationResult.ocr_notice}</span>
                      </div>
                    )}

                    {isOcrExpanded && (
                      Object.keys(verificationResult.ocr_extracted_fields || {}).length === 0 ? (
                        <div style={{ textAlign: 'center', padding: '2rem', background: '#F9FAFB', borderRadius: '8px', color: '#667085', fontSize: '0.85rem' }}>
                          No structured fields could be parsed with high certainty from this file.
                        </div>
                      ) : (
                        <div className="ocr-fields-grid" style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fill, minmax(220px, 1fr))', gap: '0.75rem' }}>
                          {Object.entries(verificationResult.ocr_extracted_fields).map(([key, val]) => (
                            <div key={key} className="ocr-field-card" style={{ padding: '0.85rem', borderRadius: '6px', border: '1px solid #E4E7EC', background: '#FFFFFF' }}>
                              <span className="ocr-field-name" style={{ fontSize: '0.75rem', color: '#667085', textTransform: 'capitalize', display: 'block', marginBottom: '0.25rem' }}>
                                {key.replace(/_/g, ' ')}
                              </span>
                              <span className="ocr-field-value text-mono" style={{ fontSize: '0.9rem', color: '#142B49', fontWeight: 600, wordBreak: 'break-word' }}>
                                {val}
                              </span>
                            </div>
                          ))}
                        </div>
                      )
                    )}
                  </div>
                )}

                {/* TAB 3: Field Consistency & Tamper Indicators */}
                {activeTab === 'checks' && (
                  <div>
                    <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: '0.75rem' }}>
                      <h4 className="sub-section-title" style={{ fontSize: '0.9rem', color: '#142B49', margin: 0, fontWeight: 600 }}>
                        Algorithmic Consistency Matrix:
                      </h4>
                      <button
                        type="button"
                        onClick={() => setIsChecksExpanded(!isChecksExpanded)}
                        style={{
                          background: 'none',
                          border: 'none',
                          color: '#175CD3',
                          fontSize: '0.8rem',
                          cursor: 'pointer',
                          display: 'inline-flex',
                          alignItems: 'center',
                          gap: '4px',
                          fontWeight: 600
                        }}
                      >
                        {isChecksExpanded ? (
                          <>
                            <span>Collapse Matrix</span>
                            <ChevronUp size={14} />
                          </>
                        ) : (
                          <>
                            <span>Expand Matrix</span>
                            <ChevronDown size={14} />
                          </>
                        )}
                      </button>
                    </div>
                    {isChecksExpanded && (
                      <div className="consistency-grid" style={{ display: 'flex', flexDirection: 'column', gap: '0.5rem', marginBottom: '1.5rem' }}>
                      {verificationResult.consistency_checks?.map((check, idx) => (
                        <div key={idx} style={{
                          display: 'flex',
                          alignItems: 'center',
                          justifyContent: 'space-between',
                          padding: '0.75rem 1rem',
                          background: '#FAFAFA',
                          borderRadius: '6px',
                          border: '1px solid #E4E7EC',
                          gap: '1rem'
                        }}>
                          <div>
                            <strong style={{ fontSize: '0.85rem', color: '#142B49', display: 'block' }}>{check.check_name}</strong>
                            <span style={{ fontSize: '0.8rem', color: '#667085' }}>{check.detail}</span>
                          </div>
                          <div>
                            {check.status === 'pass' ? (
                              <Badge variant="safe" size="sm">PASSED</Badge>
                            ) : check.status === 'warning' ? (
                              <Badge variant="warning" size="sm">WARNING</Badge>
                            ) : (
                              <Badge variant="critical" size="sm">FAILED</Badge>
                            )}
                          </div>
                        </div>
                      ))}
                      </div>
                    )}

                    {/* Forensic Alteration Indicators */}
                    <h4 className="sub-section-title" style={{ fontSize: '0.9rem', color: '#142B49', marginBottom: '0.75rem', fontWeight: 600 }}>
                      Forensic Alteration & Artifact Indicators:
                    </h4>
                    {verificationResult.alteration_indicators?.length === 0 ? (
                      <div style={{ padding: '0.75rem 1rem', background: '#ECFDF3', borderRadius: '6px', border: '1px solid #A6F4C5', color: '#039855', fontSize: '0.85rem' }}>
                        No editing artifacts or metadata tampering indicators detected.
                      </div>
                    ) : (
                      <div style={{ display: 'flex', flexDirection: 'column', gap: '0.5rem' }}>
                        {verificationResult.alteration_indicators?.map((ind, idx) => (
                          <div key={idx} style={{
                            padding: '0.75rem 1rem',
                            borderRadius: '6px',
                            background: ind.severity === 'high' ? '#FEF3F2' : '#F9FAFB',
                            border: `1px solid ${ind.severity === 'high' ? '#FECDCA' : '#EAECF0'}`
                          }}>
                            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '0.25rem' }}>
                              <strong style={{ fontSize: '0.85rem', color: '#142B49' }}>{ind.indicator}</strong>
                              <Badge variant={ind.severity === 'high' ? 'critical' : ind.severity === 'medium' ? 'warning' : 'neutral'} size="sm">
                                {ind.severity.toUpperCase()}
                              </Badge>
                            </div>
                            <span style={{ fontSize: '0.8rem', color: '#475467', lineHeight: 1.4 }}>
                              {ind.explanation}
                            </span>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                )}
              </CardBody>
            </Card>
          ) : (
            <Card>
              <CardBody>
                <div style={{ textAlign: 'center', padding: '4rem 2rem', color: '#667085' }}>
                  <FileQuestion size={48} style={{ color: '#98A2B3', margin: '0 auto 1rem' }} />
                  <h3 style={{ fontSize: '1.1rem', color: '#142B49', marginBottom: '0.5rem' }}>
                    No Document Analyzed Yet
                  </h3>
                  <p style={{ fontSize: '0.85rem', maxWidth: '420px', margin: '0 auto' }}>
                    Select a verification profile on the left and upload an identity document, educational certificate,
                    or supporting bill to generate an explainable authenticity and OCR audit report.
                  </p>
                </div>
              </CardBody>
            </Card>
          )}
        </div>
      </div>
    </PageTransition>
  );
};

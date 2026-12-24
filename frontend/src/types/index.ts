// =============================================================================
// IDGuard Official TypeScript Type Definitions
// AI-Powered Digital Identity Verification and Protection Platform
// =============================================================================

export type SeverityLevel = 'critical' | 'warning' | 'info' | 'safe';

export type NavigationItemKey =
  | 'dashboard'
  | 'document-verification'
  | 'face-verification'
  | 'deepfake-detection'
  | 'phishing-detection'
  | 'identity-theft'
  | 'payment-fraud'
  | 'account-security'
  | 'privacy-protection'
  | 'ai-risk-assessment'
  | 'threat-alerts'
  | 'incident-management'
  | 'evidence-reports'
  | 'family-protection'
  | 'account-settings'
  | 'system-status'
  | 'login'
  | 'register';

export interface AuthUser {
  id: number;
  email: string;
  full_name: string;
  role: 'user' | 'admin' | 'analyst' | 'auditor';
  mfa_enabled: boolean;
  created_at: string;
  last_login_at?: string | null;
}

export interface AuthSessionItem {
  id: number;
  device_type: 'desktop' | 'mobile' | 'tablet';
  browser: string;
  os: string;
  ip_address: string;
  location: string;
  is_suspicious: boolean;
  is_current: boolean;
  created_at: string;
  last_active_at: string;
}

export interface AuthAuditLogItem {
  id: number;
  action: string;
  resource_type: string;
  resource_id?: number | null;
  ip_address?: string | null;
  details: Record<string, unknown>;
  created_at: string;
}

export interface ModuleStatus {
  prevent: string;
  detect: string;
  alert: string;
  protect: string;
  recover: string;
  [key: string]: string;
}

export interface HealthResponse {
  status: 'healthy' | 'degraded' | 'unhealthy';
  service: string;
  version: string;
  timestamp: string;
  environment: string;
  modules: ModuleStatus;
}

export interface ApiResponse<T> {
  data?: T;
  error?: string;
  latencyMs?: number;
}

// --- Common User & Auth ---

export interface UserProfile {
  id: string;
  name: string;
  email: string;
  role: string;
  avatarInitials: string;
  department: string;
  mfaEnabled: boolean;
  lastLogin: string;
}

// --- Module 01: Document Verification ---

export interface DocumentConsistencyCheck {
  check_name: string;
  status: 'pass' | 'fail' | 'warning';
  detail: string;
}

export interface DocumentAlterationIndicator {
  indicator: string;
  severity: 'low' | 'medium' | 'high' | 'info';
  explanation: string;
}

export interface DocumentVerificationData {
  id?: number;
  file_sha256: string;
  saved_path?: string;
  file_format: string;
  file_size_bytes: number;
  document_type: string;
  verification_profile: 'identity' | 'educational' | 'supporting';
  document_file_name: string;
  ocr_extracted_fields: Record<string, string>;
  ocr_quality_score: number;
  ocr_confidence?: number;
  ocr_engine?: string;
  ocr_notice?: string;
  authenticity_status: 'verified' | 'suspicious' | 'altered' | 'inconclusive';
  risk_level: 'low' | 'medium' | 'high' | 'critical' | 'inconclusive';
  risk_score: number;
  confidence_score: number;
  tamper_artifact_score: number;
  consistency_checks: DocumentConsistencyCheck[];
  alteration_indicators: DocumentAlterationIndicator[];
  recommendations: string[];
  explanation: string;
  disclaimer: string;
  created_at: string;
}

export interface OcrEngineStatus {
  available: boolean;
  engine: string;
  path: string;
  version?: string;
  notice?: string;
  instructions?: {
    platform: string;
    installer_url: string;
    instructions: string[];
    env_var: string;
    default_path: string;
  };
}

export interface DocumentVerificationItem {
  id: string;
  documentType: string;
  documentName: string;
  fileFormat: string;
  fileSize: string;
  uploadDate: string;
  authenticityStatus: 'verified' | 'suspicious' | 'inconclusive' | 'altered';
  authenticityConfidence: number; // 0 - 100
  ocrExtracted: Record<string, string>;
  consistencyChecks: {
    mrzChecksumMatch: boolean;
    fontAlignmentValid: boolean;
    photoManipulationDetected: boolean;
    signaturePresent: boolean;
    tamperArtifactScore: number; // 0 - 100
  };
  explanation: string;
}

// --- Module 02: Face Verification ---

export interface FaceImageQuality {
  faces_detected: number;
  blur_laplacian_variance: number;
  blur_status: 'sharp' | 'acceptable' | 'blurry';
  mean_illumination: number;
  lighting_status: 'adequate' | 'underexposed' | 'overexposed';
  contrast_stddev: number;
  contrast_status: 'adequate' | 'low_contrast';
  passed: boolean;
  rejection_reasons: string[];
}

export interface FaceLivenessAssessment {
  status: 'not_verified_still_image' | 'verified' | 'failed';
  score: number;
  method: string;
  description: string;
  advisory: string;
}

export interface FaceVerificationRecord {
  id: string; // verification_id
  documentPortraitName: string;
  selfieImageName: string;
  hasUserConsent: boolean;
  consentReference?: string;
  consentPurpose?: string;
  consentTimestamp?: string;
  similarityScore: number; // 0 - 100 percentage
  cosineSimilarity: number; // raw cosine similarity (-1.0 to 1.0)
  l2Distance?: number;
  calibratedThreshold: number;
  matchOutcome: 'match_candidate' | 'no_match' | 'inconclusive';
  faceDetected: boolean;
  documentQuality?: FaceImageQuality;
  selfieQuality?: FaceImageQuality;
  liveness: FaceLivenessAssessment;
  explanation: string;
  recommendedActions: string[];
  privacyStatement?: string;
  timestamp: string;
}

export interface FaceModelStatus {
  yunet: {
    available: boolean;
    model_name: string;
    sha256: string;
    sha256_match: boolean;
    file_size_bytes: number;
    license: string;
    provenance: string;
    framework: string;
  };
  sface: {
    available: boolean;
    model_name: string;
    sha256: string;
    sha256_match: boolean;
    file_size_bytes: number;
    license: string;
    provenance: string;
    framework: string;
  };
  calibrated_threshold: number;
  ready: boolean;
}

export interface FaceVerificationSession extends Partial<FaceVerificationRecord> {
  id: string;
  documentPortraitName: string;
  selfieImageName: string;
  hasUserConsent: boolean;
  similarityScore: number;
  verdict?: 'match' | 'mismatch' | 'inconclusive';
  livenessConfidence?: number;
  faceDetected: boolean;
  timestamp: string;
  explanation: string;
}

// --- Module 03: Deepfake Detection ---

export interface VideoFrameTimelineItem {
  frame_index: number;
  timestamp_sec: number;
  score: number;
  suspicion: 'low' | 'medium' | 'high';
  face_detected: boolean;
  vit_p_fake: number;
  spectral_anomaly: boolean;
}

export interface DeepfakeFindings {
  model_prediction?: {
    p_realism: number;
    p_deepfake: number;
    architecture: string;
    score_interpretation: string;
  };
  forensic_observations?: {
    face_detected: boolean;
    face_bbox?: number[] | null;
    spectral_frequency?: {
      high_frequency_energy_ratio: number;
      total_spectral_energy: number;
      spectral_anomaly_detected: boolean;
      score: number;
    };
    compression_ela?: {
      ela_mean_difference: number;
      ela_std_difference: number;
      ela_anomaly_detected: boolean;
      score: number;
    };
    boundary_consistency?: {
      face_texture_variance: number;
      border_texture_variance: number;
      texture_ratio: number;
      boundary_discontinuity: boolean;
      score: number;
    };
    metadata_audit?: {
      ai_generation_markers: string[];
      editor_post_processing_markers: string[];
      metadata_present: boolean;
      raw_attributes_count: number;
    };
  };
  video_metadata?: {
    duration_seconds: number;
    fps: number;
    total_frames: number;
    resolution: string;
    sampled_frames_count: number;
    faces_detected_in_frames: number;
  };
  temporal_statistics?: {
    mean_frame_score: number;
    max_frame_score: number;
    p75_frame_score: number;
    temporal_variance_std: number;
    high_suspicion_frame_count: number;
    medium_suspicion_frame_count: number;
  };
  timeline?: VideoFrameTimelineItem[];
  quality_metrics?: {
    width: number;
    height: number;
    blur_laplacian_variance: number;
    mean_illumination: number;
    is_degraded: boolean;
  };
}

export interface DeepfakeAnalysisRecord {
  id: number | string;
  analysis_id: string;
  user_id?: number;
  media_type: 'image' | 'video';
  file_name: string;
  file_sha256: string;
  model_name: string;
  model_version: string;
  manipulation_score: number; // 0 - 100
  model_score: number; // 0.0 - 1.0
  confidence_score: number; // 0 - 100
  risk_classification: 'low_suspicion' | 'medium_suspicion' | 'high_suspicion' | 'inconclusive';
  verdict: 'synthetic' | 'authentic' | 'uncertain';
  findings: DeepfakeFindings;
  processing_metadata?: {
    elapsed_ms: number;
    resolution: string;
    frames_analyzed: number;
    duration_seconds?: number;
    device: string;
  };
  explanation: string;
  recommended_actions: string[];
  disclaimer?: string;
  created_at: string;
  previewUrl?: string;
}

export interface DeepfakeModelStatus {
  ready: boolean;
  available: boolean;
  model: {
    name: string;
    filename: string;
    version: string;
    license: string;
    provenance: string;
    file_size_bytes: number;
    sha256: string;
    sha256_match: boolean;
    input_resolution: string;
    architecture: string;
    labels: Record<string, string>;
  };
  device: {
    primary: string;
    cuda_available: boolean;
    providers: string[];
    runtime: string;
  };
  forensic_analyzers: Record<string, string>;
  thresholds: {
    high_suspicion: number;
    medium_suspicion: number;
    low_suspicion: number;
    calibration_dataset: string;
  };
  resource_guards: {
    max_image_size_bytes: number;
    max_video_size_bytes: number;
    max_video_duration_sec: number;
    max_sampled_frames: number;
  };
}

export interface DeepfakeAnalysisItem extends Partial<DeepfakeAnalysisRecord> {
  id: string;
  mediaType: 'image' | 'video';
  fileName: string;
  previewUrl?: string;
  manipulationScore: number;
  verdict: 'synthetic' | 'authentic' | 'uncertain';
  confidence: number;
  indicators?: {
    facialWarping: boolean;
    lightingInconsistency: boolean;
    blinkingAnomaly: boolean;
    spectralArtifacts: boolean;
  };
  timestamp: string;
  explanation: string;
}

// --- Module 04: Phishing Detection ---

export interface PhishingIndicatorDetail {
  name: string;
  category: string;
  severity: SeverityLevel;
  score_impact: number;
  explanation: string;
}

export interface ApiPhishingScanRecord {
  id?: number;
  scan_id: string;
  user_id?: number | null;
  input_type: 'url' | 'sms' | 'email' | 'qr_code';
  target_hash: string;
  sanitized_input: string;
  threat_category: string;
  risk_score: number;
  classification: 'Safe' | 'Low' | 'Medium' | 'High' | 'Critical' | 'Inconclusive';
  severity: SeverityLevel;
  indicators: PhishingIndicatorDetail[];
  recommended_actions: string[];
  explanation: string;
  created_at: string;
}

export interface PhishingScanResult {
  id: string;
  targetType: 'url' | 'message' | 'qr_code';
  targetValue: string;
  threatCategory: 'Deceptive URL' | 'Credential Harvester' | 'Brand Impersonation' | 'Legitimate';
  riskScore: number; // 0 - 100
  severity: SeverityLevel;
  timestamp: string;
  extractedLinks?: string[];
  recommendedAction: string;
  indicators: {
    punycodeDetected: boolean;
    ipInHostname: boolean;
    urgencyLanguage: boolean;
    impersonatedBrand?: string;
  };
}

// --- Module 05: Identity Theft Detection & Exposure Monitoring ---

export interface MonitoredIdentity {
  id: number;
  user_id: number;
  asset_type: 'email' | 'domain' | 'phone' | 'phone_masked';
  asset_value: string;
  identity_fingerprint?: string;
  masked_value: string;
  label: string;
  status: 'monitored' | 'at_risk' | 'breached';
  verification_status: 'pending' | 'verified' | 'rejected';
  verification_token?: string;
  verified_at?: string | null;
  monitoring_consent: boolean;
  exposure_count: number;
  impersonation_alerts_count: number;
  current_exposure_score: number;
  last_audited_at?: string | null;
  created_at: string;
}

export interface IdentityBreachRecord {
  id: number;
  exposure_id: string;
  monitored_identity_id: number;
  breach_name: string;
  breach_date?: string | null;
  exposed_data_classes: string[];
  severity: 'low' | 'medium' | 'high' | 'critical';
  source_type: 'provider_verified' | 'synthetic_demo' | 'user_reported';
  provider_name: string;
  provider_reference?: string | null;
  is_resolved: boolean;
  remediation_status: 'unresolved' | 'in_progress' | 'resolved' | 'ignored';
  remediation_notes?: string | null;
  resolved_at?: string | null;
  raw_details?: Record<string, unknown>;
  created_at: string;
  asset_type?: string;
  masked_value?: string;
}

export interface ImpersonationReport {
  id: number;
  report_id: string;
  monitored_identity_id?: number | null;
  target_platform: string;
  impersonator_handle_url: string;
  evidence_notes: string;
  status: 'submitted' | 'investigating' | 'action_taken' | 'dismissed';
  created_at: string;
}

export interface IdentityProviderStatus {
  name: string;
  type: string;
  is_configured: boolean;
  is_synthetic: boolean;
  documentation: string;
  active: boolean;
  notes: string;
}

export interface IdentityExposureOverview {
  monitored_count: number;
  verified_count: number;
  total_exposures_count: number;
  composite_exposure_score: number;
  overall_risk_tier: 'low' | 'medium' | 'high' | 'critical';
  severity_breakdown: {
    critical: number;
    high: number;
    medium: number;
    low: number;
  };
  causal_factors: Array<{
    factor: string;
    impact: string;
    description: string;
  }>;
  remediation_recommendations: string[];
  provider_status: IdentityProviderStatus;
  identities: MonitoredIdentity[];
}

export interface IdentityTheftIndicator {
  id: string;
  assetType: 'email' | 'phone_masked' | 'national_id_masked' | 'domain';
  assetValue: string;
  exposureCount: number;
  impersonationAlertsCount: number;
  status: 'at_risk' | 'monitored' | 'breached';
  lastBreachSource?: string;
  lastBreachDate?: string;
  recommendedPlaybook: string;
}

// --- Module 06: Payment Fraud Detection ---

export interface PaymentIndicatorItem {
  indicator: string;
  category: string;
  severity: 'low' | 'medium' | 'high' | 'critical';
  score_contribution: number;
  explanation: string;
}

export interface PaymentDetectionFindings {
  rule_based_findings: PaymentIndicatorItem[];
  ml_anomaly_score: number;
  rule_score: number;
  unknown_factors: string[];
  baseline_mode: string;
  triggered_flags: string[];
}

export interface PaymentObservedFacts {
  amount: number;
  currency: string;
  merchant_name: string;
  merchant_category: string;
  channel: string;
  country_code: string;
  is_card_present: boolean;
  velocity_window_count: number;
  hour_of_day: number;
  device_reference?: string | null;
}

export interface PaymentTransactionRecord {
  id: number;
  analysis_id: string;
  user_id: number;
  transaction_reference: string;
  amount: number;
  currency: string;
  merchant_name: string;
  merchant_category: string;
  channel: 'card_not_present' | 'pos_terminal' | 'wire_transfer' | 'peer_to_peer' | string;
  country_code: string;
  is_card_present: boolean;
  device_reference?: string | null;
  payment_method: string;
  fraud_score: number;
  classification: 'low' | 'medium' | 'high' | 'critical' | 'inconclusive';
  risk_flags: string[];
  detection_findings: PaymentDetectionFindings;
  observed_facts: PaymentObservedFacts;
  recommended_actions: string[];
  explanation: string;
  status: 'flagged' | 'cleared' | 'under_review';
  review_status: 'unreviewed' | 'flagged' | 'cleared' | 'escalated';
  reviewer_notes?: string | null;
  reviewed_at?: string | null;
  transaction_timestamp: string;
  created_at: string;
}

export interface PaymentCustomerBaseline {
  user_id: number;
  has_sufficient_data: boolean;
  mean_amount: number;
  median_amount: number;
  std_amount: number;
  max_amount: number;
  frequent_merchants: string[];
  frequent_categories: string[];
  frequent_countries: string[];
  frequent_hours: number[];
  daily_avg_frequency: number;
  transaction_count: number;
  baseline_mode: 'insufficient_history' | 'user_historical_profile' | string;
}

export interface PaymentSummaryStats {
  total_volume: number;
  total_count: number;
  flagged_count: number;
  cleared_count: number;
  escalated_count: number;
  unreviewed_count: number;
  avg_fraud_score: number;
  critical_count: number;
  high_count: number;
}

export interface PaymentModelEvaluation {
  model_type: string;
  training_samples: number;
  test_samples: number;
  contamination_rate: number;
  precision: number;
  recall: number;
  f1_score: number;
  false_positive_rate: number;
  confusion_matrix: {
    true_negatives: number;
    false_positives: number;
    false_negatives: number;
    true_positives: number;
  };
  features: string[];
  imbalance_ratio: string;
}

export interface PaymentBatchAnalysisResult {
  total_processed: number;
  high_risk_count: number;
  critical_risk_count: number;
  flagged_count: number;
  results: PaymentTransactionRecord[];
}

export interface PaymentTransactionItem {
  id: string;
  transactionReference: string;
  timestamp: string;
  amount: number;
  currency: string;
  merchant: string;
  channel: 'card_not_present' | 'pos_terminal' | 'wire_transfer' | 'peer_to_peer';
  fraudScore: number; // 0 - 100
  status: 'flagged' | 'cleared' | 'under_review';
  riskFlags: string[];
}

// --- Module 07: Account Security Monitoring ---

export interface UserSessionRecord {
  id: string;
  deviceType: 'desktop' | 'mobile' | 'tablet';
  browser: string;
  os: string;
  ipAddress: string;
  location: string;
  isCurrentSession: boolean;
  isSuspicious: boolean;
  startedAt: string;
  lastActiveAt: string;
}

export interface AccountSecurityIndicator {
  name: string;
  severity: 'low' | 'medium' | 'high' | 'critical';
  weight: number;
  points?: number;
  reason: string;
  recommended_action: string;
  evidence_event_ids?: string[];
}

export interface AccountSecurityRecommendation {
  title: string;
  description: string;
  priority: 'low' | 'medium' | 'high' | 'critical';
  action_type: string;
}

export interface AccountSecurityEvaluationData {
  evaluation_id: string;
  user_id: number;
  risk_score: number | null;
  risk_tier: 'low' | 'moderate' | 'high' | 'critical' | 'insufficient_data';
  status?: 'evaluated' | 'inconclusive';
  screening_title?: string;
  configured_timezone?: string;
  is_inconclusive: boolean;
  evaluation_reason: string;
  active_indicators: AccountSecurityIndicator[];
  recommendations: AccountSecurityRecommendation[];
  total_events_analyzed: number;
  evaluated_at: string;
}

export interface UserKnownDeviceRecord {
  id: number;
  user_id: number;
  device_fingerprint_hash: string;
  browser_family: string;
  browser_version_family: string | null;
  os_family: string;
  device_category: 'desktop' | 'mobile' | 'tablet';
  first_seen_at: string;
  last_seen_at: string;
  is_trusted: boolean;
  total_logins: number;
  created_at: string;
}

export interface UserDeviceIdentifierRecord {
  id: number;
  user_id: number;
  device_identifier_hash: string;
  browser_family: string | null;
  os_family: string | null;
  device_category: string | null;
  first_seen_at: string;
  last_seen_at: string;
  expires_at: string;
  revoked_at: string | null;
  is_revoked: boolean;
  created_at: string;
}

export interface AccountSecurityEventRecord {
  id: number;
  event_id: string;
  user_id: number | null;
  event_type: string;
  severity: 'low' | 'medium' | 'high' | 'critical';
  device_category: string | null;
  browser_family: string | null;
  os_family: string | null;
  ip_address: string | null;
  is_new_device: boolean;
  risk_indicators: AccountSecurityIndicator[];
  event_status: 'normal' | 'flagged' | 'investigated' | 'cleared';
  source_module: string;
  details: Record<string, any>;
  created_at: string;
}

export interface AccountSecurityAlertRecord {
  id: number;
  user_id: number;
  title: string;
  summary: string;
  severity: 'critical' | 'warning' | 'info' | 'safe';
  module_source: string;
  is_read: boolean;
  incident_reference: string | null;
  recommended_action: string;
  created_at: string;
  read_at: string | null;
}

export interface AccountActiveSessionRecord {
  id: number;
  device_type: 'desktop' | 'mobile' | 'tablet';
  browser: string;
  os: string;
  ip_address: string;
  location: string;
  is_suspicious: boolean;
  is_current: boolean;
  created_at: string;
  last_active_at: string;
}

export interface AccountSecurityOverviewData {
  user_id: number;
  risk_score: number | null;
  risk_tier: 'low' | 'moderate' | 'high' | 'critical' | 'insufficient_data';
  status?: 'evaluated' | 'inconclusive';
  screening_title?: string;
  configured_timezone?: string;
  is_inconclusive: boolean;
  evaluation_reason: string;
  active_indicators: AccountSecurityIndicator[];
  recommendations: AccountSecurityRecommendation[];
  total_active_sessions: number;
  total_recognized_devices: number;
  total_suspicious_events: number;
  unread_alerts_count: number;
  sessions: AccountActiveSessionRecord[];
  devices: UserKnownDeviceRecord[];
  device_tokens?: UserDeviceIdentifierRecord[];
  recent_activity: AccountSecurityEventRecord[];
  alerts: AccountSecurityAlertRecord[];
}

// --- Module 08: Privacy Protection ---

export interface PrivacyChecklistItem {
  id: string;
  category: 'data_broker' | 'public_registry' | 'browser_telemetry' | 'app_permission';
  title: string;
  severity: SeverityLevel;
  isResolved: boolean;
  description: string;
  remediationSteps: string;
}

export interface PrivacyProfileData {
  id: number;
  user_id: number;
  full_name?: string;
  primary_email: string;
  additional_emails: string[];
  phone_numbers: string[];
  public_usernames: string[];
  social_profiles: string[];
  personal_websites: string[];
  authorized_domains: string[];
  known_exposure_notes?: string;
  consent_given: boolean;
  consent_timestamp?: string;
  masked_display: {
    primary_email: string;
    additional_emails: string[];
    phone_numbers: string[];
    public_usernames: string[];
  };
  created_at?: string;
  updated_at?: string;
}

export interface DataBrokerRecord {
  id: number;
  broker_code: string;
  name: string;
  website_url: string;
  jurisdiction: 'IN_DPDP' | 'US_CCPA' | 'EU_GDPR' | 'GLOBAL';
  country_code: string;
  provider_category: 'commercial_data_broker' | 'business_directory' | 'people_search_service' | 'government_deletion_platform' | 'other_privacy_service';
  source_verification_status: 'verified' | 'pending_source_review' | 'unverified';
  data_categories: string[];
  opt_out_method: string;
  opt_out_url?: string;
  privacy_policy_url?: string;
  contact_email?: string;
  request_methods: string[];
  verification_requirements: string;
  documentation_source: string;
  official_source_url?: string | null;
  verification_date?: string | null;
  verification_scope?: string | null;
  verification_notes?: string | null;
  opt_out_process_tested: boolean;
  has_live_api_integration: boolean;
  difficulty_rating: 'easy' | 'moderate' | 'difficult';
  average_processing_days: number;
  is_active: boolean;
  last_verified_date: string;
}

export interface PrivacyAssessmentFinding {
  category: 'breach_record' | 'public_footprint' | 'data_broker' | 'consent_drift';
  source: string;
  title: string;
  summary: string;
  risk_weight: number;
  severity: 'critical' | 'high' | 'medium' | 'low';
  verification_status: 'confirmed' | 'user_reported' | 'provider_unavailable' | 'inconclusive' | 'synthetic_demo';
  evidence_reference?: string;
  data_categories_identified: string[];
}

export interface PrivacyAssessmentData {
  id: number;
  user_id: number;
  assessment_score: number;
  risk_tier: 'low' | 'medium' | 'high' | 'critical';
  category_scores: {
    breach_risk: number;
    footprint_risk: number;
    broker_exposure: number;
    consent_drift: number;
  };
  findings_count: number;
  findings_breakdown: PrivacyAssessmentFinding[];
  causal_factors: {
    factor: string;
    impact: string;
    weight: number;
  }[];
  recommended_actions: string[];
  data_sources_evaluated: {
    source_name: string;
    source_url: string;
    date_checked: string;
    records_examined: number;
    status: string;
  }[];
  assessment_mode: string;
  created_at: string;
}

export interface PrivacyRemovalRequestRecord {
  id: number;
  request_id: string;
  user_id: number;
  broker_id: number;
  broker_name: string;
  broker_code: string;
  broker_jurisdiction: string;
  request_type: 'opt_out' | 'erasure' | 'suppression';
  status:
    | 'draft'
    | 'awaiting_approval'
    | 'ready_to_submit'
    | 'submitted'
    | 'pending_response'
    | 'action_required'
    | 'confirmed_removed'
    | 'rejected'
    | 'failed'
    | 'expired';
  submission_method: string;
  recipient_contact?: string;
  generated_template: string;
  user_approved: boolean;
  approved_at?: string;
  submitted_at?: string;
  confirmed_reference?: string;
  follow_up_due_date?: string;
  notes?: string;
  created_at: string;
}

export interface PrivacyRightsRequestRecord {
  id: number;
  request_id: string;
  user_id: number;
  request_type: 'access' | 'erasure' | 'correction' | 'grievance';
  target_organisation: string;
  target_jurisdiction: 'IN_DPDP' | 'EU_GDPR' | 'US_CCPA' | 'GLOBAL';
  legal_basis: string;
  statutory_due_date?: string | null;
  initial_due_date?: string | null;
  operational_follow_up_date?: string | null;
  notification_timestamp?: string | null;
  notification_method?: string | null;
  delivery_reference?: string | null;
  statutory_deadline_days?: number | null;
  statutory_deadline_type?: string | null;
  is_currently_enforceable: boolean;
  commencement_date?: string | null;
  enforceability_note?: string | null;
  is_extended?: boolean;
  extension_due_date?: string | null;
  extension_reason?: string | null;
  status: 'draft' | 'submitted' | 'in_review' | 'extended' | 'fulfilled' | 'rejected' | 'escalated' | 'action_taken';
  generated_notice: string;
  submitted_at?: string;
  external_reference?: string;
  tracking_reference?: string;
  response_notes?: string;
  organisation_response?: string;
  created_at: string;
}

export interface PrivacyConsentRecord {
  id: number;
  consent_id?: string;
  user_id: number;
  organisation_name: string;
  permission_name?: string;
  purpose_description?: string;
  purpose?: string;
  data_categories: string[];
  status:
    | 'active'
    | 'internal_withdrawal_intent_recorded'
    | 'manual_dispatch_recorded'
    | 'automated_provider_dispatch_completed'
    | 'external_ack_manually_recorded'
    | 'external_ack_verified'
    | 'withdrawn'
    | 'expired'
    | 'pending_withdrawal'
    | 'internal_withdrawal_logged'
    | 'request_dispatched'
    | 'external_confirmed_withdrawn'
    | string;
  stage_label?: string;
  is_external_ack_verified?: boolean;
  verification_notes?: string | null;
  granted_at?: string;
  granted_date?: string;
  expires_at?: string;
  withdrawal_process?: string;
  withdrawal_method?: string;
  dispatch_reference?: string | null;
  dispatched_at?: string | null;
  withdrawal_requested_at?: string;
  withdrawal_confirmed_at?: string;
  external_acknowledgment_reference?: string | null;
  external_acknowledged_at?: string | null;
  withdrawal_notes?: string;
  notes?: string;
  review_reminder_days?: number;
  reminder_cadence_days?: number;
  next_review_date?: string;
  next_reminder_date?: string;
  created_at: string;
}

export interface PrivacyOverviewData {
  has_profile: boolean;
  profile?: PrivacyProfileData;
  latest_assessment?: PrivacyAssessmentData;
  total_brokers_in_catalogue: number;
  active_removal_requests_count: number;
  active_consents_count: number;
  active_rights_requests_count: number;
  recent_removals: PrivacyRemovalRequestRecord[];
  statutory_deadlines: any[];
}

// --- Module 09: AI-Based Risk Assessment ---

export interface DomainRiskScore {
  moduleName: string;
  score: number; // 0 - 100
  weight: number;
  contribution: number;
  severity: SeverityLevel;
  primaryRiskFactor: string;
}

export interface CompositeRiskProfile {
  overallScore: number; // 0 - 100
  classification: 'low' | 'medium' | 'high' | 'critical';
  confidenceBounds: {
    lower: number;
    upper: number;
  };
  domainBreakdown: DomainRiskScore[];
  keyRiskFactors: {
    factor: string;
    impact: 'critical' | 'high' | 'medium' | 'low';
    recommendation: string;
  }[];
  generatedAt: string;
}

// --- Module 10: Real-Time Threat Alerts ---

export type AlertLifecycleStatus = 'new' | 'acknowledged' | 'investigating' | 'resolved' | 'false_positive' | 'archived';

export interface AlertStatusHistoryItem {
  id: number;
  alert_id: number;
  previous_status: string;
  new_status: string;
  actor: string;
  explanation?: string;
  created_at: string;
}

export interface ThreatAlert {
  id: number | string;
  alert_id?: string;
  title: string;
  summary: string;
  severity: SeverityLevel;
  normalized_severity?: 'critical' | 'high' | 'medium' | 'low' | 'informational';
  moduleSource?: string;
  module_source?: string;
  timestamp?: string;
  created_at?: string;
  isRead?: boolean;
  is_read?: boolean;
  status?: AlertLifecycleStatus;
  incidentRef?: string;
  incident_reference?: string;
  related_incident_id?: number | null;
  recommendedAction?: string;
  recommended_action?: string;
  evidence_references?: Record<string, any>;
  deduplication_reference?: string;
  is_experimental?: boolean;
  is_synthetic?: boolean;
  status_history?: AlertStatusHistoryItem[];
  acknowledged_at?: string;
  resolved_at?: string;
  resolution_notes?: string;
}

// --- Module 11: Incident Management & Secure Evidence Centre ---

export type IncidentCategory =
  | 'identity_impersonation'
  | 'credential_compromise'
  | 'phishing_related_account_threat'
  | 'suspected_document_fraud'
  | 'payment_fraud_investigation'
  | 'deepfake_investigation'
  | 'privacy_exposure'
  | 'multiple_related_security_events';

export type IncidentLifecycleStatus = 'open' | 'triaged' | 'investigating' | 'contained' | 'resolved' | 'false_positive' | 'remediated' | 'closed';

export interface IncidentTimelineEventItem {
  id: number;
  event_type: string;
  title: string;
  description: string;
  source_module?: string;
  event_occurred_at: string;
  event_ingested_at: string;
  actor: string;
  metadata?: Record<string, any>;
}

export interface IncidentAlertLinkItem {
  link_id: number;
  alert_id: number;
  title: string;
  summary: string;
  severity: string;
  normalized_severity: string;
  module_source: string;
  alert_status: string;
  relationship_type: 'directly_linked_association' | 'temporal_association' | 'unverified';
  association_notes?: string;
  linked_at: string;
}

export interface IncidentRecord {
  id: number | string;
  incidentNumber?: string;
  incident_number?: string;
  title: string;
  category?: IncidentCategory;
  description?: string;
  status: IncidentLifecycleStatus;
  severity: SeverityLevel;
  evidenceItemsCount?: number;
  leadAnalyst?: string;
  lead_analyst?: string;
  createdAt?: string;
  created_at?: string;
  updated_at?: string;
  first_observed_at?: string;
  last_activity_at?: string;
  sha256Hash?: string;
  sha256_hash?: string;
  contributing_modules?: string[];
  evidence_references?: Record<string, any>;
  linked_alerts?: IncidentAlertLinkItem[];
  linked_alerts_count?: number;
  resolution_notes?: string;
  timeline: {
    id?: number;
    timestamp?: string;
    event?: string;
    event_type?: string;
    title?: string;
    description?: string;
    source_module?: string;
    event_occurred_at?: string;
    event_ingested_at?: string;
    actor?: string;
    metadata?: Record<string, any>;
  }[];
}

export type EvidenceOrigin = 'system_generated' | 'user_submitted' | 'externally_sourced' | 'synthetic_demonstration' | 'experimental_model_output';
export type IntegrityOutcome = 'intact' | 'checksum_mismatch' | 'missing' | 'unchecked';

export interface EvidenceVaultItem {
  id: number;
  evidence_id: string;
  source_module: string;
  source_record_type: string;
  source_record_id: string;
  evidence_type: string;
  title: string;
  description?: string;
  original_filename?: string;
  mime_type: string;
  file_size: number;
  sha256_checksum: string;
  evidence_origin: EvidenceOrigin;
  capture_timestamp: string;
  ingestion_timestamp: string;
  created_by: string;
  verification_status: 'verified' | 'unverified' | 'compromised' | 'inconclusive';
  last_integrity_check_at?: string;
  last_integrity_outcome: IntegrityOutcome;
  retention_status: 'active' | 'preservation_hold' | 'scheduled_for_purge' | 'purged';
  storage_reference?: string;
  evidence_payload?: Record<string, any>;
  incident_id?: number | null;
  created_at: string;
}

export interface SecurityReportItem {
  id: number;
  report_id: string;
  report_scope: 'alert' | 'incident' | 'unified_assessment' | 'comprehensive_summary';
  target_reference_id?: string;
  title: string;
  report_format: 'pdf' | 'json' | 'csv';
  file_size: number;
  download_count: number;
  integrity_hash: string;
  generated_at: string;
  download_url?: string;
  metadata?: Record<string, any>;
}

// --- Module 13: Family Protection ---

export interface FamilyMemberProfile {
  id: string;
  name: string;
  relationship: 'Self' | 'Spouse' | 'Teen' | 'Child' | 'Elderly Parent';
  avatarInitials: string;
  permissionTier: 'Administrator' | 'Monitored Account' | 'Protected Child' | 'Senior Shield';
  healthScore: number;
  activeAlertsCount: number;
  lastAuditDate: string;
  consentGranted: boolean;
}

// --- Module 12: Security Dashboard Overview ---

export interface DashboardOverviewStats {
  identityHealthScore: number;
  threatsScanned: number;
  verificationsCompleted: number;
  highRiskFindings: number;
  openIncidents: number;
  monitoredAssetsCount: number;
  dateRange: '7d' | '14d' | '30d' | '90d';
}


// Legacy compatibility types for dashboard sub-components
export interface IdentityHealthScore {
  score: number;
  status: 'optimal' | 'good' | 'at_risk' | 'critical';
  trend: 'improving' | 'stable' | 'declining';
  monitoredAssetsCount: number;
  exposedAssetsCount: number;
  lastUpdated: string;
}

export interface SecurityMetric {
  id: string;
  title: string;
  value: string | number;
  changePercent?: number;
  changeLabel?: string;
  isPositiveChange?: boolean;
  severity?: SeverityLevel;
  caption: string;
}

export interface ThreatActivityDataPoint {
  date: string;
  scanned: number;
  suspicious: number;
  blocked: number;
}

export interface SecurityDetectionItem {
  id: string;
  artifactType: 'message' | 'url' | 'email' | 'event';
  source: string;
  preview: string;
  threatCategory: 'Phishing' | 'Credential Harvesting' | 'Brand Impersonation' | 'Deceptive URL' | 'Suspicious Script' | 'Legitimate';
  riskScore: number;
  severity: SeverityLevel;
  timestamp: string;
  status: 'quarantined' | 'flagged' | 'resolved' | 'monitoring';
}

export interface MonitoredIdentityAsset {
  id: string;
  type: 'email' | 'domain' | 'phone_masked' | 'username';
  value: string;
  label: string;
  status: 'protected' | 'exposed' | 'verifying';
  exposuresCount: number;
  lastChecked: string;
}

export interface ThreatAlertItem {
  id: string;
  title: string;
  summary: string;
  severity: SeverityLevel;
  threatType: string;
  targetAsset: string;
  timestamp: string;
  isRead: boolean;
  recommendedAction: string;
}

export interface ScanSimulationResult {
  id: string;
  inputType: 'url' | 'message';
  inputSnippet: string;
  classification: string;
  riskScore: number;
  confidence: number;
  severity: SeverityLevel;
  timestamp: string;
  explanationFactors: {
    factor: string;
    impact: 'critical' | 'high' | 'medium' | 'low';
    description: string;
  }[];
}

// =============================================================================
// Module 09: Unified Explainable AI Risk Assessment Types
// =============================================================================

export type UnifiedRiskStatus = 'evaluated' | 'partial' | 'insufficient_data';
export type UnifiedRiskTier = 'low' | 'moderate' | 'high' | 'critical' | 'insufficient_data';
export type ModuleCoverageStatus =
  | 'evaluated'
  | 'evaluated_actionable'
  | 'evaluated_clean'
  | 'never_assessed'
  | 'inconclusive'
  | 'unavailable'
  | 'stale'
  | 'synthetic_only';

export interface UnifiedModuleCoverageItem {
  status: ModuleCoverageStatus;
  record_count: number;
  actionable_count: number;
  last_activity_at: string | null;
  coverage_notes: string;
}

export interface UnifiedRiskSignal {
  id?: number;
  signal_id: string;
  assessment_id?: string;
  source_module: string;
  source_service: string;
  source_record_type: string;
  source_record_id: string;
  signal_category: string;
  signal_name: string;
  severity: 'informational' | 'low' | 'medium' | 'high' | 'critical';
  signal_status: 'actionable' | 'informational' | 'inconclusive' | 'historical' | 'synthetic' | 'unavailable' | 'stale';
  freshness_classification?: 'fresh' | 'aging' | 'decayed' | 'expired';
  degradation_factor?: number;
  raw_score: number | null;
  measurement_type: string;
  measurement_direction: 'higher_is_risk' | 'higher_is_safe';
  score_contribution: number;
  is_synthetic: boolean;
  is_experimental: boolean;
  evidence_references: Record<string, any>;
  explanation: string;
  observed_at: string;
  created_at?: string;
}

export interface UnifiedRiskEvidenceCorrelation {
  correlation_id: string;
  correlation_rule_id: string;
  rule_title: string;
  severity: 'low' | 'medium' | 'high' | 'critical';
  risk_boost: number;
  contributing_modules: string[];
  contributing_signal_ids: string[];
  contributing_event_ids?: (string | number)[];
  relationship_type?: 'directly_linked_association' | 'temporal_association' | 'causal_relationship';
  relationship_confidence_category?: 'confirmed' | 'high' | 'moderate' | 'low' | 'circumstantial';
  relationship_evidence?: Record<string, any>;
  correlation_explanation?: string;
  evidence_references: Record<string, any>;
  explanation: string;
  created_at?: string;
}

export interface UnifiedRiskRecommendation {
  recommendation_id: string;
  priority: 'critical' | 'high' | 'medium' | 'low';
  title: string;
  action: string;
  linked_module: string;
  evidence: string;
}

export interface UnifiedRiskAssessmentSnapshot {
  id: number;
  assessment_id: string;
  user_id: number;
  status: UnifiedRiskStatus;
  risk_score: number | null;
  risk_tier: UnifiedRiskTier;
  is_provisional?: boolean;
  policy_version: string;
  coverage_summary: Record<string, UnifiedModuleCoverageItem>;
  domain_breakdown: Record<string, {
    weight: number;
    domain_score: number;
    status: string;
    actionable_signals: number;
  }>;
  key_findings: {
    module: string;
    title: string;
    severity: string;
    points: number;
    explanation: string;
  }[];
  correlations: UnifiedRiskEvidenceCorrelation[];
  recommendations: UnifiedRiskRecommendation[];
  summary_narrative: string;
  total_signals_analyzed: number;
  total_active_threats: number;
  evaluated_at: string;
  created_at: string;
}

export interface UnifiedRiskOverviewData {
  assessment: UnifiedRiskAssessmentSnapshot;
  module_coverage: Record<string, UnifiedModuleCoverageItem>;
}

export interface SearchResultItem {
  id: string;
  type: 'module' | 'alert' | 'incident' | 'report' | 'evidence' | 'phishing_scan';
  title: string;
  description: string;
  source_module: string;
  destination: NavigationItemKey;
  severity?: string;
  created_at?: string;
}

export interface SearchApiResponse {
  query: string;
  count: number;
  data: SearchResultItem[];
}


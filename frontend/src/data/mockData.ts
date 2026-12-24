import {
  UserProfile,
  DocumentVerificationItem,
  FaceVerificationSession,
  DeepfakeAnalysisItem,
  PhishingScanResult,
  IdentityTheftIndicator,
  PaymentTransactionItem,
  UserSessionRecord,
  PrivacyChecklistItem,
  CompositeRiskProfile,
  ThreatAlert,
  IncidentRecord,
  FamilyMemberProfile
} from '../types';

export const DEMO_WORKSPACE_NOTICE = {
  isDemo: true,
  badgeText: 'Demonstration Workspace',
  title: 'Demonstration Data Active',
  description: 'Operating in demonstration mode with structured simulation datasets. Live AI inference models and external APIs are scheduled for progressive milestone integration.',
};

export const currentUserProfile: UserProfile = {
  id: 'usr-admin-01',
  name: 'Alex Vance',
  email: 'alex.vance@idguard.local',
  role: 'Security Administrator',
  avatarInitials: 'AV',
  department: 'Identity & Access Operations',
  mfaEnabled: true,
  lastLogin: 'Today at 19:42 UTC',
};

// --- Module 01: Document Verification Mock Records ---
export const mockDocumentRecords: DocumentVerificationItem[] = [
  {
    id: 'doc-001',
    documentType: 'passport',
    documentName: 'intl_passport_scan.pdf',
    fileFormat: 'PDF',
    fileSize: '2.4 MB',
    uploadDate: '2026-11-02 18:20',
    authenticityStatus: 'verified',
    authenticityConfidence: 96,
    ocrExtracted: {
      fullName: 'ALEX VANCE',
      documentNumber: 'P89210482',
      dateOfBirth: '1989-06-14',
      expiryDate: '2031-06-13',
      issuingCountry: 'USA',
    },
    consistencyChecks: {
      mrzChecksumMatch: true,
      fontAlignmentValid: true,
      photoManipulationDetected: false,
      signaturePresent: true,
      tamperArtifactScore: 6,
    },
    explanation: 'Machine Readable Zone (MRZ) checksums align with visual inspection zone. No font substitution or pixel discontinuity detected.',
  },
  {
    id: 'doc-002',
    documentType: 'drivers_license',
    documentName: 'driver_license_front.png',
    fileFormat: 'PNG',
    fileSize: '1.8 MB',
    uploadDate: '2026-11-02 15:45',
    authenticityStatus: 'altered',
    authenticityConfidence: 92,
    ocrExtracted: {
      fullName: 'ROBERT J. CHEN',
      documentNumber: 'DL-9940129-C',
      dateOfBirth: '1992-11-03',
      expiryDate: '2028-11-02',
      issuingCountry: 'USA (CA)',
    },
    consistencyChecks: {
      mrzChecksumMatch: false,
      fontAlignmentValid: false,
      photoManipulationDetected: true,
      signaturePresent: true,
      tamperArtifactScore: 84,
    },
    explanation: 'Suspicious resampling artifacts found around birth year and portrait boundary. Ghost portrait luminescence does not match state template.',
  },
];

// --- Module 02: Face Verification Mock Sessions ---
export const mockFaceVerificationSessions: FaceVerificationSession[] = [
  {
    id: 'fvs-101',
    documentPortraitName: 'doc_portrait_p892.jpg',
    selfieImageName: 'live_selfie_feed_01.jpg',
    hasUserConsent: true,
    similarityScore: 94,
    verdict: 'match',
    livenessConfidence: 98,
    faceDetected: true,
    timestamp: '2026-11-02 18:22',
    explanation: 'Facial landmarks match with high geometric correlation across 68 distinct nodal points. Passive 3D depth and gaze liveness checks passed.',
  },
  {
    id: 'fvs-102',
    documentPortraitName: 'dl_portrait_chen.png',
    selfieImageName: 'selfie_upload_guest.jpg',
    hasUserConsent: true,
    similarityScore: 32,
    verdict: 'mismatch',
    livenessConfidence: 89,
    faceDetected: true,
    timestamp: '2026-11-02 15:48',
    explanation: 'Inter-pupillary distance and nasal bridge ratios diverge significantly between document photo and submitted selfie.',
  },
];

// --- Module 03: Deepfake Detection Mock Items ---
export const mockDeepfakeItems: DeepfakeAnalysisItem[] = [
  {
    id: 'df-201',
    mediaType: 'video',
    fileName: 'executive_statement_clip.mp4',
    manipulationScore: 88,
    verdict: 'synthetic',
    confidence: 93,
    indicators: {
      facialWarping: true,
      lightingInconsistency: true,
      blinkingAnomaly: true,
      spectralArtifacts: true,
    },
    timestamp: '2026-11-02 17:15',
    explanation: 'Facial boundary jitter and irregular eye-blink frequency (under 3 blinks/min) indicate neural GAN synthesis (FaceForensics++ indicator profile).',
  },
  {
    id: 'df-202',
    mediaType: 'image',
    fileName: 'id_holder_headshot.jpg',
    manipulationScore: 12,
    verdict: 'authentic',
    confidence: 96,
    indicators: {
      facialWarping: false,
      lightingInconsistency: false,
      blinkingAnomaly: false,
      spectralArtifacts: false,
    },
    timestamp: '2026-11-02 14:30',
    explanation: 'Natural chromatic aberration and consistent sensor noise patterns confirm organic camera capture without generative diffusion signatures.',
  },
];

// --- Module 04: Phishing Detection Mock Scans ---
export const mockPhishingScans: PhishingScanResult[] = [
  {
    id: 'ph-301',
    targetType: 'url',
    targetValue: 'https://paypa1-security-verification.com/login?session=892x',
    threatCategory: 'Deceptive URL',
    riskScore: 95,
    severity: 'critical',
    timestamp: '15 mins ago',
    extractedLinks: ['http://194.26.29.112/harvester.php'],
    recommendedAction: 'Block domain on corporate gateway and flush local DNS resolver cache.',
    indicators: {
      punycodeDetected: true,
      ipInHostname: false,
      urgencyLanguage: true,
      impersonatedBrand: 'PayPal',
    },
  },
  {
    id: 'ph-302',
    targetType: 'message',
    targetValue: 'URGENT: Your mobile carrier will disconnect your SIM card within 2 hours. Tap to verify: https://sim-reauth.info/verify',
    threatCategory: 'Brand Impersonation',
    riskScore: 88,
    severity: 'critical',
    timestamp: '1 hour ago',
    extractedLinks: ['https://sim-reauth.info/verify'],
    recommendedAction: 'Report SMS to carrier spam shortcode 7726 and alert family members.',
    indicators: {
      punycodeDetected: false,
      ipInHostname: false,
      urgencyLanguage: true,
      impersonatedBrand: 'Telecommunications Carrier',
    },
  },
  {
    id: 'ph-303',
    targetType: 'qr_code',
    targetValue: 'Decoded QR: https://parking-fee-quickpay.net/meter?id=NYC-99',
    threatCategory: 'Deceptive URL',
    riskScore: 78,
    severity: 'warning',
    timestamp: '3 hours ago',
    extractedLinks: ['https://parking-fee-quickpay.net/meter?id=NYC-99'],
    recommendedAction: 'Do not submit credit card details on unverified physical QR overlays.',
    indicators: {
      punycodeDetected: false,
      ipInHostname: false,
      urgencyLanguage: false,
      impersonatedBrand: 'Municipal Parking',
    },
  },
];

// --- Module 05: Identity Theft Mock Indicators ---
export const mockIdentityTheftIndicators: IdentityTheftIndicator[] = [
  {
    id: 'idt-401',
    assetType: 'email',
    assetValue: 'alex.vance@example.com',
    exposureCount: 0,
    impersonationAlertsCount: 0,
    status: 'monitored',
    recommendedPlaybook: 'Maintain current security posture with strong unique credentials.',
  },
  {
    id: 'idt-402',
    assetType: 'email',
    assetValue: 'alex.personal.dev@gmail.com',
    exposureCount: 3,
    impersonationAlertsCount: 1,
    status: 'breached',
    lastBreachSource: 'Collection #1 Combolist Archive (2024)',
    lastBreachDate: '2024-08-12',
    recommendedPlaybook: 'Execute immediate password reset and rotate associated recovery tokens.',
  },
  {
    id: 'idt-403',
    assetType: 'phone_masked',
    assetValue: '+1 (555) •••-8291',
    exposureCount: 1,
    impersonationAlertsCount: 0,
    status: 'at_risk',
    lastBreachSource: 'Telecom Customer Aggregator Leak',
    lastBreachDate: '2025-02-19',
    recommendedPlaybook: 'Enable SIM port-out PIN protection with your wireless service provider.',
  },
  {
    id: 'idt-404',
    assetType: 'domain',
    assetValue: 'idguard.local',
    exposureCount: 0,
    impersonationAlertsCount: 0,
    status: 'monitored',
    recommendedPlaybook: 'DKIM and DMARC enforcement records aligned and actively monitored.',
  },
];

// --- Module 06: Payment Fraud Mock Transactions ---
export const mockPaymentTransactions: PaymentTransactionItem[] = [
  {
    id: 'tx-501',
    transactionReference: 'TXN-2026-90412',
    timestamp: '2026-11-02 18:04:12',
    amount: 1450.00,
    currency: 'USD',
    merchant: 'Overseas Digital Electronics Exchange',
    channel: 'card_not_present',
    fraudScore: 89,
    status: 'flagged',
    riskFlags: ['High Velocity', 'Foreign Currency Conversion', 'Card Not Present Spike'],
  },
  {
    id: 'tx-502',
    transactionReference: 'TXN-2026-90413',
    timestamp: '2026-11-02 18:05:40',
    amount: 1450.00,
    currency: 'USD',
    merchant: 'Overseas Digital Electronics Exchange',
    channel: 'card_not_present',
    fraudScore: 94,
    status: 'flagged',
    riskFlags: ['Rapid Duplicate Amount', 'Velocity Anomaly (< 90 seconds)'],
  },
  {
    id: 'tx-503',
    transactionReference: 'TXN-2026-89110',
    timestamp: '2026-11-02 12:30:15',
    amount: 42.50,
    currency: 'USD',
    merchant: 'Local Metro Transportation',
    channel: 'pos_terminal',
    fraudScore: 4,
    status: 'cleared',
    riskFlags: [],
  },
  {
    id: 'tx-504',
    transactionReference: 'TXN-2026-88401',
    timestamp: '2026-11-01 20:15:22',
    amount: 185.20,
    currency: 'USD',
    merchant: 'Organic Food Market #4',
    channel: 'pos_terminal',
    fraudScore: 12,
    status: 'cleared',
    riskFlags: [],
  },
];

// --- Module 07: Account Security Mock Sessions ---
export const mockAccountSessions: UserSessionRecord[] = [
  {
    id: 'ses-601',
    deviceType: 'desktop',
    browser: 'Chrome 131.0',
    os: 'Windows 11 Enterprise',
    ipAddress: '192.168.1.140 (Local Subnet)',
    location: 'New York, US',
    isCurrentSession: true,
    isSuspicious: false,
    startedAt: '2026-11-02 08:30 UTC',
    lastActiveAt: 'Active Now',
  },
  {
    id: 'ses-602',
    deviceType: 'mobile',
    browser: 'Mobile Safari 18.1',
    os: 'iOS 18.2',
    ipAddress: '72.229.28.18',
    location: 'New York, US',
    isCurrentSession: false,
    isSuspicious: false,
    startedAt: '2026-11-01 14:10 UTC',
    lastActiveAt: '3 hours ago',
  },
  {
    id: 'ses-603',
    deviceType: 'desktop',
    browser: 'Automated Python/Requests',
    os: 'Linux Ubuntu',
    ipAddress: '185.220.101.5 (Tor Exit Relay)',
    location: 'Frankfurt, DE',
    isCurrentSession: false,
    isSuspicious: true,
    startedAt: '2026-11-02 03:14 UTC',
    lastActiveAt: 'Terminated by Guardrail',
  },
];

// --- Module 08: Privacy Protection Mock Checklist ---
export const mockPrivacyChecklist: PrivacyChecklistItem[] = [
  {
    id: 'prv-701',
    category: 'data_broker',
    title: 'Public Record Data Broker Listing',
    severity: 'warning',
    isResolved: false,
    description: 'Personal address and phone number indexed on people-search aggregator site.',
    remediationSteps: 'Submit automated opt-out removal request under CCPA/GDPR compliance.',
  },
  {
    id: 'prv-702',
    category: 'browser_telemetry',
    title: 'Cross-Site Third-Party Tracking Cookies Active',
    severity: 'info',
    isResolved: true,
    description: '38 tracking entities detected during ordinary browsing sessions.',
    remediationSteps: 'Global Privacy Control (GPC) signal enabled; partitioned cookies enforced.',
  },
  {
    id: 'prv-703',
    category: 'app_permission',
    title: 'Overprivileged Mobile App Contacts Access',
    severity: 'warning',
    isResolved: false,
    description: 'Third-party utility app retains permanent background address-book permission.',
    remediationSteps: 'Revoke contacts permission in device OS application settings.',
  },
];

// --- Module 09: AI-Based Risk Assessment Mock Profile ---
export const mockCompositeRiskProfile: CompositeRiskProfile = {
  overallScore: 38, // 0-100 (Safe <= 30, Warning 31-70, Critical >= 71)
  classification: 'medium',
  confidenceBounds: {
    lower: 32,
    upper: 44,
  },
  domainBreakdown: [
    {
      moduleName: 'Document Verification',
      score: 15,
      weight: 0.15,
      contribution: 2.25,
      severity: 'safe',
      primaryRiskFactor: 'Legitimate passport verified; minor resample check on secondary ID.',
    },
    {
      moduleName: 'Face Verification',
      score: 10,
      weight: 0.15,
      contribution: 1.5,
      severity: 'safe',
      primaryRiskFactor: 'Valid biometric alignment with high liveness confidence.',
    },
    {
      moduleName: 'Deepfake Detection',
      score: 25,
      weight: 0.10,
      contribution: 2.5,
      severity: 'safe',
      primaryRiskFactor: 'Media review flags simulated speech sample in quarantine.',
    },
    {
      moduleName: 'Phishing Detection',
      score: 75,
      weight: 0.20,
      contribution: 15.0,
      severity: 'critical',
      primaryRiskFactor: 'Active incoming SMS smishing payload targeting financial credential.',
    },
    {
      moduleName: 'Identity Theft',
      score: 55,
      weight: 0.15,
      contribution: 8.25,
      severity: 'warning',
      primaryRiskFactor: 'Personal email referenced in historical breach archives.',
    },
    {
      moduleName: 'Payment Fraud',
      score: 45,
      weight: 0.10,
      contribution: 4.5,
      severity: 'warning',
      primaryRiskFactor: 'Two flagged rapid duplicate overseas transactions.',
    },
    {
      moduleName: 'Account Security',
      score: 30,
      weight: 0.10,
      contribution: 3.0,
      severity: 'safe',
      primaryRiskFactor: 'Suspicious Tor access terminated; primary sessions protected by MFA.',
    },
    {
      moduleName: 'Privacy Exposure',
      score: 20,
      weight: 0.05,
      contribution: 1.0,
      severity: 'safe',
      primaryRiskFactor: 'Opt-out requests pending with commercial data aggregators.',
    },
  ],
  keyRiskFactors: [
    {
      factor: 'Active Deceptive Communication Vector',
      impact: 'critical',
      recommendation: 'Filter incoming SMS vectors and reinforce corporate email spam heuristics.',
    },
    {
      factor: 'Historical Credential Exposure in Combo List',
      impact: 'high',
      recommendation: 'Rotate shared passwords on secondary accounts and enforce hardware MFA.',
    },
    {
      factor: 'Rapid Payment Transaction Velocity',
      impact: 'medium',
      recommendation: 'Verify flagged transactions with issuing institution and place merchant hold.',
    },
  ],
  generatedAt: '2026-11-02 19:40 UTC',
};

// --- Module 10: Real-Time Threat Alerts Mock Items ---
export const mockThreatAlertsList: ThreatAlert[] = [
  {
    id: 'alt-001',
    title: 'Deceptive Lookalike Domain Detected',
    summary: 'Brand typo-squat registered: "1dguard-security.co" matching corporate typography.',
    severity: 'critical',
    moduleSource: 'Phishing Detection',
    timestamp: '25 mins ago',
    isRead: false,
    incidentRef: 'INC-2026-001',
    recommendedAction: 'Issue registrar takedown notice and add domain to mail blocklist.',
  },
  {
    id: 'alt-002',
    title: 'High-Velocity Card-Not-Present Transactions',
    summary: 'Two consecutive $1,450.00 charges within 88 seconds from overseas terminal.',
    severity: 'critical',
    moduleSource: 'Payment Fraud',
    timestamp: '1 hour ago',
    isRead: false,
    incidentRef: 'INC-2026-002',
    recommendedAction: 'Review transaction ledger and challenge cardholder for authorization.',
  },
  {
    id: 'alt-003',
    title: 'Suspicious Tor Exit Relay Authentication Attempt',
    summary: 'Automated script attempted HTTP session handshake from Frankfurt, DE.',
    severity: 'warning',
    moduleSource: 'Account Security',
    timestamp: '4 hours ago',
    isRead: true,
    recommendedAction: 'Session automatically severed; IP added to ephemeral ban table.',
  },
  {
    id: 'alt-004',
    title: 'DKIM and DMARC Verification Complete',
    summary: 'Corporate mail server cryptographic signatures passed with 100% policy alignment.',
    severity: 'safe',
    moduleSource: 'Identity Theft',
    timestamp: '1 day ago',
    isRead: true,
    recommendedAction: 'No action required. Records are operating at maximum alignment.',
  },
];

// --- Module 11: Evidence & Reports Mock Incidents ---
export const mockIncidentRecords: IncidentRecord[] = [
  {
    id: 'inc-rec-001',
    incidentNumber: 'INC-2026-001',
    title: 'Targeted Smishing and Typosquat Domain Campaign',
    status: 'investigating',
    severity: 'critical',
    evidenceItemsCount: 5,
    leadAnalyst: 'Alex Vance',
    createdAt: '2026-11-02 14:15 UTC',
    sha256Hash: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
    timeline: [
      { timestamp: '14:15 UTC', event: 'Initial inbound SMS detected via gateway webhook' },
      { timestamp: '14:18 UTC', event: 'AI scanner classified payload as Deceptive URL (Risk: 95/100)' },
      { timestamp: '14:22 UTC', event: 'Registrar WHOIS queried: Domain registered 12 hours prior' },
      { timestamp: '14:35 UTC', event: 'Forensic evidence snapshot and raw headers hashed to SHA-256' },
      { timestamp: '14:50 UTC', event: 'Automated blocklist rule pushed to DNS resolvers' },
    ],
  },
  {
    id: 'inc-rec-002',
    incidentNumber: 'INC-2026-002',
    title: 'Card-Not-Present Velocity Anomaly',
    status: 'open',
    severity: 'critical',
    evidenceItemsCount: 3,
    leadAnalyst: 'Alex Vance',
    createdAt: '2026-11-02 18:10 UTC',
    sha256Hash: 'a591a6d40bf420404a011733cfb7b190d62c65bf0bcda32b57b277d9ad9f146e',
    timeline: [
      { timestamp: '18:04 UTC', event: 'First overseas charge ($1,450.00) triggered velocity warning' },
      { timestamp: '18:05 UTC', event: 'Second duplicate charge triggered critical fraud rule' },
      { timestamp: '18:10 UTC', event: 'Card temporarily frozen pending cardholder verification' },
    ],
  },
];

// --- Module 13: Family Protection Mock Profiles ---
export const mockFamilyMembers: FamilyMemberProfile[] = [
  {
    id: 'fam-01',
    name: 'Alex Vance',
    relationship: 'Self',
    avatarInitials: 'AV',
    permissionTier: 'Administrator',
    healthScore: 88,
    activeAlertsCount: 1,
    lastAuditDate: 'Today',
    consentGranted: true,
  },
  {
    id: 'fam-02',
    name: 'Morgan Vance',
    relationship: 'Spouse',
    avatarInitials: 'MV',
    permissionTier: 'Monitored Account',
    healthScore: 92,
    activeAlertsCount: 0,
    lastAuditDate: 'Yesterday',
    consentGranted: true,
  },
  {
    id: 'fam-03',
    name: 'Leo Vance',
    relationship: 'Teen',
    avatarInitials: 'LV',
    permissionTier: 'Protected Child',
    healthScore: 74,
    activeAlertsCount: 2,
    lastAuditDate: '3 days ago',
    consentGranted: true,
  },
  {
    id: 'fam-04',
    name: 'Eleanor Vance',
    relationship: 'Elderly Parent',
    avatarInitials: 'EV',
    permissionTier: 'Senior Shield',
    healthScore: 68,
    activeAlertsCount: 3,
    lastAuditDate: 'Today',
    consentGranted: true,
  },
];

// --- Module 12: Threat Activity Data (14-Day Timeline) ---
export const mockDetailedThreatTimeline = [
  { date: 'Oct 20', scanned: 120, threats: 4, verified: 18 },
  { date: 'Oct 21', scanned: 145, threats: 6, verified: 22 },
  { date: 'Oct 22', scanned: 160, threats: 9, verified: 26 },
  { date: 'Oct 23', scanned: 110, threats: 3, verified: 15 },
  { date: 'Oct 24', scanned: 180, threats: 12, verified: 34 },
  { date: 'Oct 25', scanned: 195, threats: 14, verified: 38 },
  { date: 'Oct 26', scanned: 165, threats: 8, verified: 28 },
  { date: 'Oct 27', scanned: 140, threats: 5, verified: 20 },
  { date: 'Oct 28', scanned: 175, threats: 11, verified: 30 },
  { date: 'Oct 29', scanned: 210, threats: 16, verified: 42 },
  { date: 'Oct 30', scanned: 190, threats: 10, verified: 36 },
  { date: 'Oct 31', scanned: 155, threats: 7, verified: 25 },
  { date: 'Nov 01', scanned: 225, threats: 18, verified: 45 },
  { date: 'Nov 02', scanned: 205, threats: 13, verified: 40 },
];


import { ScanSimulationResult } from '../types';

export const sampleSimulationDatabase: Record<string, ScanSimulationResult> = {
  phishing_sms: {
    id: 'sim-1',
    inputType: 'message',
    inputSnippet: 'URGENT: Your mobile carrier will suspend your SIM card within 2 hours. Tap to verify: https://sim-reauth.info/verify',
    classification: 'Phishing / Urgent Deception',
    riskScore: 92,
    confidence: 96,
    severity: 'critical',
    timestamp: 'Just now',
    explanationFactors: [
      {
        factor: 'High Urgency Inducement',
        impact: 'critical',
        description: 'Contains artificial psychological deadline triggers ("within 2 hours", "suspend your SIM card").',
      },
      {
        factor: 'Suspicious TLD & Hostname',
        impact: 'critical',
        description: 'Unusual ".info" registry with deceptive hyphenation mimicking carrier authentication.',
      },
      {
        factor: 'Unverified Communication Vector',
        impact: 'high',
        description: 'Message requests credential re-entry without established session context.',
      },
    ],
  },
  legitimate_message: {
    id: 'sim-2',
    inputType: 'message',
    inputSnippet: 'Your single-use identity verification code is 894021. This code expires in 10 minutes.',
    classification: 'Benign Communication',
    riskScore: 4,
    confidence: 98,
    severity: 'safe',
    timestamp: 'Just now',
    explanationFactors: [
      {
        factor: 'No Credential Requests',
        impact: 'low',
        description: 'Does not solicit banking PINs, account passwords, or personal identity documents.',
      },
      {
        factor: 'No Deceptive Hyperlinks',
        impact: 'low',
        description: 'Free of spoofed redirection links, direct IP addresses, or Punycode hostnames.',
      },
    ],
  },
};

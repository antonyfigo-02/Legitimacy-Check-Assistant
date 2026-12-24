# IDGuard Phased Engineering Roadmap
## 13-Module AI-Powered Digital Identity Verification & Protection Platform

---

## 1. Roadmap Overview & Strategic Alignment

The IDGuard platform is developed through structured, verifiable engineering milestones. In accordance with the **Official Product Scope Update**, the roadmap encompasses all **13 mandatory modules** organized across the core five-stage cybersecurity lifecycle:
$$\text{PREVENT} \longrightarrow \text{DETECT} \longrightarrow \text{ALERT} \longrightarrow \text{PROTECT} \longrightarrow \text{RECOVER}$$

```
+----------------------------------------------------------------------------------------------------+
|                                    COMPLETED FOUNDATION MILESTONES                                 |
+----------------------------------------------------------------------------------------------------+
  [M01: Scaffolding & Health] ──────> [M02: Design System & Dashboard] ──────> [M03: 13-Module Scope & UI]
                                                                                       │
+--------------------------------------------------------------------------------------+-------------+
|                                      UPCOMING SUBSYSTEM MILESTONES                   │
+--------------------------------------------------------------------------------------+-------------+
                                                                                       ▼
  [M04: Auth & Sessions (M07)] ───────> [M05: Identity Exposure (M05)] ────> [M06: Phishing Scanner (M04)]
               │
               ▼
  [M07: Document OCR (M01)] ─────────> [M08: Biometrics (M02)] ─────────> [M09: Deepfake Detector (M03)]
               │
               ▼
  [M10: Payment Fraud (M06)] ────────> [M11: Privacy Broker (M08)] ─────> [M12: Unified XAI Engine (M09)]
               │
               ▼
  [M13: Alerts & Cases (M10, M11)] ──> [M14: Family Network (M13)] ──────> [M15: Security Hardening & Eval]
```

---

## 2. Completed Milestones

### Milestone 01: Foundation, Architecture & Health Baseline (Status: Complete)
- [x] Environment validation: Python 3.13, Node 24, npm 11, MySQL 8.
- [x] Scaffold React 18 TypeScript frontend with Vite 6.
- [x] Scaffold Flask 3.1 modular backend with Application Factory pattern (`backend/app/__init__.py`).
- [x] Author MySQL 8 schema specification (`database/schema.sql`).
- [x] Configure Vite development proxy (`/api` $\rightarrow$ `http://127.0.0.1:5000`).
- [x] Author `GET /api/health` endpoint returning operational status across all 5 workflow stages.
- [x] Implement pytest health check and error handler tests (`backend/tests/`).
- [x] Author initial architecture documentation and engineering roadmap.

### Milestone 02: Design System & User Dashboard (Status: Complete)
- [x] Establish reusable design system (Buttons, Cards, Badges, Tables, Inputs, Modals, Risk Indicators, Chart Containers).
- [x] Light enterprise aesthetic: Navy `#142B49`, Primary Blue `#175CD3`, Background `#F3F6FB`, Status colors.
- [x] Responsive sidebar navigation structure with workflow groupings.
- [x] Executive cybersecurity dashboard featuring Recharts activity visualization, key metrics, and risk triage.
- [x] Interactive Quick Threat Analysis Simulator modal with Explainable AI attribution factor breakdowns.
- [x] Dedicated System Status diagnostics page preserving live API health checks and latency meters.

### Milestone 03: 13-Module Comprehensive Product Scope Expansion & UI (Status: Complete)
- [x] Implement complete frontend views for all 13 mandatory modules:
  - `DocumentVerificationView.tsx` (Module 01: OCR extraction, tamper risk score, consistency checks).
  - `FaceVerificationView.tsx` (Module 02: Document vs. selfie comparison, affirmative consent, 68 nodal points).
  - `DeepfakeDetectionView.tsx` (Module 03: Media preview, GAN manipulation index, spectral artifacts).
  - `PhishingDetectionView.tsx` (Module 04: URL, SMS, QR scanner, sanitized links, zero auto-open).
  - `IdentityTheftView.tsx` (Module 05: Monitored assets, breach archives, impersonation flags).
  - `PaymentFraudView.tsx` (Module 06: Transaction stream, velocity alerts, zero banking credentials policy).
  - `AccountSecurityView.tsx` (Module 07: Active sessions, browser/OS fingerprinting, session revocation).
  - `PrivacyProtectionView.tsx` (Module 08: Data broker removal tracking, interactive checklist).
  - `RiskAssessmentView.tsx` (Module 09: Unified 0–100 risk score, 8-domain weighted matrix, XAI weights).
  - `ThreatAlertsView.tsx` (Module 10: Notification center, severity filters, read/unread toggles).
  - `IncidentManagementView.tsx` (Module 11 Part A: Case dossiers, SHA-256 chain-of-custody digest).
  - `EvidenceReportsView.tsx` (Module 11 Part B: Real client-side downloads for TXT, JSON IOCs, CSV ledger).
  - `DashboardView.tsx` (Module 12: Date filters `7d/14d/30d/90d`, Recharts timeline, 13-module status matrix).
  - `FamilyProtectionView.tsx` (Module 13: Family member grid, Add Member modal, transparent consent).
  - `AccountSettingsView.tsx` (User profile editing, FIDO2 MFA verification status).
  - `SystemStatusView.tsx` (Preserved live API health check, roundtrip latency meter, raw JSON inspection).
- [x] Expand MySQL 8 schema specification (`database/schema.sql`) to 15 normalized tables supporting all 13 modules.
- [x] Author Product Requirements Traceability Matrix linking all features across UI, backend, database, and tests.
- [x] Enforce safety and ethical boundaries: explicit biometric consent, sanitized non-executable URLs, zero raw credential collection, and clear synthetic demo notices.

---

## 3. Phased Future Milestones (Backend & Model Integrations)

### Milestone 04: Database Integration & First Functional AI Module (Status: Complete)
- [x] Local MySQL 8 database deployment (`idguard_db` and `idguard_test_db`) with 17 normalized InnoDB tables.
- [x] PyMySQL safe request-scoped connection lifecycle management with configuration validation.
- [x] Module 04 Phishing Detection explainable rule engine (Punycode, direct IP, brand spoofing, open redirects, urgency patterns).
- [x] Privacy-preserving storage: URL defanging (`hxxp://...[.]...`), PII redaction, SHA-256 target deduplication hashing.
- [x] Frontend Phishing Detection console connected to live REST endpoints (`/api/v1/phishing/scan`, `/api/v1/phishing/history`).
- [x] 24 unit and integration tests passing.

### Milestone 05: Secure Authentication & Account Management (Status: Complete)
- [x] User registration with Argon2id password hashing (`time_cost=2`, `memory_cost=64MB`) and complexity enforcement.
- [x] Secure login with generic authentication failure messages and brute-force rate limiting (15-min lockout after 5 failed attempts).
- [x] Opaque cryptographically random session tokens stored as SHA-256 hashes in MySQL `user_sessions`.
- [x] Secure `HttpOnly` and `SameSite=Lax` session cookies with zero token storage in `localStorage`.
- [x] Double-submit session-bound CSRF protection with `X-CSRF-Token` validation on state-changing requests.
- [x] Account profile updates, Argon2id password changes, and security activity history in `audit_logs`.
- [x] Active session tracking, individual session revocation, and terminate-all-other-sessions.
- [x] Phishing scan ownership derivation from verified sessions with strict cross-user data isolation.
- [x] Frontend Login, Registration, and Account Settings management views connected to live REST endpoints.
- [x] Comprehensive security test suite with 39 passing Pytest tests.

### Milestone 05.1: Authentication Security Acceptance & Audit (Status: Complete)
- [x] Cross-user session revocation prevention verified (User A cannot delete User B's sessions; returns 404).
- [x] Revoke-all session behaviour verified (terminates all other active sessions while preserving current).
- [x] Password change session invalidation (changing password immediately invalidates all other active sessions).
- [x] Backend RBAC enforcement verified via `@roles_required` and `@admin_required` decorators (`/api/v1/auth/admin/system-overview`).
- [x] Double-submit CSRF protection verified on every authenticated state-changing endpoint (including `/logout` and `/phishing/scan`).
- [x] Login rate limiting counter reset on successful login verified.
- [x] Session expiration verified (expired session tokens return 401 Unauthorized).
- [x] Audit logging verified for registration, login success, lockout, and password change events.
- [x] Cookie security attributes verified (`HttpOnly`, `SameSite=Lax`, `Path=/`).
- [x] Phishing history and dossier ownership isolation verified with 403 Forbidden on cross-user access attempts.
- [x] 10 new security acceptance tests added (bringing total to 49 passing tests).

### Milestone 06: Document Verification & Tamper Analysis Engine — Module 01 (Status: Complete)
- [x] Secure file upload validation with 10 MB limit and binary magic byte verification (`%PDF-`, PNG, JPEG).
- [x] Multi-profile document processing architecture: Identity, Educational, Supporting Proofs.
- [x] Digital PDF stream parsing and metadata extraction via `pypdf`.
- [x] Image forensics via Pillow: resolution checking, contrast/brightness analysis, EXIF/PNG metadata inspection for photo manipulation software (Photoshop, GIMP, Canva, Figma).
- [x] Contextual field extraction: names, document numbers, dates of birth, issue/expiry dates, institutions, degrees, account holders.
- [x] Chronological and logical cross-consistency verification matrix (e.g. issue < expiry, holder age plausibility, document validity).
- [x] Explanatory scoring: composite risk score (0–100), OCR quality score (0–100), confidence bounds, and tamper artifact index.
- [x] Fallback to `INCONCLUSIVE` status when optical character recognition is unavailable or evidence is insufficient.
- [x] Legal disclaimer enforcement: clear notice that algorithmic verification is not an official government certificate.
- [x] Downloadable forensic analysis dossier with immutable SHA-256 integrity checksum.
- [x] MySQL schema hardening migration (`002_document_verification_hardening.sql`) applied to `idguard_db` and `idguard_test_db`.
- [x] Non-public, isolated storage with UUID filenames (`backend/storage/documents/`).
- [x] Authenticated REST API blueprint (`/api/v1/documents/*`) with strict ownership checks.
- [x] Frontend `DocumentVerificationView.tsx` updated with drag-and-drop, preview, live upload/analysis progress, extracted fields grid, consistency matrix, tamper indicators, and historical dossier navigation.
- [x] 12 unit and integration tests passing (`backend/tests/test_documents.py`). Total project tests: 61/61 passing.

### Milestone 06.1: Complete Real OCR Integration — Module 01 (Status: Complete)
- [x] Inspect existing `document_service.py` and implement genuine OCR architecture.
- [x] Check availability of Tesseract OCR via `check_tesseract_availability()` and environment variable resolution (`TESSERACT_CMD`, default `C:\Program Files\Tesseract-OCR\tesseract.exe`).
- [x] Support genuine optical character recognition on JPG, JPEG, and PNG images via `pytesseract` with Pillow preprocessing (grayscale + `ImageOps.autocontrast`).
- [x] Implement word-level recognition confidence (`ocr_confidence`) calculated across non-empty tokens via `pytesseract.image_to_data()`.
- [x] Support scanned PDF pages using self-contained `pypdfium2` rendering (2.0x scale) with fallback to Tesseract OCR when native text < 50 characters.
- [x] Retain native PDF text extraction (`pypdf`) as the Priority 1 fast path.
- [x] Strict metric decoupling: display text recognition confidence (`ocr_confidence`) separately from document authenticity risk score (`risk_score`).
- [x] Mark unreadable or textless documents as `INCONCLUSIVE` rather than pretending OCR succeeded.
- [x] Strict safety & resource guardrails: enforce 5-page ceiling (`MAX_DOCUMENT_PAGES`), image dimensions (150px to 8000px), and 30-second processing time limit.
- [x] Correct cryptographic nomenclature: SHA-256 hashes accurately labeled as "cryptographic integrity checksum / digest" rather than digital signatures.
- [x] Carefully distinguish suspicious metadata (e.g., Photoshop/GIMP post-processing tags) from confirmed forgeries.
- [x] Diagnostic API endpoint: `GET /api/v1/documents/ocr-status` returning engine status, path, version, and exact Windows installation instructions.
- [x] Frontend UI updated with real-time OCR engine status badge, Windows installation guide modal, and decoupled confidence vs risk metrics.
- [x] 17 document verification tests passing, covering synthetic PDFs, scanned PDFs, mocked Tesseract OCR, dimension guards, page limits, metadata distinctions, and report checksums.
- [x] Total project test suite: 66/66 tests passing across all modules.

### Milestone 06.2: Real OCR End-to-End Acceptance — Module 01 (Status: Complete)
- [x] Verify operational installation of Tesseract OCR v5.5.3 on host system (`C:\Program Files\Tesseract-OCR\tesseract.exe`).
- [x] Execute Test 1 (Image OCR): synthetic identity card processed via real Tesseract; verified 89.66% word confidence and accurate parsing of Name (Alex Morgan), Document Number (TEST123456), DOB (1998-05-15), Issue Date (2024-01-10), and Expiry Date (2034-01-10).
- [x] Execute Test 2 (Scanned PDF OCR): rasterized flat PDF (0 embedded text characters) rendered at 2.0x scale via `pypdfium2` and OCR'd with 94.54% word confidence.
- [x] Execute Test 3 (Native PDF): text-based digital PDF processed directly via native stream (`ocr_engine: native_pdf_stream`) with 96.67 quality score without unnecessary OCR invocation.
- [x] Execute Test 4 (Low Quality Document): blurred synthetic document evaluated with 0.0% OCR word confidence; verified that low optical quality is marked `INCONCLUSIVE` and does NOT claim fraud or altered status.
- [x] Execute Test 5 (Database Persistence): verified MySQL persistence in `document_verifications` with correct user association (`user_id`), engine tagging, confidence, and extracted fields.
- [x] Execute Test 6 (Security & Isolation): verified upload restrictions (0-byte, disguised binaries, sub-150px dimensions), cross-user dossier protection (403/404), and historical scan isolation.
- [x] Update OCR status interface: instructions are suppressed when OCR is active (`instructions: null`).
- [x] 6 permanent end-to-end acceptance tests added in `backend/tests/test_real_ocr_acceptance.py`.
- [x] Total project test suite: 72/72 tests passing across all modules.

### Milestone 07: Biometric Face Verification Engine — Module 02 (Status: Complete)
- [x] Inspect existing project and author 1:1 facial biometric verification engine (comparing credential portrait vs. consenting selfie).
- [x] Integrate verified OpenCV Zoo ONNX model weights (`face_detection_yunet_2023mar.onnx` and `face_recognition_sface_2021dec.onnx`) with SHA-256 integrity verification.
- [x] Implement secure image input pipeline supporting JPG, JPEG, and PNG up to 10 MB with binary magic bytes validation.
- [x] Enforce image dimension boundaries ($100\times 100$ minimum to $5000\times 5000$ maximum).
- [x] Implement optical quality assessment: Laplacian blur variance ($< 50$ marked blurry), mean illumination ($40$ to $220$ adequate), and contrast standard deviation ($\ge 25$ adequate).
- [x] Enforce strict face count constraints: exactly 1 human face required per image; multiple or zero faces marked `inconclusive`.
- [x] Calibrate SFace cosine similarity threshold ($0.363$, FAR $< 0.1\%$) and uncertain margin ($0.05$):
  - $\ge 0.363$: `match_candidate` (verdict: `match`)
  - $< 0.313$: `no_match` (verdict: `mismatch`)
  - $[0.313, 0.363)$: `inconclusive`
- [x] Metric transparency: clearly explain that cosine similarity is metric proximity on a unit hypersphere, not a mathematical probability of identity; disclaim official government certification.
- [x] Liveness transparency: 2D still photo comparison labeled `not_verified_still_image` ($0.0$ score) with clear advisory explaining that presentation attacks (PAD) cannot be evaluated from still images.
- [x] Mandatory biometric consent enforcement: explicit opt-in checkbox (`has_consent=true`) with audit reference, timestamp, and purpose.
- [x] Ephemeral processing guarantee: zero permanent retention of raw facial images or 128-d embeddings in MySQL or server logs.
- [x] Apply MySQL migration `002_document_verification_hardening.sql` and `003_face_verification_hardening.sql` to `idguard_db` and `idguard_test_db`.
- [x] Implement Right to Erasure: `DELETE /api/v1/face/<id>` soft-deletes verification record, removing it from active lookups.
- [x] Implement cross-user isolation and RBAC: users cannot read or delete foreign biometric dossiers (403 Forbidden).
- [x] Diagnostic API endpoint: `GET /api/v1/face/model-status` reporting model provenance, SHA-256 verification, and CPU DNN framework.
- [x] Upgrade frontend `FaceVerificationView.tsx` with dual upload dropzones, image previews, scanning animation, calibrated threshold meter, liveness advisory, and history dossier table.
- [x] 16 unit and integration tests passing (`backend/tests/test_face_verification.py`). Total project tests: 87/87 passing.

### Milestone 08: AI Deepfake Detection Engine — Module 03 (Status: Complete)
- [x] Investigate and select pretrained deep learning model compatible with Python 3.13, CPU and optional NVIDIA GPU acceleration via ONNX Runtime. Selected: **ViT-Base Patch16-224 Deepfake Classifier v2 Quantized** (`deepfake_detector_vit_v2_quantized.onnx`, 87,333,629 bytes, SHA-256 `3519c22b9695f99ddc00821228eeac91239065a90bfbdb4917858b3ec1dcfc42`, Apache-2.0 license).
- [x] Implement secure media input validation: support JPG, JPEG, PNG, WebP (up to 10 MB) and MP4 video clips (up to 50 MB, duration $\le$60s). Validate binary magic bytes and dimension limits ($100\times 100$ minimum).
- [x] Multi-tier forensic inspection pipeline:
  - Vision Transformer (ViT-Base) deep learning classifier computing $P(\text{deepfake})$ and $P(\text{realism})$.
  - 2D Fast Fourier Transform (FFT) spectral frequency analysis computing high-frequency energy ratio and GAN periodic grid anomalies.
  - Error Level Analysis (ELA at quality 90) detecting JPEG resave compression discrepancies.
  - Facial boundary texture gradient variance ratio detecting blending seam discontinuities.
  - EXIF and PNG chunk metadata auditing distinguishing AI generation tags from general photo editor post-processing tags.
- [x] Video clip forensic pipeline:
  - OpenCV `cv2.VideoCapture` random-access frame seeking.
  - Enforce 60-second video duration ceiling and bounded frame extraction (up to 25 evenly spaced frames).
  - Single-frame ViT + FFT + ELA inference across sampled frames.
  - Frame-by-frame temporal timeline generation with chronological timestamps, frame indices, and suspicion ratings.
  - Statistical aggregation computing mean score, 75th percentile score ($p_{75}$), maximum frame score, and temporal variance ($\sigma$).
- [x] Metric transparency & decoupling:
  - Manipulation index ($0$ to $100$) calibrated against heuristic thresholds: Low Suspicion ($< 0.40$), Medium Suspicion ($[0.40, 0.70)$), High Suspicion ($\ge 0.70$), and Inconclusive.
  - Explicitly disclaim absolute real-world truth; scores represent empirical heuristic suspicion.
  - Distinguish photo editor software (Photoshop, Canva) from confirmed deepfake proof.
- [x] MySQL schema hardening migration (`004_deepfake_detection_hardening.sql`) applied to `idguard_db` and `idguard_test_db`.
- [x] Ephemeral video storage and automatic cleanup: temporary video clips in `backend/storage/deepfake_temp` unlinked immediately post-analysis.
- [x] Authenticated REST API blueprint (`/api/v1/deepfake/*`) with strict session verification, CSRF defense, and user ownership isolation.
- [x] Diagnostic API endpoint: `GET /api/v1/deepfake/model-status` reporting model provenance, SHA-256 digest verification, ONNX execution provider, calibrated thresholds, and resource guards.
- [x] Downloadable signed forensic evidence report (`GET /api/v1/deepfake/<id>/report`) featuring cryptographic SHA-256 digest and legal disclaimer.
- [x] Right to Erasure: `DELETE /api/v1/deepfake/<id>` soft-deleting analysis records (`deleted_at`).
- [x] Upgrade frontend `DeepfakeDetectionView.tsx` with dual-mode tabs (Image vs Video), interactive dropzones, video player and image preview, calibrated manipulation index meter, 4-quadrant forensic observation cards, EXIF metadata tag display, horizontal video frame timeline, and historical investigation archive.
- [x] 15 unit and integration tests passing (`backend/tests/test_deepfake.py`). Total project tests: 102/102 passing.

### Milestone 08.1: Deepfake Model Validation & Technical Accuracy Audit (Status: Complete)
- [x] **Model Provenance Verification**:
  - Inspected exact upstream model cards and commit history: original checkpoint `prithivMLmods/Deep-Fake-Detector-v2-Model` (commit `3a99ae2`, Feb 2025) fine-tuned from `google/vit-base-patch16-224-in21k`; ONNX quantization `onnx-community/Deep-Fake-Detector-v2-Model-ONNX` (commit `4ea3d66`).
  - Verified local file SHA-256 (`3519c22b9695f99ddc00821228eeac91239065a90bfbdb4917858b3ec1dcfc42`), 87,333,629 bytes, Apache-2.0 license.
  - Removed unsupported claims of FaceForensics++ or Celeb-DF training; documented upstream statement of curated real faces and AI-generated images.
- [x] **Image Detection Claims & Analytical Decoupling**:
  - Explicitly identified model as a 2D spatial Vision Transformer image classifier.
  - Decoupled 4 analytical layers in code, API, and reports:
    1. Raw model output (logits and uncalibrated softmax confidence).
    2. Forensic heuristic findings (FFT, ELA, boundary gradients, metadata).
    3. Composite suspicion index (weighted screening index).
    4. Provisional review classification (`low_suspicion`, `medium_suspicion`, `high_suspicion`, `inconclusive`).
  - Stated explicitly that softmax scores are not calibrated real-world probabilities.
- [x] **Video Detection Claims & Scope**:
  - Labeled video screening pipeline as **"Frame-Sampled Video Screening"**.
  - Explicitly disclaimed dedicated spatio-temporal deepfake detection (no 3D CNNs, RNN/LSTM temporal memory, or optical flow).
  - Documented limitations: discrete frame extraction cannot model blinking cadence, natural eye saccades, or audio-visual lip synchronization.
- [x] **Provisional Screening Thresholds**:
  - Re-labeled operational thresholds ($0.40$ Medium, $0.70$ High) as **"provisional screening thresholds"**.
  - Removed unevidenced claims of certified False Acceptance Rates (FAR) or third-party benchmark accuracy.
- [x] **Forensic Heuristic Limitation Transparency**:
  - Documented limitations of FFT spectral analysis (compression cutoffs, social media filters).
  - Documented limitations of Error Level Analysis (re-saving quality variations, natural contrast).
  - Documented limitations of Boundary Texture Analysis (shallow depth of field, portrait bokeh).
  - Documented limitations of Metadata Analysis (photo editor software indicates saving/cropping, not deepfake generation).
  - Confirmed heuristics are empirical observations, not independent proof of forgery.
- [x] **Reproducible Evaluation Framework**:
  - Created [`backend/app/services/deepfake_evaluation.py`](../backend/app/services/deepfake_evaluation.py).
  - Evaluated precision, recall, F1-score, False Positive Rate (FPR), False Negative Rate (FNR), and confusion matrix.
  - Maintained strict separation between tuning split (30%) and evaluation split (70%).
  - Evaluated compression impact (JPEG Q95, Q75, Q50) and resolution impact (256x256, 160x160, 112x112).
  - Documented dataset characteristics and class distribution without inventing artificial numbers.
- [x] **Evidence Report Nomenclature**:
  - Replaced inaccurate "cryptographically signed report" terminology with **"Forensic Report with SHA-256 Integrity Checksum"**.
  - Stated explicitly that SHA-256 is an immutable cryptographic digest for file integrity, not an asymmetric digital signature.
- [x] **Testing & UI Alignment**:
  - 6 new automated tests in [`backend/tests/test_deepfake_audit.py`](../backend/tests/test_deepfake_audit.py).
  - Total project test suite: **108/108 passing automated tests (100% pass rate)**.
  - Frontend production build clean with 0 TypeScript errors.

### Milestone 09: Identity Theft Detection & Exposure Monitoring — Module 05 (Status: Complete)
- [x] **Identity Profile Management**:
  - Supported asset types: Email addresses, authorized organizational domains (FQDN), and masked phone numbers.
  - Enforced explicit user consent checkbox (`consent=true`) prior to profile creation.
  - Privacy-preserving display masks (e.g. `a***n@example.com`, `+1 (***) ***-5678`) and HMAC-SHA256 deterministic fingerprinting (`identity_fingerprint`) without exposing unmasked identities in shared indices.
- [x] **Ownership Verification & Reconnaissance Safeguard**:
  - Multi-tier verification workflow: issued 6-digit numeric verification tokens for email/phone and DNS TXT challenge records (`idguard-verification=...`) for organizational domains.
  - Strictly prohibited scanning unverified identities (HTTP 403 Forbidden), eliminating unauthorized third-party reconnaissance attacks.
- [x] **Breach Intelligence Provider Architecture**:
  - Modular adapter pattern via `BreachProviderInterface`.
  - Production adapter: `HaveIBeenPwnedAdapter` targeting HIBP v3 API with custom User-Agent, safe 429 rate limit backoff, and zero-secret logging.
  - Demonstration adapter: `SyntheticDemonstrationProvider` returning deterministic, explainable synthetic breach scenarios (`source_type = 'synthetic_demo'`, `is_synthetic = True`).
  - Transparent provenance indicator surfacing exact data origin so users always know when synthetic data is in use.
- [x] **Zero Raw Secrets Policy**:
  - Strictly prohibited retrieval, persistence, or display of plaintext passwords, banking numbers, PINs, or OTPs.
  - Exposed entries strictly store and display categorized data classes (e.g. "Passwords (Argon2 Hashed)", "Email addresses", "Job titles").
- [x] **Explainable Identity Exposure Scoring Engine**:
  - Dynamic composite score ($0.00$ to $100.00$) synthesizing data class sensitivity weights, breach recency multipliers ($<1$ yr: $1.3\times$, $1-3$ yrs: $1.0\times$, $>3$ yrs: $0.7\times$), and active remediation status.
  - Categorized risk tiers: Low ($<30$), Medium ($[30, 60)$), High ($[60, 85)$), and Critical ($\ge 85$).
  - Explainable causal factor attribution explaining exact score drivers.
  - Actionable remediation checklist recommending password rotations, FIDO2/TOTP MFA, credit bureau alerts, and carrier port-out locks.
- [x] **Remediation & Incident Life Cycle**:
  - Interactive remediation status management (`unresolved`, `in_progress`, `resolved`, `ignored`).
  - Marking findings resolved triggers dynamic risk reduction (80% mitigation credit) with instant score recalculation.
- [x] **Impersonation Reporting System**:
  - Dedicated workflow for reporting suspicious impersonator handles, fake social accounts, and domain spoofing.
  - Persisted separately in `impersonation_reports` table from confirmed provider breaches.
- [x] **Threat Alert Dispatch & Deduplication**:
  - Confirmed exposures automatically register prioritized entries in `threat_alerts`.
  - Checksum/incident reference deduplication prevents duplicate alerts on re-scans.
- [x] **Right to Erasure & User Isolation**:
  - Soft-deletion of monitored identities cascades to associated breach records.
  - Strict authenticated user ownership enforcement (403/404 on cross-user access).
- [x] **Database Hardening Migration**:
  - Migration `005_identity_monitoring_hardening.sql` applied to `idguard_db` and `idguard_test_db`.
  - Updated `monitored_identities`, `identity_breach_records`, and created `impersonation_reports`.
- [x] **Testing & Frontend Verification**:
  - 15 new automated acceptance tests in [`backend/tests/test_identity_monitoring.py`](../backend/tests/test_identity_monitoring.py).
  - Total project test suite: **123/123 passing automated tests (100% pass rate)**.
  - Full frontend production build clean with 0 TypeScript errors.

---

## 3. Phased Future Milestones (Backend & Model Integrations)

### Milestone 10: Payment Fraud & Velocity Anomaly Detection — Module 06 (Status: Complete)
- [x] **Transaction Ingestion Architecture**:
  - Manual single transaction entry modal and CSV batch upload handling with a hard ceiling of 500 rows (`POST /api/v1/payments/analyze`, `POST /api/v1/payments/analyze-batch`).
  - Strict privacy boundary: zero collection or persistence of real credit card numbers, CVVs, PINs, or online banking passwords. Exclusively handles synthetic instrument references.
- [x] **10-Indicator Explainable Fraud Detection Engine**:
  1. Unusual Transaction Amount (Micro-testing $\le \$1.00$, baseline Z-score $> 3\sigma$, or extreme threshold $\ge \$5,000$).
  2. Transaction Velocity Spikes ($\ge 3$ transactions within a rolling 10-minute window).
  3. Repeated Transaction Patterns (Identical amount and merchant in tight succession).
  4. Merchant Category Risk (High-risk: wire transfer, cryptocurrency, gambling, gift cards, luxury jewelry; Moderate-risk: electronics, digital downloads, gaming).
  5. Suspicious Transaction Timing (High-value off-hours activity between 01:00 and 05:00 local time).
  6. Unusual Geographic Changes / Impossible Travel (Rapid international displacement between disparate countries within 2 hours).
  7. Card-Not-Present (CNP) Risk (High-value unverified e-commerce transactions without physical EMV chip or contactless verification).
  8. Duplicate Transaction Reference Collision (Replay attack detection against previous ledger records).
  9. Unusual Transaction Frequency (Transaction count exceeding historical daily frequency baselines).
  10. Device Inconsistency Indicators (Unrecognized or altered device fingerprints).
- [x] **Customer Baseline Behavioral Profiling**:
  - Computed on-demand from user's historical ledger ($\ge 5$ transactions required): mean amount, median amount, standard deviation, historical maximum, frequent merchants, frequent merchant sectors, frequent countries, and peak activity hours.
  - Transparent fallback: When $< 5$ transactions are available, explicitly declares `"insufficient_history"` and applies conservative generic industry priors without fabricating user profiles.
- [x] **Unsupervised Machine Learning Anomaly Screening**:
  - Integrated `sklearn.ensemble.IsolationForest` trained on 1,500 synthetic baseline transactions with 5% contamination rate.
  - Engineered 7-dimensional feature vectors: `log(amount)`, `sin(hour)`, `cos(hour)`, `channel_risk`, `merchant_risk`, `is_card_present`, `velocity_count`.
  - Balanced 75% rule-based heuristics + 25% ML anomaly index to produce calibrated 0–100 risk scores.
  - Reproducible model evaluation audit returning Precision, Recall, F1-Score, False Positive Rate, and Confusion Matrix under class imbalance.
- [x] **Review Lifecycle & Threat Alert Dispatch**:
  - Interactive triage review workflow (`unreviewed`, `flagged`, `cleared`, `escalated`) with reviewer notes and timestamps.
  - Automated threat alert dispatch: High ($\ge 60$) and Critical ($\ge 85$) transactions dispatch deduplicated alerts to `threat_alerts`.
  - Right to Erasure / Soft-Deletion: `DELETE /api/v1/payments/<id>` with complete audit trail.
  - Downloadable ledger audit exports in CSV, JSON, and TXT formats.
- [x] **Testing & Frontend Verification**:
  - 15 new automated acceptance tests in [`backend/tests/test_payment_fraud.py`](../backend/tests/test_payment_fraud.py).
  - Total project test suite: **138/138 passing automated tests (100% pass rate)**.
  - Frontend production build clean with 0 TypeScript errors.

---

## 3. Phased Future Milestones (Backend & Model Integrations)

### Milestone 11: Privacy Protection Centre (Module 08) — COMPLETED
- [x] **Phase 0 — Prior Module Quality & INR Hardening (Module 06)**:
  - Added configurable ISO 4217 currency allowlist (`PAYMENT_SUPPORTED_CURRENCIES`) in backend config including Indian Rupee (`INR`), `SGD`, and `AED`.
  - Added `test_analyze_inr_currency_support` verifying complete INR transaction support without rejection.
  - Clarified Isolation Forest model evaluation diagnostic output: distinguished successful unsupervised execution (`"model_execution_status": "successful_execution"`) from certified bank clearance (`real_world_validation_notice`).
- [x] **Personal Privacy Profile Management**:
  - Profile entity managing primary email, additional emails, phone numbers, public usernames, social profiles, websites, and authorized domains.
  - Zero banking credentials, passwords, PINs, or OTPs stored or requested.
  - Mandatory explicit authorization and consent gate prior to monitoring or request formulation.
  - Sensitive identifiers securely masked (`mask_email`, `mask_phone`, `mask_username`).
  - Soft-deletion lifecycle via `DELETE /api/v1/privacy/profile`.
- [x] **Multi-Source Privacy Exposure Assessment Engine**:
  - Multi-source evaluation: Breach Archive Ledger (Module 05 data), Public Footprint Evaluator, and Commercial Broker Presence Model.
  - Transparent 0–100 weighted privacy score: Breach Archive (40%), Public Footprint (25%), Broker Presence (25%), Consent Drift (10%).
  - Calibrated risk tiers: Low (< 20), Medium (20–39), High (40–69), Critical (70–100).
  - Explainable causal factors with impact ratings, actionable recommendations, and evaluated sources telemetry.
- [x] **Jurisdiction-Aware Data Broker Discovery Catalogue**:
  - 11 pre-seeded verified brokers with priority Indian directories (Justdial, IndiaMART, TradeIndia, Quikr, Zauba Corp) and international brokers (Acxiom, LexisNexis, Spokeo, Whitepages, California DROP Registry, Epsilon).
  - Search and jurisdiction filtering (`IN_DPDP`, `US_CCPA`, `EU_GDPR`, `GLOBAL`).
  - Metadata: categories, opt-out URLs, difficulty ratings, average processing days, verification requirements.
- [x] **Automated Data Broker Removal Workflows & Approval Gate**:
  - Personalized legal notice generation using statutory legal citations (DPDP Act 2023, CCPA, GDPR, Commercial Opt-Out).
  - Strict approval gate: requests default to `awaiting_approval`; submission before explicit approval (`POST /approve`) is rejected.
  - Full lifecycle tracking: `draft`, `awaiting_approval`, `ready_to_submit`, `submitted`, `pending_response`, `confirmed_removed`.
  - Follow-up reminder scheduling and dispatch confirmation reference logging.
- [x] **Statutory Personal Data Rights Request Centre**:
  - Formal notices under DPDP Act 2023 (§11 Access, §12(1) Correction, §12(3) Erasure, §13 Grievance), GDPR (Art. 15, 16, 17), and CCPA.
  - Statutory response window countdown tracker (30 calendar days under DPDP Rules 2025 and GDPR; 45 days under CCPA).
  - Fiduciary response tracking and notes management.
- [x] **Third-Party Consent Management & Revocation**:
  - Centralized ledger of third-party platform authorizations, granted purposes, and data categories.
  - Automated 180-day review reminder scheduling to mitigate permission drift.
  - Statutory consent withdrawal workflow under DPDP §6(4) and GDPR Art. 7(3).
- [x] **Database Hardening & Testing**:
  - MySQL Migration `007_privacy_protection_hardening.sql`: 7 normalized tables (`privacy_profiles`, `data_brokers`, `privacy_assessments`, `privacy_removal_requests`, `privacy_rights_requests`, `privacy_consents`, `privacy_status_history`).
  - 12 comprehensive automated tests in [`backend/tests/test_privacy_protection.py`](../backend/tests/test_privacy_protection.py).
  - Total project test suite: **151/151 passing automated tests (100% pass rate)**.
  - Frontend production build clean with 0 TypeScript errors.

### Milestone 11.1: Privacy Legal Accuracy & Provider Catalogue Audit (Module 08 Hardening) - COMPLETED
- [x] **DPDP Phased Commencement Enforcement (Gazette G.S.R. 843(E))**:
  - Audited statutory commencement timeline: Sections 11, 12, 13 and relevant Section 6 provisions are scheduled for commencement on **May 13, 2027**.
  - Workflows prominently labeled: `"Future DPDP Rights Preparation — Scheduled May 2027"`.
  - Stored `is_currently_enforceable: false`, `commencement_date: '2027-05-13'`, and advisory notes on all DPDP records to prevent misrepresentation as presently enforceable commands.
- [x] **DPDP Rule 14(3) Grievance & Response Turnaround**:
  - Removed unsupported fixed 30-day DPDP deadline across backend services, notices, and UI.
  - Reflected Rule 14(3) accurately: grievance response period must be reasonable and not exceed **90 days** upon scheduled commencement.
- [x] **GDPR Article 12(3) Exact Calendar Month Arithmetic & 2-Month Extension**:
  - Built `privacy_deadlines.py` with exact calendar month addition clamping to month boundaries (e.g., 31 Jan + 1 mo = 28/29 Feb).
  - Added statutory extension endpoint `POST /api/v1/privacy/rights-requests/<id>/extend` applying a legally justified 2-month extension (total 3 calendar months) with mandatory justification logging.
- [x] **Provider Catalogue Reclassification & Source Verification**:
  - Reclassified California DROP (`CA_CPPA_DROP`) as `government_deletion_platform` and `verified` under California Delete Act (SB 362) administered by CPPA, not a commercial broker.
  - Reclassified Indian directories (`IN_JUSTDIAL`, `IN_INDIAMART`, `IN_TRADEINDIA`, `IN_QUIKR`, `IN_ZAUBA_CORP`) as `business_directory` and marked as `pending_source_review`.
  - Reclassified marketing aggregators (`US_ACXIOM`, `US_LEXISNEXIS`, `EU_EPSILON`) as `commercial_data_broker` (`verified`).
  - Reclassified people finders (`US_SPOKEO`, `US_WHITEPAGES`) as `people_search_service` (`verified`).
- [x] **Three-Stage Consent Revocation Lifecycle**:
  - Replaced binary toggle with 3 auditable statutory stages:
    1. `internal_withdrawal_logged`: Local intent recorded in IDGuard; UI and API disclaim cessation of third-party processing until confirmed.
    2. `request_dispatched`: Notice transmitted via email/portal with `dispatch_reference` and `dispatched_at` timestamps.
    3. `external_confirmed_withdrawn`: Third-party confirmed erasure/suppression; mandates non-empty `acknowledgment_reference` to prevent unsubstantiated claims.
- [x] **Database Migration & Comprehensive Testing**:
  - MySQL Migration `008_privacy_legal_accuracy_hardening.sql` executed across production and test databases.
  - 6 new automated tests in [`backend/tests/test_privacy_legal_audit.py`](../backend/tests/test_privacy_legal_audit.py).
  - Full project test suite: **157/157 passing automated tests (100% pass rate)**.
  - Frontend production build clean with 0 TypeScript/Vite errors.

### Milestone 11.2: Privacy Compliance Semantics & Verification Closeout - COMPLETED
- [x] **DPDP Phased Commencement & No Active Statutory Countdown**:
  - Per Gazette Notification G.S.R. 843(E), DPDP Act Sections 11, 12, 13 and Section 6 provisions are scheduled to commence on May 13, 2027.
  - Enforced that Indian DPDP rights workflows prior to May 13, 2027 carry `statutory_due_date = None` and `statutory_deadline_days = None` (`is_currently_enforceable = False`), eliminating misleading statutory countdowns.
  - Separated statutory deadlines from IDGuard's internal operational follow-up reminders (`operational_follow_up_date = request_date + 30 days`), clearly labeled as internal tracking.
  - Confirmed Rule 14(3) applies strictly to reasonable grievance turnaround (not exceeding 90 days upon commencement), never to commercial opt-out requests.
- [x] **GDPR Article 12(3) Extension Legal Strictness**:
  - Mandated that data subjects be notified within the initial one-month statutory period (`notification_date <= original_due_date`); rejected late notifications as legally invalid under EU law.
  - Enforced qualifying statutory grounds (request complexity or volume of concurrent requests); rejected generic backlog excuses.
  - Clamped requested extension durations to a maximum of 2 further calendar months from the original due date with leap-year and month-end clamping.
  - Captured evidentiary metadata on extensions: `notification_timestamp`, `notification_method`, and `delivery_reference`.
  - Clarified across API and UI that user-entered notification metadata does not constitute automated controller dispatch.
- [x] **Granular Consent Withdrawal Lifecycle Semantics**:
  - Replaced ambiguous labels with granular, legally honest lifecycle statuses:
    - `internal_withdrawal_intent_recorded` (User intent logged locally).
    - `manual_dispatch_recorded` (User reported dispatching notice).
    - `automated_provider_dispatch_completed` (Real provider API dispatch completed).
    - `external_ack_manually_recorded` (User entered unverified acknowledgment string).
    - `external_ack_verified` (Formally verified through active integration).
  - Explicit disclaimers across API and UI: entering a reference string records user action in IDGuard and does not claim third-party cessation without verified API integration.
- [x] **Provider Catalogue Verification Evidence & California DROP**:
  - Enriched provider catalogue with verifiable evidence fields: `official_source_url`, `verification_date`, `verification_scope`, `verification_notes`, `opt_out_process_tested`, `has_live_api_integration`.
  - Clarified California DROP (`CA_CPPA_DROP`) as a government deletion platform under CPPA SB 362 (Delete Act), not a private commercial broker, with `has_live_api_integration = False`.
  - Classified Indian directories (`IN_JUSTDIAL`, `IN_INDIAMART`, `IN_TRADEINDIA`, `IN_QUIKR`, `IN_ZAUBA_CORP`) as `business_directory` with `source_verification_status = 'pending_source_review'`.
- [x] **Dual Database Verification & Integrity Hardening**:
  - Author and applied MySQL Migration `009_privacy_semantics_and_evidence_hardening.sql` to both `idguard_db` and `idguard_test_db`.
  - Added robust quote-aware statement tokenizer to `database/run_migrations.py`.
  - Authored and executed `database/verify_database_integrity.py` verifying all 25 tables, 26 columns on `data_brokers`, 32 columns on `privacy_rights_requests`, and 25 columns on `privacy_consents` across both databases.
- [x] **Automated Testing & Production Build**:
  - 10 new dedicated semantic tests in [`backend/tests/test_privacy_compliance_semantics.py`](../backend/tests/test_privacy_compliance_semantics.py).
  - Full project test suite: **167/167 passing automated tests (100% pass rate)**.
  - Frontend production build clean with 0 TypeScript/Vite errors.

### Milestone 12: Account Security Monitoring — Module 07 (Status: Complete)
- [x] **Login Activity & Telemetry Monitoring**:
  - Comprehensive authentication event recording: successful logins, failed logins, repeated failures, login following failures, new device logins, rapid session bursts, session revocations, and password changes.
  - Zero plaintext credentials or tokens logged; failed logins preserve generic error opacity (`Invalid email or password`).
- [x] **Privacy-Conscious Coarse Device Recognition**:
  - Coarse User-Agent parsing: browser family, version family, OS family (checking iOS before macOS to prevent misclassification), and device category (`desktop`, `mobile`, `tablet`).
  - Pseudonymous server-side device identifier computed with keyed HMAC-SHA256 (`compute_device_fingerprint`).
  - Zero invasive client-side probing: strictly prohibits canvas rendering, WebGL parameter extraction, audio context synthesis, font enumeration, or battery status API calls.
  - Ethical boundary: unseen devices and IP address changes are treated as telemetry observations, never as standalone compromise.
- [x] **8-Indicator Explainable Account Takeover (ATO) Detection Engine**:
  1. `MULTIPLE_FAILED_LOGINS`: $\ge 3$ failed logins within a 15-minute window (+18 pts).
  2. `LOGIN_AFTER_MULTIPLE_FAILURES`: Successful login immediately following $\ge 3$ consecutive failures (+24 pts).
  3. `NEW_DEVICE_WITH_SENSITIVE_ACTION`: Password change or security update from a new device within 24 hours (+22 pts).
  4. `RAPID_SESSION_CREATION`: $\ge 3$ sessions created within 10 minutes (+20 pts).
  5. `MULTI_PROFILE_SESSION_SURGE`: Excessive concurrent active sessions ($\ge 4$ sessions) (+14 pts).
  6. `SUSPICIOUS_EVENT_COMBINATION`: Concurrency of new device login and repeated failures (+20 pts).
  7. `UNUSUAL_LOGIN_TIME`: Activity occurring during historical off-hours (01:00 to 05:00) (+10 pts).
  8. `REVOKED_SESSION_REUSE_ATTEMPT`: Attempted authentication using an already-revoked session token (+35 pts).
- [x] **Calibrated Deterministic Risk Scoring (0–100)**:
  - Additive score bounded in $[0, 100]$: Low (0–24), Moderate (25–49), High (50–74), Critical (75–100).
  - Explicit baseline inconclusive state (`is_inconclusive = True`) for accounts with insufficient login history ($< 2$ logins).
  - Actionable recommendations generated per active indicator.
  - Zero unverified AI/ML or black-box claims; 100% deterministic and explainable.
- [x] **Active Session Management & Remote Revocation**:
  - Complete active session visibility: device, OS, IP address, approximate age, and current session indicator.
  - Remote revocation of individual sessions and "Revoke All Other Sessions" preserving caller's current session.
  - Enforced CSRF double-submit protection and strict authenticated account ownership.
- [x] **Real-Time Threat Alerts & Event Ledger**:
  - High and Critical risk evaluations automatically dispatch prioritized alerts to `threat_alerts`.
  - Duplicate alert suppression via structured `incident_reference`.
  - Full activity history ledger via `account_security_events`.
- [x] **Database Hardening Migration**:
  - MySQL Migration `010_account_security_monitoring.sql` executed on both `idguard_db` and `idguard_test_db`.
  - Created `user_known_devices`, `account_security_events`, `account_security_evaluations`; altered `user_sessions` with `device_fingerprint_hash`.
  - Verified 28 normalized tables across both databases.
- [x] **Automated Testing & Production Build**:
  - 13 new dedicated automated tests in [`backend/tests/test_account_security.py`](../backend/tests/test_account_security.py).
  - Total project test suite: **180/180 passing automated tests (100% pass rate)**.
  - Full frontend production build clean with 0 TypeScript/Vite errors.

### Milestone 12.1: Account Security Accuracy, Device Recognition and Risk Scoring Hardening (Status: Complete)
- [x] **Device Recognition Semantics Audit & First-Party Token Architecture**:
  - Audited `compute_device_fingerprint()` and documented it as a coarse browser-profile fingerprint subject to collisions between identical browser/OS setups and changes upon browser version updates.
  - Implemented 256-bit cryptographically secure pseudorandom first-party device identifier tokens (`generate_first_party_device_id()`).
  - Issued via secure `HttpOnly`, `SameSite=Lax` cookies named `idguard_device_id` with 90-day lifecycles.
  - Persisted in MySQL `user_device_identifiers` solely as SHA-256 hashes (`device_identifier_hash`), bound to `user_id`.
  - Enforced that device tokens never act as authentication credentials (missing session token returns HTTP 401).
  - Supported token revocation (`POST /api/v1/account-security/device-tokens/<id>/revoke`) and automated expired token pruning.
- [x] **Three-State Screening Score Semantics**:
  - Standardized title to `Explainable Account Security Screening Score` with subtitle `Event-driven account security monitoring`.
  - State A (Evaluated Baseline Clean): `risk_score = 0`, `risk_tier = 'low'`, `status = 'evaluated'`, `is_inconclusive = False`.
  - State B (Insufficient Baseline History, $< 2$ logins): `risk_score = None` (rendered as `null` in JSON and `--/100` in UI), `risk_tier = 'insufficient_data'`, `status = 'inconclusive'`, `is_inconclusive = True`. Unevaluated accounts are never presented as confirmed Low Risk.
  - State C (Evaluated Elevated Anomaly): Calibrated score 1–100, `status = 'evaluated'`, `risk_tier` reflecting exact indicator point contributions.
- [x] **Evidence-Aware Scoring & Overlap Deduplication**:
  - Indicators explicitly track underlying `evidence_event_ids` and `points`.
  - Prevented double-counting: duplicate evaluations on static history yield identical scores.
  - Implemented indicator suppression: `LOGIN_AFTER_MULTIPLE_FAILURES` supersedes and deduplicates `MULTIPLE_FAILED_LOGINS` across shared failure events; `NEW_DEVICE_WITH_SENSITIVE_ACTION` suppresses standalone `NEW_DEVICE_OBSERVATION`.
- [x] **Timezone-Aware Off-Hours Analysis**:
  - Added user timezone configuration (`users.timezone`, default `'UTC'`) via `GET /api/v1/account-security/timezone` and `POST /api/v1/account-security/timezone`.
  - Converted UTC timestamps to account's configured IANA timezone using Python `zoneinfo.ZoneInfo` (installed `tzdata` package for Windows host environment).
  - Evaluated off-hours routine (01:00 to 05:00 local time) with automatic daylight saving transition handling.
  - Accounts with unconfigured or invalid timezones safely treat off-hours checks as inconclusive (skipped without penalty).
- [x] **Complete Authentication & Session Lifecycle Event Recording**:
  - Captured `SESSION_CREATED`, `SESSION_RENEWED`, `SESSION_EXPIRED`, `LOGOUT`, `SESSION_REVOKED`, `ALL_SESSIONS_REVOKED`, `REVOKED_SESSION_REUSE`, `PASSWORD_CHANGED`, and `AUTHZ_FAILURE`.
  - For unauthenticated login failures against non-existent accounts, preserved generic error messages (`Invalid email or password`), omitted plaintext email, and correlated attempts via HMAC-SHA256 `identifier_hash` without account enumeration risk.
- [x] **Privacy Safeguards & Telemetry Retention**:
  - Masked IP addresses by default (`***`) in UI and API responses, with opt-in unmasking (`?unmask=true`).
  - Zero storage or transmission of raw session tokens.
  - Added configurable retention period (`ACCOUNT_SECURITY_RETENTION_DAYS = 90`) and automated database pruning utility `prune_expired_security_telemetry()`.
- [x] **Database Hardening Migration 011**:
  - Executed `011_account_security_hardening.sql` on `idguard_db` and `idguard_test_db`.
  - Created `user_device_identifiers`; altered `users` (`timezone`), `account_security_events` (`identifier_hash`), and `account_security_evaluations` (`risk_score` nullable, `status`, `screening_title`).
  - Verified 29 normalized tables across both databases.
- [x] **Automated Testing Suite (200/200 Passing)**:
  - Added 20 new tests in [`backend/tests/test_account_security_hardening.py`](../backend/tests/test_account_security_hardening.py).
  - Total automated test suite: **200/200 passing tests (100% pass rate across 16 test modules)**.
  - Full frontend production build verified clean with 0 TypeScript/Vite errors.

### Milestone 13: Unified Explainable AI (XAI) Risk Assessment Engine (Module 09) (Status: Complete)
- [x] **Database Hardening Migration 012 (`database/migrations/012_unified_risk_engine.sql`)**:
  - Added `users.is_timezone_configured BOOLEAN NOT NULL DEFAULT FALSE`.
  - Created `risk_policy_versions` table and seeded initial policy `'v1.0.0'` titled `'Unified Explainable Risk Assessment — Evidence-Based Fusion v1'`.
  - Created `risk_assessments`, `unified_risk_signals`, and `risk_assessment_evidence` tables with relational integrity and indexes.
  - Updated `database/run_migrations.py` and `database/verify_database_integrity.py`. Verified 33 normalized tables across `idguard_db` and `idguard_test_db`.
- [x] **Module 09 Backend Service & Adapters (`backend/app/services/unified_risk_service.py`)**:
  - Implemented `UnifiedRiskService` and repository `UnifiedRiskRepository` aggregating telemetry from all 8 detection and protection modules:
    1. Account Security (Module 07): Active threat indicators; inconclusive baseline produces 0 points without penalty.
    2. Payment Fraud (Module 06): Elevated transaction scoring; filters soft-deleted transactions.
    3. Identity Exposure (Module 05): Real-time breach records and impersonation reports; strictly excludes `synthetic_demo` (0 points); discounts resolved breaches.
    4. Phishing Detection (Module 04): Flags High/Critical scans with sanitized target references.
    5. Document Verification (Module 01): Flags altered documents; treats low OCR quality as extraction noise, not forgery.
    6. Face Verification (Module 02): SFace cosine similarity with `higher_is_safe` direction; inconclusive quality without penalty.
    7. Deepfake Screening (Module 03): ViT classifier labeled `is_experimental = True` with screening disclosures.
    8. Privacy Protection (Module 08): Digital footprint exposure; unfulfilled advance DPDP preparation requests (scheduled May 2027) are not treated as statutory violations.
- [x] **Three-State Scoring & Freshness Rules**:
  - State A (`insufficient_data`): When $<2$ modules have active telemetry and no critical threat exists $\rightarrow$ `risk_score = null`, `risk_tier = 'insufficient_data'`.
  - State B (`partial`): Telemetry available from 2–3 modules $\rightarrow$ evaluated score with coverage gap disclosure.
  - State C (`evaluated`): Full coverage $\rightarrow$ evaluated score $S \in [0, 100]$ (clean score = 0/100 only when coverage satisfied).
  - Freshness degradation: Signals between 30 and 90 days degrade by 40%; signals $>180$ days excluded from score.
- [x] **Cross-Module Threat Correlations**:
  - `CR-DOC-FACE` (+25 pts): Altered document + facial biometric mismatch within 24h.
  - `CR-PHISH-ATO` (+15 pts): High/Critical phishing scan + account session anomaly within 48h.
  - `CR-BREACH-ATO` (+20 pts): Verified credential breach + repeated login failures within 7d.
  - `CR-PAY-ATO` (+15 pts): Suspicious payment + new device session within 24h.
  - `CR-MULTI-IDENTITY` (+12 pts): Active impersonation report + high privacy footprint exposure within 30d.
- [x] **REST API Blueprint (`backend/app/api/risk.py`)**:
  - Mounted `/api/v1/risk/` with 8 endpoints: `/overview`, `/assess` (CSRF-enforced), `/history`, `/assessments/<id>`, `/assessments/<id>/signals`, `/assessments/<id>/correlations`, `/module-coverage`, and `/policy`.
  - Integrated threat alert creation with duplicate suppression in `threat_alerts`.
- [x] **Full-Stack React Frontend (`frontend/src/views/UnifiedRiskView.tsx`)**:
  - Implemented 6 distinct sections: Section A (Overall Posture & Gauge), Section B (8 Module Coverage Cards), Section C (Normalized Signals Ledger), Section D (Cross-Module Threat Chains), Section E (Prioritized Recommendations), Section F (Assessment History Timeline).
  - Wired into `App.tsx` and wrapped `RiskAssessmentView.tsx`.
- [x] **Automated Testing Suite (237/237 Passing)**:
  - Added 37 automated tests in [`backend/tests/test_unified_risk.py`](../backend/tests/test_unified_risk.py).
  - Total automated test suite: **237/237 passing tests (100% pass rate across 17 test modules)**.
  - Full frontend production build verified clean in 2.78s with 0 TypeScript/Vite errors.

### Milestone 13.1: Unified Risk Engine Accuracy, Correlation and Freshness Hardening (Status: Complete)
- [x] **Correlation Accuracy & Direct Record Linkage**:
  - Enforced that temporal proximity alone is insufficient to assert direct linkage across all 5 cross-module correlation rules:
    1. `CR-DOC-FACE`: Requires matching `face_verifications.document_verification_id == document_verifications.id`. Matching = `directly_linked_association` (`confirmed` confidence, 15.0 pts); temporal proximity without document reference = `temporal_association` (`circumstantial` confidence, 5.2 pts).
    2. `CR-PHISH-ATO`: Requires target sanitized input/indicators to match user's active login email or recent `attempted_email`. Matching = `directly_linked_association` (`high` confidence, 15.0 pts); unlinked = `temporal_association` (`circumstantial` confidence, 6.0 pts).
    3. `CR-BREACH-ATO`: Requires breached `monitored_identities.asset_value` to match active login email or `attempted_email`. Matching = `directly_linked_association` (`confirmed` confidence, 20.0 pts); unlinked = `temporal_association` (`circumstantial` confidence, 8.0 pts).
    4. `CR-PAY-ATO`: Requires `payment_transactions.device_reference` to match `account_security_events.device_fingerprint_hash`. Matching = `directly_linked_association` (`high` confidence, 15.0 pts); unlinked = `temporal_association` (`circumstantial` confidence, 6.0 pts).
    5. `CR-MULTI-IDENTITY`: Requires impersonator handle/URL or platform to match monitored identity asset value or username. Matching = `directly_linked_association` (`high` confidence, 12.0 pts); unlinked = `temporal_association` (`circumstantial` confidence, 4.8 pts).
  - Attached rich audit metadata to all correlations: `relationship_type`, `relationship_confidence_category`, `relationship_evidence`, `correlation_explanation`, and `contributing_event_ids`.
- [x] **4-Tier Freshness Policy & Module-Specific Overrides**:
  - Updated active policy seed in `database/migrations/012_unified_risk_engine.sql` and both MySQL databases (`idguard_db`, `idguard_test_db`).
  - Implemented 4 tiers:
    - Tier 1 (Fresh, $< 30$d): Factor 1.00 ($100\%$ weight).
    - Tier 2 (Aging, $30$–$90$d): Factor 0.70 ($70\%$ weight).
    - Tier 3 (Decayed, $90$–$180$d): Factor 0.20 ($20\%$ weight, retained for historical context but flagged as inactive).
    - Tier 4 (Expired, $> 180$d): Factor 0.00 ($0\%$ weight, completely excluded from score).
  - Implemented `by_module` override policy: `account_security` (fresh $<14$d, stale $>45$d), `payment_fraud` (fresh $<14$d, stale $>60$d), `document_verification` (fresh $<60$d, stale $>180$d), and `face_verification` (fresh $<60$d, stale $>180$d).
- [x] **Discrete 7-State Module Coverage Semantics**:
  - Distinguishes 7 discrete coverage states: `evaluated_actionable`, `evaluated_clean`, `never_assessed`, `inconclusive`, `unavailable`, `stale`, and `synthetic_only`.
  - Restricted genuine coverage strictly to `evaluated_actionable` and `evaluated_clean` within the 90-day eligibility window.
  - Accounts with $< 2$ genuinely evaluated modules return `risk_score = None` (rendered as `--/100`), `status = 'insufficient_data'`.
  - Accounts with 2–4 genuinely evaluated modules return a provisional screening score with `is_provisional = True` and amber warning badge.
  - Accounts with $\ge 5$ genuinely evaluated modules return full evaluated posture with green badge. Clean score = 0/100 strictly reserved for accounts satisfying coverage with zero active risk findings.
- [x] **Risk Screening Terminology & Experimental Alert Safeguards**:
  - Replaced legacy probabilistic terms across backend and frontend with `Unified Identity Security Screening Score` and deterministic evidence-based risk fusion.
  - Experimental Vision Transformer (ViT) deepfake screening signals remain explicitly labeled `is_experimental = True` and are strictly capped below `Critical` (cannot trigger Critical threat alerts alone).
- [x] **Threat Alert Deduplication & MySQL ENUM Severity Mapping**:
  - Implemented `_map_alert_severity()` mapping domain severities into valid MySQL ENUM values (`critical`, `warning`, `info`, `safe`).
  - Enforced deterministic alert deduplication (`ura_posture_{alert_sev}_{user_id}`) so repeated assessments generate zero duplicate alerts.
- [x] **Comprehensive Testing Suite (257/257 Passing)**:
  - Added 20 dedicated technical audit tests in [`backend/tests/test_unified_risk.py`](../backend/tests/test_unified_risk.py) (Scenarios 1 through 20; 57 total tests in module).
  - Total automated test suite: **257/257 passing tests (100% pass rate across all 17 test modules in 383.03s)**.
  - Full frontend production build verified clean in 3.70s with 0 TypeScript/Vite errors.

---

## 3. Phased Future Milestones (Backend & Model Integrations)

### Milestone 14: Unified Threat Alerts, Incident Management & Evidence Centre (Modules 10 & 11) (Status: Complete)
- [x] **Database Hardening Migration 013 (`database/migrations/013_incident_evidence_centre.sql`)**:
  - Hardened `threat_alerts` with `alert_id`, `normalized_severity` (`critical`, `high`, `medium`, `low`, `informational`), `status` (`new`, `acknowledged`, `investigating`, `resolved`, `false_positive`, `archived`), `evidence_references`, `related_incident_id`, `acknowledged_at`, `resolved_at`, `deduplication_reference`, `is_experimental`, `is_synthetic`.
  - Created `alert_status_history` table for immutable transition audit tracking (`alert_id`, `previous_status`, `new_status`, `transition_reason`, `actor`, `created_at`).
  - Enhanced `incidents` with `category`, `description`, extended status enum (`open`, `triaged`, `investigating`, `contained`, `resolved`, `false_positive`, `remediated`, `closed`), `related_alert_ids`, `contributing_modules`, `evidence_references`, `first_observed_at`, `last_activity_at`.
  - Created `incident_alert_links` table with auditable relationship types (`directly_linked_association`, `temporal_association`, `unverified`) and audit removal tracking (`is_active`, `unlinked_at`, `unlinked_reason`).
  - Created `incident_timeline_events` table capturing chronological occurrence vs. ingestion timestamps, actors, and event payloads.
  - Created `evidence_records` table tracking private vault file storage, SHA-256 integrity checksums, `evidence_origin`, and verification outcomes.
  - Created `evidence_access_logs` table tracking views, downloads, verifications, and integrity outcomes (`verified_intact`, `checksum_mismatch`, `file_missing`).
  - Enhanced `evidence_reports` with `report_id`, `report_scope` (`alert`, `incident`, `unified_assessment`, `comprehensive_summary`), `target_reference_id`, `download_count`, and `integrity_hash`.
  - Seeded immutable `risk_policy_versions` `v1.1.0` with updated domain weights and correlation rules.
  - Verified 38 normalized tables on both `idguard_db` and `idguard_test_db`.
- [x] **Module 10 Backend Alert Service & Repository**:
  - Implemented `AlertRepository` (`backend/app/services/alert_repository.py`) and `AlertService` (`backend/app/services/alert_service.py`).
  - 6-stage lifecycle triage with transition validation and audit history recording in `alert_status_history`.
  - Multi-module alert synchronization (`synchronize_module_alerts`) capturing high/critical threats across all 8 detection modules + unified risk intelligence with deduplication.
  - REST blueprint on `/api/v1/alerts/*` (9 endpoints including triage transitions, sync, and promote-to-incident).
- [x] **Module 11 Backend Incident & Case Management Service**:
  - Implemented `IncidentRepository` (`backend/app/services/incident_repository.py`) and `IncidentService` (`backend/app/services/incident_service.py`).
  - Unique forensic case identifiers (`IDG-INC-YYYYMMDD-XXXX`).
  - Master SHA-256 state digest computation over case title, severity, category, description, and linked alerts.
  - 8-stage case lifecycle transitions with timeline logging.
  - Auditable alert linking and unlinking enforcing explicit relationship semantics (`directly_linked_association` vs `temporal_association`).
  - Multi-tenant isolation and ownership guards.
  - REST blueprint on `/api/v1/incidents/*` (7 endpoints).
- [x] **Module 11 Tamper-Evident Private Evidence Vault**:
  - Implemented `EvidenceRepository` (`backend/app/services/evidence_repository.py`) and `EvidenceService` (`backend/app/services/evidence_service.py`).
  - Private vault storage located outside web root (`storage/evidence_vault/<user_id>/<evidence_id>.json`).
  - On-ingestion SHA-256 checksum computation.
  - On-demand physical-file-to-database integrity verification with outcome classification (`verified_intact`, `checksum_mismatch`, `file_missing`).
  - Evidence access logging for all views, downloads, and verifications.
  - Path traversal protection (`safe_join` / resolution checks).
  - Active case protection preventing deletion while linked to active incidents (`open`, `triaged`, `investigating`, `contained`).
  - REST blueprint on `/api/v1/evidence/*` (6 endpoints).
- [x] **Module 11 Multi-Scope Report Generation Service**:
  - Implemented `ReportService` (`backend/app/services/report_service.py`) utilizing ReportLab 5.1.
  - 4 distinct report scopes: Alert Dossier, Incident Case Dossier, Unified Risk Assessment Dossier, and Comprehensive Security Summary Dossier.
  - Formatted in professional PDF, machine-readable JSON, and tabular CSV.
  - Embedded truth-in-reporting disclaimers, partial-coverage disclosures, and experimental/synthetic signal transparency.
  - REST blueprint on `/api/v1/reports/*` (4 endpoints).
- [x] **Full-Stack React Hub UI (`frontend/src/views/IncidentEvidenceView.tsx`)**:
  - Implemented unified 6-tab Hub: Security Overview, Threat Alerts, Incident Cases, Evidence Vault, Forensic Timeline, and Report Generation Centre.
  - Seamless delegation from `ThreatAlertsView.tsx`, `IncidentManagementView.tsx`, and `EvidenceReportsView.tsx`.
  - Frontend production build verified clean with 0 TypeScript/Vite errors in 2.98s.
- [x] **Comprehensive Testing Suite (292/292 Passing)**:
  - Added 35 dedicated test scenarios in [`backend/tests/test_incident_evidence.py`](../backend/tests/test_incident_evidence.py).
  - Total automated test suite: **292/292 passing tests (100% pass rate across all 18 test modules in 689.32s)**.

### Milestone 16: Complete System Quality Assurance Audit (Status: Complete)
- [x] Comprehensive 15-section audit report generated in [`docs/FINAL_PROJECT_AUDIT.md`](FINAL_PROJECT_AUDIT.md).
- [x] Verified all 38 relational InnoDB MySQL tables with zero schema discrepancies across `idguard_db` and `idguard_test_db`.
- [x] Verified 134 registered non-static routes across 15 blueprints.
- [x] 100% pass rate across all 292 regression test cases.
- [x] Itemized 4 frontend issues and 1 build warning for targeted remediation.

### Milestone 16.1: Dashboard, Quick Scanner and Navigation Integration (Status: Complete)
- [x] **Main Security Dashboard Real Data Integration (`DashboardView.tsx`)**:
  - Removed all prototype mock objects (`currentUserProfile`, `mockDetailedThreatTimeline`, `mockThreatAlertsList`, static KPI cards).
  - Wired to live backend endpoints: `/api/v1/alerts/metrics`, `/api/v1/risk/overview`, `/api/v1/incidents/`, `/api/v1/alerts/`, `/api/v1/risk/history`.
  - Displays authenticated user profile, real risk score and tier, provisional badge for partial assessments, "INSUFFICIENT DATA" for unassessed profiles, live subsystem coverage, genuine recent alerts, and real incident dossiers.
  - Added skeleton loading, empty states, error resilience, and retry behavior.
- [x] **Quick Threat Scanner Real API Integration (`QuickScannerModal.tsx`)**:
  - Completely removed keyword-matching simulation and hardcoded 700ms timeout.
  - Connected to `POST /api/v1/phishing/scan` with input validation, CSRF double-submit token enforcement, and realistic test payloads.
  - Renders genuine classification, explainable attribution indicators (`name`, `score_impact`, `severity`, `explanation`), recommended actions, and sanitized inert target preview.
  - Navigates directly to full Phishing Detection console.
- [x] **Global Search Architecture & UI (`Header.tsx` & `/api/v1/search`)**:
  - Created authenticated, multi-tenant-isolated backend search blueprint `backend/app/api/search.py` (`GET /api/v1/search?q=<query>`).
  - Parameterized queries searching alerts, incident cases, evidence reports, phishing scans, and platform navigation destinations.
  - Strict privacy protections (zero leaking of passwords, tokens, hashes, or biometric templates).
  - Interactive debounced frontend search dropdown with keyboard navigation (Up/Down/Enter/Escape), loading states, and no-results handling.
- [x] **Sidebar Dynamic Unread Counters (`Sidebar.tsx`)**:
  - Removed hardcoded static notification badges (`badge: 1`, `badge: 2`).
  - Dynamically bound to live unread alert counters and open incident counts.
  - Automatically updates on window events (`idguard:alerts-updated`, `idguard:incidents-updated`) and periodic 30s telemetry polls.
- [x] **Build & Empty Chunk Optimization (`vite.config.ts`)**:
  - Fixed TypeScript configuration and optimized Rollup chunking to eliminate the empty vendor chunk warning.
  - Vite production build executes cleanly in ~3.0s.
- [x] **Full Backend Test Suite Expansion (313/313 Passing)**:
  - Added 7 tests in `backend/tests/test_search.py`.
  - Added 14 integration tests in `backend/tests/test_m16_integration.py`.

### Milestone 16.2: Visual Polish, React Bits Integration & Local Verification (Status: Complete)
- [x] **React Bits Component Integration via shadcn Registry**:
  - Configured `frontend/components.json` with `@/components` path alias.
  - Installed `GradientWaves` (`frontend/src/components/GradientWaves.jsx`) with dynamic 2D canvas harmonic wave rendering, light angle calculation, and interactive click swells.
  - Installed `CrystalizedBall` (`frontend/src/components/CrystalizedBall.jsx`) with `ogl@^1.0.11` WebGL plasma rendering, custom crackle, fill, and interactive cursor physics.
  - Authored TypeScript declarations (`GradientWaves.d.ts`, `CrystalizedBall.d.ts`, and `src/types/react-bits.d.ts`).
  - Created `VisualErrorBoundary.tsx` ensuring resilient fallback to CSS gradient if WebGL encounters hardware constraints.
- [x] **Animated Dashboard Hero Integration (`DashboardView.tsx`)**:
  - Implemented `.dashboard-hero-container` hosting `GradientWaves` as full-width animated background (~480–520px height) and `CrystalizedBall` (~320px diameter) in the right visual viewport.
  - Overlayed live authenticated telemetry: greeting for authenticated user, Unified Identity Screening Score capsule, active critical alerts capsule, open incident dossiers capsule, and quick action buttons.
  - Configured transparent pointer events so background canvas clicks swell waves while foreground capsules and buttons remain clickable.
  - Handled responsive layouts across Desktop, Tablet (single column, centered orb), and Mobile (hidden orb, stacked actions).
- [x] **Global UI Audit & Sandbox Transparency**:
  - Audited all 17 frontend views for layout integrity and design token alignment (`#142B49`, `#175CD3`, `#F3F6FB`).
  - Added a prominent demonstration sandbox disclosure banner to `FamilyProtectionView.tsx` detailing that multi-account database synchronization is scheduled for Milestone 15.
- [x] **Production Build Optimization**:
  - Configured `ogl` chunking in `frontend/vite.config.ts`.
  - Verified `npm --prefix frontend run build` completes in 3.56s with 0 errors and 0 warnings.
- [x] **Local Launch & Automated Acceptance Verification**:
  - Verified backend server running at `http://127.0.0.1:5000` (`/api/health` HTTP 200).
  - Verified frontend dev server running at `http://127.0.0.1:5173/` (HTTP 200).
  - Completed Chrome CDP browser acceptance testing across Desktop (1920x1080, 1440x900), Tablet (768x1024), and Mobile (390x844).
  - Verified Quick Scanner modal with genuine API scan result (`quick_scanner_real_result.png`).
  - Verified Global Search interactive dropdown with real multi-tenant query results (`global_search_real_results.png`).
  - Captured visual verification artifacts across all primary platform views.

### Milestone 16.3: Complete Interactive Website Experience & Theme Enhancement (Status: Complete)
- [x] **Guest vs. Authenticated Session Semantics Resolution**:
  - Eliminated misleading `API CONNECTED` and `Authenticated Operator` titles for unauthenticated visitors.
  - Implemented 3-state Header status indicator: `API Offline` (critical red), `API Online · Guest` (sky blue), and `System Operational` (emerald green).
  - Gated protected dashboard telemetry fetches (`/api/v1/alerts/metrics`, `/api/v1/risk/overview`, etc.) when unauthenticated, eliminating 401 error cascades and false error banners.
  - Added dedicated **Guest Welcome Card** with one-click entrypoints: "Sign In", "Create Account", and "Run Quick Threat Scan".
  - Replaced misleading `0 of 13 modules active` label with dynamic, truthful states: `8 AI Engines Ready · Baseline Pending` (authenticated baseline) or `13 Subsystems Ready (Guest Mode)`.
  - Enabled live Quick Threat Scanner execution in Guest Mode via `POST /api/v1/phishing/scan`.
- [x] **React Bits Component Suite Integration (8 Components)**:
  - Installed and adapted 8 official React Bits components using plain JavaScript + CSS variant:
    - `SpotlightCard`: Mouse-following radial glow container with customizable blue/lavender tones.
    - `Counter`: Animated rolling numeric counters for live KPI telemetry.
    - `AnimatedContent`: Configurable CSS reveal animations (fade, slide, scale, stagger).
    - `Magnet`: Physics-driven cursor attractor for buttons and badges (respects reduced motion).
    - `StatusMark`: High-visibility pulsing status rings for 5 security states (`safe`, `warning`, `critical`, `info`, `neutral`).
    - `WarmTooltip`: Accessible dark navy spring-animated tooltip with ARIA support.
    - `AnimatedList`: Staggered vertical activity list adapted to standard `lucide-react` icons.
    - `Stepper`: Multi-step interactive pipeline stepper adapted to standard `lucide-react` icons.
  - Authored TypeScript declaration files (`.d.ts`) for all 8 components in `frontend/src/components/`.
- [x] **Global Interaction Architecture (7 Shared Wrappers)**:
  - Created standardized, accessible shared UI components in `frontend/src/components/common/`:
    - `PageTransition.tsx`: Smooth entrance transitions across view switches.
    - `InteractiveCard.tsx`: Spotlight-enhanced card with subtle elevation.
    - `AnimatedMetric.tsx`: Rolling numeric counter with trend badge.
    - `ProcessingStatus.tsx`: Progress spinner with `StatusMark` and stage indicators.
    - `InteractiveAction.tsx`: Magnetic CTA button with loading states.
    - `AccessibleTooltip.tsx`: Keyboard-accessible tooltip wrapper.
    - `WorkflowStepper.tsx`: Forensic pipeline stage visualization.
- [x] **Page-by-Page Interactive Upgrades Across All 20 Views**:
  - Integrated `PageTransition` across all 20 frontend views.
  - Integrated 5-stage `WorkflowStepper` across 4 forensic pipelines:
    - *Document Verification*: Intake Profile $\rightarrow$ Document Upload $\rightarrow$ OCR Extraction $\rightarrow$ Image Forensics $\rightarrow$ Verdict & Dossier.
    - *Face Verification*: DPDP Consent $\rightarrow$ Reference Portrait $\rightarrow$ Live Selfie $\rightarrow$ Deep Embeddings $\rightarrow$ Cosine Match Verdict.
    - *Deepfake Detection*: Media Intake $\rightarrow$ Frame Extraction $\rightarrow$ Spectral FFT $\rightarrow$ ViT Forensics $\rightarrow$ Verdict & Report.
    - *Security Report Generation*: Report Scope $\rightarrow$ Time Horizon $\rightarrow$ Telemetry Aggregation $\rightarrow$ ReportLab PDF Build $\rightarrow$ Vault Persistence.
  - Preserved transparent demonstration sandbox disclosure banner on Family Protection.
- [x] **React Bits Pro Inspired Pastel Palette & Layered Atmosphere**:
  - Implemented layered CSS fixed radial gradients on `body` (ellipses at 8% 0%, 90% 12%, 55% 100% on `#F7F9FE`).
  - Defined full pastel token suite: Ice blue (`#E8F1FF`), Lavender (`#F0E8FF`), Soft pink (`#FCE8F5`), Mint (`#E5F7F5`), Warm peach (`#FFF2DF`), Cool grey (`#F2F5FA`), Purple accent (`#7952D6`), Pink accent (`#E66DB9`), Teal accent (`#0F9D91`).
- [x] **Hero Visual Upgrades (`GradientWaves` & `CrystalizedBall`)**:
  - Upgraded `GradientWaves` to light palette: pastel sky blue `#85B7FF`, soft lavender `#E2B6FC`, white highlights `#FFFFFF`, `lightMode={true}`, `speed={0.25}`.
  - Placed soft pink/lavender circular radial glow behind `CrystalizedBall` plasma orb.
  - Light hero surface (`linear-gradient(135deg, rgba(232, 241, 255, 0.92) 0%, rgba(240, 232, 255, 0.88) 45%, rgba(252, 232, 245, 0.85) 100%)`).
  - High-contrast typography: `#142B49` heading, `#334155` subtitle, crisp capsules, and primary blue gradient button.
- [x] **KPI & Metric Card Color Differentiation**:
  - Enhanced stat cards with 16px corner radius, soft elevation, and top accent borders.
  - Color-coded: Risk assessment (lavender `#7952D6`), Subsystems (blue `#175CD3`), Alerts (pink `#E66DB9`), Incidents (peach `#F59E0B`), Clean/Safe (mint `#0F9D91`).
- [x] **Category-Specific Module Page Headers**:
  - Upgraded `.module-banner-header` across all views with soft, category-specific gradients (Document, Face, Deepfake, Phishing, Identity, Payments, Account Security, Privacy, Risk, Alerts, Incidents, Evidence, Reports, Family, Settings, Diagnostics).
- [x] **Automated Testing, Verification & Multi-Viewport Acceptance**:
  - Executed full backend pytest regression suite: **313 passed of 313 tests (100% pass rate)** in 10m 26s.
  - Verified MySQL schema integrity: **38 of 38 tables verified** on both `idguard_db` and `idguard_test_db`.
  - Frontend production build: `npm --prefix frontend run build` completed in **5.17s with 0 errors and 0 warnings**.
  - Verified 5 responsive viewports via automated Chrome CDP testing: 1920x1080, 1440x900, 1024x768, 768x1024, and 390x844 with visual artifacts saved.
  - Comprehensive audit report authored in `docs/M16_3_INTERACTION_AUDIT.md`.

### Milestone 16.4: Page-by-Page Interaction Implementation & Sidebar Repair (Status: Complete)
- [x] **Immediate Bug — Sidebar Close & Responsive Rail Repair**:
  - Repaired desktop close button (`.sidebar-close-btn`): collapses 270px sidebar into an accessible 72px icon rail (`.app-sidebar.app-sidebar-collapsed`).
  - Added expand controls: expand chevron button in collapsed rail (`.sidebar-expand-btn`) and header hamburger toggle button (`.header-menu-toggle-btn`).
  - Wrapped rail navigation items in accessible `WarmTooltip` (`side="right"`) so collapsed icons display clear hover titles.
  - Maintained fluid flex workspace layout (`.app-main` flex: 1) adapting dynamically between 270px and 72px without content clipping.
  - Built accessible mobile drawer (<900px): slide-in left drawer (`.app-sidebar-mobile-open`), backdrop click dismissal, body scroll lock (`document.body.style.overflow = 'hidden'`), Escape key dismissal, and navigation auto-close.
- [x] **Page-by-Page Interactive Enhancements**:
  - *Document Verification*: Explicit remove document button (`Trash2`), `StatusMark` active neural progress indicator, `SpotlightCard` tamper score with `Counter`, expandable OCR and consistency accordions.
  - *Face Verification*: Explicit remove buttons for Document Portrait and Live Selfie (`Trash2`), `StatusMark` active biometric extraction, `SpotlightCard` cosine similarity gauge with FAR threshold visualizer, single top `WorkflowStepper`.
  - *Deepfake Detection*: Explicit remove file button, `StatusMark` active ViT/FFT status badge, `SpotlightCard` manipulation gauge with `Counter`, multi-quadrant inspection panels.
  - *Phishing Detection*: Real-time filter pills (All, Phishing, Suspicious, Safe) for scan history, `SpotlightCard` risk gauge, defanged sanitized target representation.
  - *Identity Exposure*: Interactive `SpotlightCard` metrics, monitored identifier management, breach remediation toggles, verified ownership gating.
  - *Payment Fraud*: Four `SpotlightCard` financial overview cards, 4 functional modals (Manual transaction, CSV batch import, Customer baseline inspector, Model diagnostics), 10-indicator forensic drawer.
  - *Account Security*: `SpotlightCard` device token cards, remote session revocation, cryptographic first-party device identifier token management, coarse browser profile distinction.
  - *Privacy Protection*: 11-broker catalogue with jurisdiction filters, automated statutory opt-out request generator, 3-stage consent revocation modal.
  - *Unified Risk Engine*: `SpotlightCard` 8-module coverage grid, `Counter` animated composite screening score, signal detail accordions, on-demand reassessment button.
  - *Incident & Evidence Centre*: Threat alert triage actions, incident creation and status progression, evidence vault on-demand SHA-256 integrity verification, 5-stage ReportLab security dossier generator `WorkflowStepper`.
  - *Family Protection*: Preserved prominent demonstration sandbox disclosure banner.
- [x] **Complete 68-Control Interaction Matrix**:
  - Authored comprehensive matrix `docs/M16_4_PAGE_INTERACTION_MATRIX.md` recording all 68 interactive controls across 15 views with strict status: `Working`, `Not working`, `Decorative`, `Demo only`, `Requires authentication` (0 non-working controls).
- [x] **Automated Browser Acceptance & Multi-Viewport Verification**:
  - Automated Chrome CDP headless test executed across 1440x900 (Desktop), 1024x768 (Tablet), and 390x844 (Mobile) in both Guest and Authenticated modes.
  - Verified desktop sidebar collapse/expand, mobile drawer open/close/scroll-lock, quick scanner execution, authentication flow, and view navigation.
  - 18 high-resolution screenshots captured and verified in `screenshots/`.
  - Production build clean: `npm --prefix frontend run build` completed in **3.71s with 0 errors**.

### Milestone 17: Complete UI Refinement using React Bits & Responsive Architecture (Status: Complete)
- [x] **Complete Light Design System Implementation**:
  - Standardized the entire platform on a strict light enterprise palette: Ice Blue (`#E8F1FF`), Lavender (`#F0E8FF`), Soft Pink (`#FCE8F5`), Mint (`#E5F7F5`), Warm Peach (`#FFF2DF`), Cool Grey (`#F2F5FA`), Navy (`#142B49`), Blue (`#175CD3`), Purple (`#7952D6`), Teal (`#0F9D91`).
  - Purged all conflicting dark neon and `slate-900`/`slate-800` card backgrounds across Account Security, Privacy Protection, and Incident Management.
  - Established high-contrast typography and subtle multi-stop radial pastel backgrounds in `frontend/src/index.css`.
- [x] **Comprehensive React Bits Component Integration (10 Free/Open-Source Components)**:
  - Audited and updated installed React Bits component defaults (`SpotlightCard.jsx`, `Stepper.jsx`, `AnimatedList.jsx`) to `theme="light"`.
  - `SpotlightCard`: Integrated on Dashboard KPIs, Monitored Identities, Risk Engine Coverage Grid, and Biometric Similarity cards.
  - `AnimatedList`: Configured with staggered physics for live alert inboxes, incident dossiers, and chronological account security event timelines.
  - `Counter`: Integrated live numerical animations on real statistics across Dashboard, Unified Risk, Identity Theft, and Payment Fraud (preserving `null` states).
  - `AnimatedContent` / `PageTransition`: Seamless route entrances and state transitions with GPU-accelerated motion easing.
  - `Magnet`: Applied spring physics on primary scanning and on-demand assessment buttons.
  - `Stepper` / `WorkflowStepper`: Configured guided multi-stage pipelines for document analysis, biometric verification, and report generation.
  - `StatusMark`: Spring-animated SVG marks for real-time scanning feedback and evidence vault hash verification.
  - `WarmTooltip`: Accessible hover guidance on collapsed 72px sidebar navigation rail and diagnostic parameters.
  - `GradientWaves` & `CrystalizedBall`: Preserved interactive canvas wave and 3D WebGL plasma orb in executive dashboard hero.
- [x] **Responsive Architecture Overhaul**:
  - Added `@media (max-width: 1024px)` collapsing `.module-two-col-layout` (`5fr 7fr`) to single column (`1fr`) with natural reading order across all 13 modules.
  - Added mobile stacking rules for sub-grids (`.reports-formats-grid`, `.face-comparison-layout`, `.checklist-grid`, etc.).
  - Deep-linking URL tab synchronization and popstate history navigation (`?tab=...`).
- [x] **Mandatory Statutory Disclosures & Compliance**:
  - Face Verification: Retained prominent disclosure *"Still-image face comparison only. Liveness is not verified."*
  - Deepfake Detection: Integrated explicit experimental forensic model and discrete keyframe sampling advisory banner.
  - Family Protection: Preserved prominent demonstration sandbox disclosure banner.
- [x] **Automated Browser Acceptance & Multi-Viewport Verification**:
  - Captured 24 automated headless Chrome screenshots across Desktop (1440x900), Tablet (1024x768), and Mobile (390x844) in `docs/screenshots/`.
  - Frontend production build clean: `npm --prefix frontend run build` completed in **5.26s with 0 errors and 0 warnings**.
  - Backend test regression: **313 of 313 tests passing (100% pass rate)**.
  - Authored comprehensive audit report in `docs/M17_FINAL_UI_AUDIT.md`.

### Milestone 17.1: Final UI Accuracy, Responsiveness and Performance Corrections (Status: Complete)
- [x] **Privacy Protection Legal Accuracy & Regression Guardrails**:
  - India DPDP: Enforced phased commencement date of May 13, 2027 under Notification G.S.R. 843(E) for Sections 11–17 and 6. Pre-commencement requests labeled as "Future DPDP Rights Preparation — Scheduled May 2027", `due_date = None`, `statutory_deadline_days = None`, `is_currently_enforceable = False`.
  - Rule 14(3) reasonable period not exceeding 90 days applied only upon statutory commencement strictly for grievances (not blanket 90 days on all requests).
  - GDPR Article 12(3) calendar month arithmetic with up to 2-month extension verified for complexity and high request volume.
  - Eradicated generic "30-day statutory response tracking" phrasing across documentation and UI; decoupled 30-day internal operational reminder.
  - Added regression test `test_m17_1_no_generic_30_day_statutory_deadlines` to `backend/tests/test_privacy_compliance_semantics.py` (11/11 passed).
- [x] **Face Verification Terminology Overhaul**:
  - In `frontend/src/views/FaceVerificationView.tsx`, systematically replaced "Live Selfie", "Consenting Selfie", and "User Selfie" with accurate still-image terminology: `Comparison Image`.
  - Preserved mandatory statutory disclosure: *"Still-image face comparison only. Liveness is not verified."*
  - Zero unsupported claims of active liveness detection or unverified biometric accuracy.
- [x] **Frontend Performance & Route-Level Code Splitting**:
  - Implemented asynchronous route-level dynamic imports with `React.lazy()` and `<Suspense>` across all 18 views in `App.tsx`.
  - Configured Vite `manualChunks` in `vite.config.ts` isolating `recharts`, `motion`, `gsap`, `ogl`, and `icons`.
  - Initial JavaScript bundle size plummeted from **830.99 kB to 93.70 kB (20.37 kB gzip)** — an **88.7% reduction** in initial load weight.
  - Retained strict TypeScript types with 0 errors and 0 broken animations.
- [x] **Comprehensive 45-Test Multi-Viewport Responsive Matrix**:
  - Automated Chrome headless acceptance testing executed across **ALL 15 core routes** under three standard viewports (1440×900 Desktop, 1024×768 Tablet, 390×844 Mobile).
  - **45 / 45 captures succeeded (100% pass rate)**, saved in `docs/screenshots/m17_1/`.
  - Verified zero horizontal overflow, touch-friendly mobile drawer, clean table wrapping, and adaptive button stacking.
- [x] **Final Verification Suite**:
  - Frontend production build clean: `npm --prefix frontend run build` completed in **4.30s with 0 errors and 0 warnings**.
  - Backend privacy test suite: **29 of 29 passed in 49.34s (100% pass rate)**.


---

## 3. Phased Future Milestones (Backend & Model Integrations)

### Milestone 15: Family Digital Identity Protection Network (Module 13)
- [ ] Multi-account network service (`/api/v1/family/networks`) allowing primary owners to invite members.
- [ ] Role-based parental and caregiver controls (Administrator, Monitored Account, Protected Child, Senior Shield).
- [ ] Child privacy safeguards and transparent cross-profile consent auditing.

### Milestone 16: Security Hardening, Academic Benchmarking & Packaging
- [ ] Full end-to-end integration test suite spanning all 13 modules.
- [ ] Static Application Security Testing (SAST) and OWASP vulnerability audit.
- [ ] Academic evaluation report comparing IDGuard detection models against baseline benchmarks.
- [ ] Production deployment Docker compose manifests and documentation.

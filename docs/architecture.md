# IDGuard System Architecture Specification
## AI-Powered Digital Identity Verification and Protection Platform

---

## 1. Executive Summary & Product Objective

**IDGuard** is an academic cybersecurity prototype designed to explore digital identity verification, suspicious content screening, fraud indicators, privacy workflows, and incident evidence packaging. It is **not** a commercially certified or production-ready security product.

The platform coordinates thirteen interconnected security modules through a deterministic, five-stage operational workflow:
$$\text{PREVENT} \longrightarrow \text{DETECT} \longrightarrow \text{ALERT} \longrightarrow \text{PROTECT} \longrightarrow \text{RECOVER}$$

### Core Value Propositions:
1. **Multimodal Verification**: Verifies identity documents, analyzes facial biometrics with liveness detection, and screens for deepfake / synthetic media manipulation.
2. **Proactive Threat Detection**: Evaluates deceptive URLs, phishing messages, QR codes, identity exposures across data breaches, and transaction velocity anomalies without harvesting raw banking credentials.
3. **Explainable AI (XAI)**: Synthesizes risk signals across eight security dimensions into a normalized 0–100 risk score accompanied by transparent feature attributions and calibrated confidence bounds.
4. **Actionable Response**: Translates raw detections into real-time threat alerts, interactive remediation checklists, and data-broker removal workflows.
5. **Forensic Integrity**: Preserves incident timelines, artifact metadata, and chain-of-custody checksums (SHA-256) for downloadable, tamper-evident evidence dossiers.
6. **Multi-Entity Governance**: Extends identity defense across family units and multi-profile accounts through transparent, role-based permission tiers and explicit consent protocols.

---

## 2. Architectural Pattern: Modular Monolithic Architecture

IDGuard is engineered using a **Modular Monolithic Architecture**. This architectural pattern was purposefully selected over microservices for the academic MVP and early commercial deployment. It maintains clean domain isolation and strict subsystem boundaries while eliminating distributed latency, network partitioning hazards, and complex service orchestration overhead.

```
+----------------------------------------------------------------------------------------------------+
|                                    IDGuard Client (Browser Layer)                                  |
|         React 18 + TypeScript + Vite 6 + Light Design System (React Bits + Lucide + Recharts)       |
|  - Hero Visuals: GradientWaves (2D canvas) + CrystalizedBall (3D WebGL via OGL)                    |
|  - Interactive Suite: SpotlightCard, Counter, AnimatedList, AnimatedContent, Magnet, Stepper,       |
|                       StatusMark, WarmTooltip                                                      |
|  - Global Architecture: PageTransition, InteractiveCard, AnimatedMetric, WorkflowStepper,          |
|                         Responsive single-column collapse (<=1024px) for all 13 modules            |
+--------------------------------------------------+-------------------------------------------------+
                                                   |
                                                   | Strict Typed REST / JSON Proxy (:5173 -> :5000)
                                                   v
+----------------------------------------------------------------------------------------------------+
|                                Flask REST API Gateway & Application Server                         |
|                             (Python 3.13 / Application Factory Pattern)                            |
+--------------------------------------------------+-------------------------------------------------+
| Modular Subsystems:                                                                                |
|  [01] Document Verification Service               [07] Account Security & Session Monitor          |
|  [02] Face Biometrics & Liveness Service          [08] Privacy Protection & Broker Auditor         |
|  [03] Deepfake Media Analysis Service             [09] Unified XAI Risk Synthesis Engine           |
|  [04] Phishing & Deceptive URL Scanner            [10] Real-Time Threat Alert Dispatcher           |
|  [05] Identity Exposure & Theft Monitor           [11] Incident Management & Evidence Preserver    |
|  [06] Payment Fraud Velocity Analyzer             [12] Dashboard Aggregation & Analytics           |
|                                                   [13] Family Protection Network Service           |
+-------------------------+------------------------------------------------+-------------------------+
                          |                                                |
                          v                                                v
+----------------------------------------------------+ +-----------------------------------------------+
|         AI Inference & Explanation Engine          | |          MySQL 8 Relational Database          |
|  - Feature Extractors (OCR, Lexical, Heuristics)   | |  - 38 Normalized Tables (InnoDB, utf8mb4)     |
|  - scikit-learn Classifiers (Phishing/Fraud)       | |  - Foreign Key Relational Integrity           |
|  - Spectral Artifact & Frequency Transformers      | |  - SHA-256 Tamper-Detection Fingerprints      |
|  - Attribution Engine (XAI Feature Weights)        | |  - Audit Logs & Immutable Chain of Custody    |
+----------------------------------------------------+ +-----------------------------------------------+
```

### Key Architectural Tenets:
- **Strict Decoupling**: The React frontend communicates strictly through typed RESTful JSON APIs, enabling independent testing, CI/CD automation, and future mobile client additions.
- **Fail-Safe Fallbacks**: In the absence of validated production AI weights, modules serve labeled synthetic demonstration telemetry and transparent mock simulations rather than unsupported claims of certainty.
- **Zero-Trust Input Handling**: All client inputs (files, URLs, text payloads, CSV transactions) undergo strict structural validation, sanitization, and cryptographic deduplication hashing before persistence.

---

## 3. The 5 Core Workflow Pillars

Every feature in IDGuard belongs to at least one of the five core cybersecurity workflow stages:

```mermaid
flowchart LR
    A["1. PREVENT<br>Reduce Exposure"] --> B["2. DETECT<br>Identify Threats"]
    B --> C["3. ALERT<br>Triage Notifications"]
    C --> D["4. PROTECT<br>Enforce Mitigations"]
    D --> E["5. RECOVER<br>Preserve Evidence"]
```

| Workflow Stage | Objective | Associated IDGuard Modules |
|:---|:---|:---|
| **1. PREVENT** | Reduce identity exposure, eliminate privacy vulnerabilities, enforce strong session hygiene, and prevent identity misuse before exploitation occurs. | Module 05 (Identity Theft), Module 07 (Account Security), Module 08 (Privacy Protection), Module 13 (Family Network) |
| **2. DETECT** | Ingest and analyze identity credentials, biometric samples, synthetic media, deceptive URLs, and suspicious transactions using heuristics and AI models. | Module 01 (Document Verification), Module 02 (Face Verification), Module 03 (Deepfake Detection), Module 04 (Phishing Detection), Module 06 (Payment Fraud) |
| **3. ALERT** | Synthesize multimodal findings, calculate transparent composite risk scores, and prioritize context-rich security notifications. | Module 09 (AI Risk Scoring / XAI), Module 10 (Real-Time Threat Alerts), Module 12 (Security Dashboard) |
| **4. PROTECT** | Provide step-by-step remediation playbooks, interactive checklists, session revocation controls, and data broker opt-out requests. | Module 04 (Phishing Actions), Module 07 (Session Revocation), Module 08 (Data Broker Opt-Out), Module 10 (Remediation Actions) |
| **5. RECOVER** | Preserve forensic evidence with SHA-256 hashes, maintain chronological incident investigation dossiers, and generate verifiable export packages. | Module 11 (Incident Management & Forensic Reports) |

---

## 4. Subsystem Decomposition & Component Specifications

The platform is structured into five distinct domain subsystems containing all thirteen mandatory modules:

### 4.1 Subsystem 1: Identity & Biometric Verification
- **Module 01: Document Verification & Tamper Analysis (Operational — Milestone 06.1)**
  - *Purpose*: Ingests and verifies Identity Documents, Educational Certificates, and Supporting Proofs uploaded as PDF, PNG, or JPG.
  - *Pipeline*: Client file dropzone $\rightarrow$ File size (10MB ceiling) & binary magic byte validation (`%PDF-`, PNG, JPEG) $\rightarrow$ Non-public storage with UUID filenames $\rightarrow$ Dual-tier OCR Extraction:
    - *Tier 1 (Native Vector PDFs)*: Fast-path vector text stream extraction via `pypdf`.
    - *Tier 2 (Scanned PDFs & Standalone Images)*: When native PDF text is sparse (< 50 chars), pages are rasterized at 2.0x scale via `pypdfium2` and OCR'd via `pytesseract`. Standalone images (JPG/PNG) are validated against dimension limits (150px–8000px), preprocessed (grayscale + autocontrast), and OCR'd with word-level recognition confidence (`ocr_confidence`).
    - *Image Forensics*: Resolution, contrast/brightness variance, EXIF/PNG chunk inspection for editing software (Photoshop, GIMP).
  - *Metric Decoupling*: Optical character recognition clarity (`ocr_confidence`, 0–100%) is strictly isolated from the document authenticity risk score (`risk_score`, 0–100%).
  - *Nomenclature & Forensics Integrity*: SHA-256 hashes are labeled strictly as cryptographic integrity checksums/digests. Editing software metadata is classified as "Suspicious Metadata Artifacts" indicating post-processing or template export, distinct from confirmed forgeries.
  - *Boundary*: Clearly differentiates algorithmic optical text extraction from official government certification of authenticity. Marks results as `INCONCLUSIVE` where OCR evidence or resolution is insufficient.
  - *Endpoints*: `GET /api/v1/documents/profiles`, `GET /api/v1/documents/ocr-status`, `POST /api/v1/documents/verify`, `GET /api/v1/documents/history`, `GET /api/v1/documents/<id>`, `GET /api/v1/documents/<id>/report`.
- **Module 02: Biometric Face Verification Engine (Operational — Milestone 07)**
  - *Purpose*: 1:1 facial biometric comparison between identity credential portrait photo and consenting user selfie.
  - *Pipeline*: Mandatory affirmative consent validation (`has_consent=true`) $\rightarrow$ Binary magic byte & dimension validation ($100\times 100$ to $5000\times 5000$) $\rightarrow$ Optical quality assessment (Laplacian blur variance $< 50$ marked blurry, illumination $40-220$, contrast stddev $\ge 25$) $\rightarrow$ Face detection & 5-point landmark localization via OpenCV Zoo YuNet ONNX model $\rightarrow$ Face count enforcement (strictly 1 face required per image; multiple or zero faces marked `inconclusive`) $\rightarrow$ 128-dimensional deep feature embedding extraction via OpenCV Zoo SFace ONNX model $\rightarrow$ Metric comparison using cosine similarity on unit hypersphere:
    - Cosine similarity $\ge 0.363$: `match_candidate` (verdict: `match`, calibrated for FAR $< 0.1\%$).
    - Cosine similarity $< 0.313$: `no_match` (verdict: `mismatch`).
    - Cosine similarity in $[0.313, 0.363)$ or optical quality failure: `inconclusive`.
  - *Metric Decoupling*: Cosine similarity is explicitly presented as geometric vector proximity, never as a mathematical probability of identity. Disclaims official government identity certification.
  - *Transparent Liveness Disclosure*: 2D photographic comparison is explicitly labeled `not_verified_still_image` ($0.0$ score) with an advisory explaining that still image analysis cannot evaluate presentation attacks (PAD / liveness).
  - *Biometric Ephemerality & Right to Erasure*: Zero permanent storage of raw facial images or 128-d biometric templates in MySQL or logs. Temp files are cleaned up immediately. Users can revoke and purge dossiers via `DELETE /api/v1/face/<id>`.
  - *Endpoints*: `GET /api/v1/face/model-status`, `POST /api/v1/face/verify`, `GET /api/v1/face/history`, `GET /api/v1/face/<id>`, `DELETE /api/v1/face/<id>`.
- **Module 03: Deepfake & Synthetic Media Detection**
  - *Purpose*: Detects AI-generated facial manipulations, GAN blending boundaries, and voice/video synthesis.
  - *Pipeline*: Media ingestion $\rightarrow$ Frame decomposition $\rightarrow$ Blinking cadence analysis $\rightarrow$ Fourier spectral artifact inspection $\rightarrow$ Uncertainty-bounded manipulation score.
  - *Boundary*: Explains synthetic indicators (e.g. eye reflection discrepancies, boundary warping) without claiming absolute certainty.

### 4.2 Subsystem 2: Threat Detection & Content Analysis
- **Module 04: Phishing & Deceptive Communication Detection**
  - *Purpose*: Scans suspicious URLs, SMS / email message text, and QR code image payloads.
  - *Pipeline*: Input sanitization $\rightarrow$ Deceptive Punycode resolution $\rightarrow$ Subdomain entropy calculation $\rightarrow$ QR payload decode $\rightarrow$ Risk scoring and playbook recommendation.
  - *Boundary*: Strict zero auto-open policy. URLs are rendered as inert, copyable sanitized text.
- **Module 05: Identity Theft & Exposure Monitoring**
  - *Purpose*: Tracks compromised credentials, exposed emails, and phone indicators across public and breach datasets.
  - *Pipeline*: Monitored asset registration $\rightarrow$ Non-secret matching against anonymized breach records $\rightarrow$ Impersonation flag calculation $\rightarrow$ Remediation steps.
  - *Boundary*: Only consent-based identity indicators are monitored. Never collects banking PINs, OTPs, or passwords.
- **Module 06: Payment Fraud Detection (Operational — Milestone 10)**
  - *Purpose*: Identifies anomalous financial transactions, velocity spikes, card-not-present fraud, impossible international travel, and duplicate charges without collecting banking credentials.
  - *Pipeline*: Manual single transaction entry & batch CSV upload ($\le 500$ rows) $\rightarrow$ Input validation $\rightarrow$ Customer baseline profiling ($\ge 5$ historical txs) $\rightarrow$ 10-indicator explainable rule engine $\rightarrow$ Unsupervised Isolation Forest (`sklearn.ensemble.IsolationForest`) multivariate anomaly screening $\rightarrow$ Calibrated composite risk scoring ($0-100$) $\rightarrow$ Triage review workflow (`unreviewed`, `flagged`, `cleared`, `escalated`) $\rightarrow$ Automated threat alert dispatch for High/Critical $\rightarrow$ Soft-deletion & downloadable audit ledger exports (CSV, JSON, TXT).
  - *Boundary*: Never requests or stores real credit card numbers, CVVs, debit card PINs, banking passwords, or SMS OTP codes. Strictly evaluates synthetic payment instrument identifiers. Risk scores represent statistical screening indices and do NOT execute real-time fund transfers or account blocks.

### 4.3 Subsystem 3: Account Telemetry & Privacy Governance
- **Authentication & Identity Access Management (Core IAM)**
  - *Password Security*: High-entropy Argon2id password hashing (`time_cost=2`, `memory_cost=65536` [64MB], `parallelism=1`, `hash_len=32`).
  - *Session Security*: Opaque, cryptographically random 32-byte tokens (`secrets.token_urlsafe(32)`). Only SHA-256 token hashes are persisted to MySQL `user_sessions`.
  - *Cookie Governance*: Transported via secure `HttpOnly`, `SameSite=Lax` cookies with strict 7-day lifecycles. Zero token storage in browser `localStorage`.
  - *CSRF Defense*: State-changing requests (`POST`, `PUT`, `DELETE`, `PATCH`) require matching `X-CSRF-Token` headers verified against session-bound cryptographic hashes.
  - *Abuse Mitigation*: Exponential rate limiting and automatic 15-minute account lockout after 5 consecutive failed login attempts.
  - *Role-Based Access Control (RBAC)*: Backend authorization enforcing roles (`user`, `admin`, `analyst`, `auditor`).
- **Module 07: Account Security Monitoring & Hardening (Operational — Milestones 12 & 12.1)**
  - *Purpose*: Monitors authentication telemetry, identifies suspicious access patterns and account takeover (ATO) indicators, distinguishes coarse browser profiles from 256-bit cryptographically secure first-party device identifier tokens without invasive client probing, manages active sessions with remote revocation, and computes calibrated explainable screening scores.
  - *Pipeline*: Coarse client User-Agent telemetry (`parse_coarse_user_agent`: browser family, version family, OS family, device category) + First-Party Device Identifier Tokens (`idguard_device_id` HttpOnly SameSite=Lax cookie, stored server-side solely as SHA-256 hashes in `user_device_identifiers`, 90-day expiry, revocable on demand, never acting as credentials) $\rightarrow$ Server-side keyed HMAC-SHA256 browser profile hashing $\rightarrow$ Immutable security event ledger logging (`account_security_events`) with complete authentication & session lifecycle tracking (`SESSION_CREATED`, `SESSION_RENEWED`, `SESSION_EXPIRED`, `LOGOUT`, `SESSION_REVOKED`, `ALL_SESSIONS_REVOKED`, `REVOKED_SESSION_REUSE`, `PASSWORD_CHANGED`, `AUTHZ_FAILURE`) + unauthenticated login failure tracking with HMAC correlation hash without account enumeration $\rightarrow$ Evidence-aware ATO rule engine with duplicate event suppression and overlap rules (`LOGIN_AFTER_MULTIPLE_FAILURES` superseding `MULTIPLE_FAILED_LOGINS`, `NEW_DEVICE_WITH_SENSITIVE_ACTION` suppressing standalone new device) $\rightarrow$ Timezone-aware off-hours analysis (01:00-05:00) using Python `zoneinfo.ZoneInfo` against configured IANA timezone (`users.timezone`) with full DST transition handling $\rightarrow$ Three-state screening score semantics (`Explainable Account Security Screening Score`, returning `risk_score: null`, `risk_tier: 'insufficient_data'`, `status: 'inconclusive'` for accounts with $<2$ logins; never displaying unevaluated accounts as Low Risk; evaluated baseline score = 0/100) $\rightarrow$ Automated threat alert dispatch for High/Critical $\rightarrow$ Active session management with remote individual and "Revoke All Other Sessions" controls $\rightarrow$ Default IP address masking (`***`) in UI and API with opt-in unmasking $\rightarrow$ Telemetry data retention policy (`ACCOUNT_SECURITY_RETENTION_DAYS = 90`) and pruning utility.
  - *Safeguards*: Changing IP alone or unseen device alone is recorded as a telemetry observation, never as standalone compromise; accounts are never automatically locked based solely on heuristic screening scores; zero client-side invasive probing (no canvas, WebGL, audio, font enumeration, or battery status); first-party device identifier tokens never act as authentication credentials; failed login attempts preserve opaque error messages without credential leakage.
  - *Endpoints*: `GET /api/v1/account-security/overview`, `GET /api/v1/account-security/activity`, `GET /api/v1/account-security/devices`, `GET /api/v1/account-security/device-tokens`, `POST /api/v1/account-security/device-tokens/<id>/revoke`, `GET /api/v1/account-security/timezone`, `POST /api/v1/account-security/timezone`, `GET /api/v1/account-security/alerts`, `POST /api/v1/account-security/alerts/<id>/read`, `GET /api/v1/account-security/score`, `GET /api/v1/account-security/sessions`, `POST /api/v1/account-security/sessions/revoke`, `POST /api/v1/account-security/sessions/revoke-all`.
- **Module 08: Privacy Protection Centre (Operational - Milestones 11 & 11.1)**
  - *Purpose*: Comprehensive digital footprint auditing, commercial data broker opt-out automation, statutory data rights requests (DPDP Act 2023, GDPR, CCPA), and third-party consent lifecycle management.
  - *Pipeline*: Personal Privacy Profile (masked identifiers, zero credentials) $\rightarrow$ Multi-source exposure evaluation (breach archive, public footprint, broker presence, consent drift) $\rightarrow$ 0–100 weighted privacy score $\rightarrow$ Jurisdiction-aware opt-out generator with mandatory user approval gate $\rightarrow$ Statutory rights notices with jurisdiction-aware statutory deadlines (DPDP Rule 14(3) 90-day grievance ceiling, GDPR Article 12(3) 1 calendar month + 2-month extension, CCPA 45 days) $\rightarrow$ Three-stage third-party consent revocation protocol (`internal_withdrawal_logged` $\rightarrow$ `request_dispatched` $\rightarrow$ `external_confirmed_withdrawn`).
  - *Guarantees*: Zero storage of passwords, PINs, or banking credentials; mandatory explicit consent gate; approval required before request dispatch; accurate phased statutory commencement handling (DPDP Act, 2023 Sections 11, 12, 13 & 6 commencement scheduled for 13 May 2027 per Notification G.S.R. 843(E), marked as advance preparation); California DROP accurately classified as a government deletion platform (California Delete Act SB 362) rather than a commercial broker; third-party processing never claimed stopped without external confirmation.

### 4.4 Subsystem 4: Intelligence, Scoring & Incident Recovery
- **Module 09: Unified Explainable Risk Assessment Engine (Evidence-Based Fusion v1)**
  - *Purpose*: Aggregates security signals across all 8 underlying detection and protection modules into an explainable, evidence-backed digital identity assessment (Policy `v1.0.0`, standardized as `Unified Identity Security Screening Score`).
  - *Weights & Formula*:
    $$\text{Risk}_{\text{composite}} = \min\left(100.0, \sum_{i=1}^{8} \left( \sum_{s \in \text{Signals}_i} \text{Contrib}(s) \cdot \text{Freshness}(s) \right) + \sum_{c \in \text{Correlations}} \text{Boost}(c)\right)$$
    Domain Max Base Weights: Phishing (20%), Identity Exposure (18%), Account Telemetry (15%), Biometric Discrepancy (12%), Synthetic Media (10%), Payment Anomalies (10%), Document Integrity (8%), Privacy Exposure (7%).
  - *Directly Linked vs. Temporal Correlation Rules*:
    - All 5 cross-module correlation rules demand direct cryptographic, database ID, or identifier evidence linkages. When direct linkage is verified, classify as `directly_linked_association` (`high` or `confirmed` confidence, full boost). When only temporal proximity exists without direct record linkage, classify strictly as `temporal_association` (`circumstantial` confidence, reduced boost ~35–40%).
    - `CR-DOC-FACE`: Altered document + facial biometric mismatch within 24h. Requires matching `face_verifications.document_verification_id == document_verifications.id` for directly linked association (+15.0 pts, confirmed); temporal proximity alone yields temporal association (+5.2 pts, circumstantial).
    - `CR-PHISH-ATO`: Phishing threat + account session anomaly within 48h. Requires target URL/indicators to contain active login email or recent `attempted_email` (+15.0 pts, high); unlinked yields temporal association (+6.0 pts, circumstantial).
    - `CR-BREACH-ATO`: Verified credential breach + login failure burst within 7d. Requires breached asset value to match user login email or `attempted_email` (+20.0 pts, confirmed); unlinked yields temporal association (+8.0 pts, circumstantial).
    - `CR-PAY-ATO`: Suspicious payment transaction + unseen device within 24h. Requires payment `device_reference` to match account security `device_fingerprint_hash` (+15.0 pts, high); unlinked yields temporal association (+6.0 pts, circumstantial).
    - `CR-MULTI-IDENTITY`: Impersonation incident + public privacy exposure within 30d. Requires impersonator handle/URL or platform to match monitored asset or username (+12.0 pts, high); unlinked yields temporal association (+4.8 pts, circumstantial).
    - All correlations persist rich audit metadata: `relationship_type`, `relationship_confidence_category`, `relationship_evidence`, `correlation_explanation`, and `contributing_event_ids`.
  - *Multi-State Coverage & Screening Semantics*:
    - Distinguishes 7 discrete module coverage states: `evaluated_actionable`, `evaluated_clean`, `never_assessed`, `inconclusive`, `unavailable`, `stale`, and `synthetic_only`.
    - Genuine coverage is strictly restricted to `evaluated_actionable` and `evaluated_clean` within the 90-day eligibility window.
    - State A (`insufficient_data`): When $<2$ modules meet genuine coverage $\rightarrow$ `risk_score = null` (rendered as `--/100`), `status = 'insufficient_data'`, never a false zero.
    - State B (`partial`): Genuine coverage from 2–4 modules $\rightarrow$ provisional screening score ($S \in [0, 100]$, `is_provisional = True`, amber badge) with explicit coverage gap disclosure.
    - State C (`evaluated`): Genuine coverage $\ge 5$ modules $\rightarrow$ full screening score ($S \in [0, 100]$, `is_provisional = False`, green badge). A 0/100 score strictly requires satisfied coverage with 0 actionable findings.
  - *4-Tier Freshness Degradation & Module Overrides*:
    - Tier 1 (Fresh, $< 30\text{d}$): Factor $1.00$ ($100\%$ weight).
    - Tier 2 (Aging, $30\text{d} \le t \le 90\text{d}$): Factor $0.70$ ($70\%$ weight).
    - Tier 3 (Decayed, $90\text{d} < t \le 180\text{d}$): Factor $0.20$ ($20\%$ weight, retained for historical context but flagged as inactive).
    - Tier 4 (Expired, $> 180\text{d}$): Factor $0.00$ ($0\%$ weight, completely excluded from score).
    - Module-specific override windows supported via `by_module` policy (e.g. `account_security` 14d/45d, `document_verification` 60d/180d).
  - *Experimental Signal Safeguards & Threat Alerts Integration*:
    - Experimental Vision Transformer (ViT) deepfake screening signals remain explicitly labeled `is_experimental = True` and alone cannot trigger `Critical` threat alerts (capped at `Warning`).
    - Alert severities map strictly to MySQL `threat_alerts.severity` ENUM (`critical`, `warning`, `info`, `safe`).
    - Deterministic deduplication via `ura_posture_{alert_sev}_{user_id}` prevents alert queue flood. Account lockout is never triggered solely by unified risk scores.
  - *Zero Raw Secrets*: No raw biometric vectors, card numbers, passwords, or document image bytes are copied into unified risk records. Synthetic demo breach data contributes strictly 0.00 points.
- **Module 10: Real-Time Threat Alerts Centre (Operational — Milestone 14)**
  - *Purpose*: Centralized, database-backed security notification triage and lifecycle management aggregating alerts across all eight detection modules and unified risk intelligence.
  - *Pipeline*: Normalized severity mapping (`critical`, `high`, `medium`, `low`, `informational`) $\rightarrow$ Deterministic deduplication via `deduplication_reference` $\rightarrow$ 6-stage lifecycle transitions (`new`, `acknowledged`, `investigating`, `resolved`, `false_positive`, `archived`) with immutable history logging in `alert_status_history` $\rightarrow$ Multi-module synchronization across Phishing, Identity Exposure, Payment Fraud, Account Security, Document Verification, Biometric Face Verification, Deepfake Screening, and Unified Risk $\rightarrow$ Direct promotion of triaged alerts to formal incident cases $\rightarrow$ Strict multi-tenant isolation.
  - *Endpoints*: `GET /api/v1/alerts/overview`, `GET /api/v1/alerts/sync`, `POST /api/v1/alerts/sync`, `GET /api/v1/alerts/<id>`, `POST /api/v1/alerts/<id>/acknowledge`, `POST /api/v1/alerts/<id>/investigate`, `POST /api/v1/alerts/<id>/resolve`, `POST /api/v1/alerts/<id>/false-positive`, `POST /api/v1/alerts/<id>/promote-to-incident`.
- **Module 11: Incident & Evidence Management (Operational — Milestone 14)**
  - *Part A (Formal Incident Case Management)*: Formal case file generation with unique identifiers (`IDG-INC-YYYYMMDD-XXXX`), master SHA-256 case state digest, 8-stage lifecycle transitions (`open`, `triaged`, `investigating`, `contained`, `resolved`, `false_positive`, `remediated`, `closed`), auditable multi-alert association enforcing explicit relationship semantics (`directly_linked_association` vs `temporal_association`), chronological forensic case timelines distinguishing event occurrence vs ingestion timestamps, and multi-tenant isolation.
  - *Part B (Tamper-Evident Private Evidence Vault)*: Secure private vault storage located outside web root (`storage/evidence_vault/<user_id>/<evidence_id>.json`), automatic SHA-256 integrity digest computation upon ingestion, on-demand physical-file-to-database integrity verification, access logging in `evidence_access_logs` (tracking views, downloads, verifications, and integrity outcomes), path traversal protection, and active incident deletion safeguards (preventing evidence deletion while linked to active `open`, `triaged`, `investigating`, or `contained` cases).
  - *Part C (Multi-Scope Security Report Generation)*: Server-side signed report generation across four distinct scopes (`alert`, `incident`, `unified_assessment`, `comprehensive_summary`) in ReportLab PDF, machine-readable JSON, and tabular CSV formats. Every generated PDF includes document metadata, generation timestamp, master SHA-256 integrity checksum, partial-coverage and experimental/synthetic signal disclosures, and truth-in-reporting disclaimers.
  - *Endpoints*: `GET/POST /api/v1/incidents/`, `GET /api/v1/incidents/<id>`, `POST /api/v1/incidents/<id>/transition`, `POST /api/v1/incidents/<id>/alerts`, `DELETE /api/v1/incidents/<id>/alerts/<alert_id>`, `GET /api/v1/incidents/<id>/timeline`, `POST /api/v1/incidents/<id>/timeline`, `GET /api/v1/evidence/overview`, `GET/POST /api/v1/evidence/sync`, `GET /api/v1/evidence/<id>`, `GET /api/v1/evidence/<id>/verify`, `GET /api/v1/evidence/<id>/download`, `DELETE /api/v1/evidence/<id>`, `GET/POST /api/v1/reports/generate`, `GET /api/v1/reports/history`, `GET /api/v1/reports/<id>`, `GET /api/v1/reports/<id>/download`.

### 4.5 Subsystem 5: Multi-Entity Governance & Dashboards
- **Module 12: Comprehensive Security Dashboard**
  - *Purpose*: Single-pane-of-glass operational interface with time window filters (`7d`, `14d`, `30d`, `90d`), Recharts threat timeline, key security KPIs, and a live 13-Module Health Matrix.
- **Module 13: Family Digital Identity Protection Network**
  - *Purpose*: Multi-profile protection network for families and small teams, offering granular permission tiers (Administrator, Monitored Account, Protected Child, Senior Shield).
  - *Boundary*: Explicit consent banners and age-appropriate protection policies.

---

## 5. End-to-End Data Flow

```mermaid
sequenceDiagram
    autonumber
    actor User as User / Analyst
    participant Frontend as React Client (Vite)
    participant Gateway as Flask REST Gateway
    participant AI as XAI / Detection Engine
    participant DB as MySQL 8 Database
    participant Storage as Forensic Artifacts

    User->>Frontend: Upload Document / Submit URL / Review Telemetry
    Frontend->>Frontend: Client Sanitization & SHA-256 Hashing
    Frontend->>Gateway: POST /api/v1/detect/scan (Payload + Hash)
    Gateway->>AI: Feature Extraction & Classification Pipeline
    AI-->>Gateway: Output Score, Uncertainty & XAI Attribution Factors
    Gateway->>DB: INSERT into scanned_artifacts & detections
    Gateway->>DB: Conditional: INSERT threat_alerts (if Risk > Threshold)
    Gateway-->>Frontend: JSON Response (Status, Score, Factors, Remediation)
    Frontend->>User: Render Visualized Verdict, Gauge & Action Buttons
    
    opt Incident Escalation & Report Export
        User->>Frontend: Export Evidence Package (Case #IDG-XXXX)
        Frontend->>Frontend: Compile Forensic Ledger & Compute Master Checksum
        Frontend-->>User: Download Signed Dossier (TXT / JSON / CSV)
    end
```

---

## 6. Product Requirements Traceability Matrix (PRTM)

The following matrix formally links all thirteen mandatory product modules to their respective workflow phase, frontend views, backend services, database entities, and test suites:

| Module ID | Module Name | Workflow Stage | Frontend View Component | Backend Service / Route | Database Table(s) | Verification Test | Status |
|:---|:---|:---|:---|:---|:---|:---|:---|
| **M01** | Document Verification | DETECT | `DocumentVerificationView.tsx` | `backend/app/services/document_service.py`<br>`POST /api/v1/documents/verify` | `document_verifications` | 23 tests (`test_documents.py`, `test_real_ocr_acceptance.py`) | **Operational (Tesseract OCR v5.5.3)** |
| **M02** | Face Verification | DETECT | `FaceVerificationView.tsx` | `backend/app/services/face_service.py`<br>`POST /api/v1/face/verify` | `face_verifications` | 16 tests (`test_face_verification.py`) | **Operational (YuNet + SFace ONNX)** |
| **M03** | Deepfake Detection | DETECT | `DeepfakeDetectionView.tsx` | `backend/app/services/deepfake_service.py`<br>`POST /api/v1/deepfake/analyze` | `deepfake_analyses` | 21 tests (`test_deepfake.py`, `test_deepfake_audit.py`) | **Operational (ViT-Base 2D Image Classifier + Heuristics + Audited Evaluation)** |
| **M04** | Phishing Detection | DETECT / PROTECT | `PhishingDetectionView.tsx` | `backend/app/services/phishing_service.py`<br>`POST /api/v1/phishing/scan` | `phishing_scans` | 15 tests (`test_phishing.py`) | **Operational (Rule-based XAI Engine)** |
| **M05** | Identity Theft Detection | PREVENT / DETECT | `IdentityTheftView.tsx` | `backend/app/services/identity_service.py`<br>`GET/POST /api/v1/identity/*` | `monitored_identities`<br>`identity_breach_records`<br>`impersonation_reports` | 15 tests (`test_identity_monitoring.py`) | **Operational (HIBP v3 Adapter + Synthetic Demo + Zero Raw Secrets)** |
| **M06** | Payment Fraud Detection | DETECT | `PaymentFraudView.tsx` | `backend/app/services/payment_fraud_detector.py`<br>`POST /api/v1/payments/*` | `payment_transactions` | 15 tests (`test_payment_fraud.py`) | **Operational (10-Indicator Heuristics + Isolation Forest + Customer Baselines)** |
| **M07** | Account Security Monitoring & Hardening | PREVENT / PROTECT | `AccountSecurityView.tsx` | `backend/app/services/account_security_service.py`<br>`GET/POST /api/v1/account-security/*` | `user_known_devices`<br>`user_device_identifiers`<br>`account_security_events`<br>`account_security_evaluations`<br>`user_sessions`<br>`users.timezone` | 33 tests (`test_account_security.py`, `test_account_security_hardening.py`) + 25 auth tests (`test_auth.py`) | **Operational (Coarse Profile vs 256-bit First-Party Device Tokens + 3-State Scoring Semantics + Evidence-Aware Deduplication + IANA Timezone Conversion + Session Lifecycle Tracking)** |
| **M08** | Privacy Protection | PREVENT / PROTECT | `PrivacyProtectionView.tsx` | `backend/app/services/privacy_service.py`<br>`GET/POST/DELETE /api/v1/privacy/*` | `privacy_profiles`<br>`data_brokers`<br>`privacy_assessments`<br>`privacy_removal_requests`<br>`privacy_rights_requests`<br>`privacy_consents`<br>`privacy_status_history` | 28 tests (`test_privacy_protection.py`, `test_privacy_legal_audit.py`, `test_privacy_compliance_semantics.py`) | **Operational (DPDP 2027 Phased Enforcement + GDPR Art. 12(3) + Granular Consent Lifecycle + Audited Broker Catalogue)** |
| **M09** | Unified Explainable Risk Assessment Engine | ALERT | `UnifiedRiskView.tsx`<br>`RiskAssessmentView.tsx` | `backend/app/services/unified_risk_service.py`<br>`GET/POST /api/v1/risk/*` | `risk_policy_versions`<br>`risk_assessments`<br>`unified_risk_signals`<br>`risk_assessment_evidence` | 57 tests (`test_unified_risk.py`) | **Operational (Evidence-Based Fusion v1, Policy v1.1.0, 8 Adapters, 4-Tier Freshness, Directly Linked vs Temporal Correlation Classification with Rich Metadata, 7-State Coverage Semantics, Experimental Alert Safeguards, Deduplicated Alerts)** |
| **M10** | Real-Time Threat Alerts | ALERT | `ThreatAlertsView.tsx`<br>`IncidentEvidenceView.tsx` | `backend/app/services/alert_service.py`<br>`GET/POST /api/v1/alerts/*` | `threat_alerts`<br>`alert_status_history` | 35 tests (`test_incident_evidence.py`) | **Operational (Normalized Severities, 6-Stage Lifecycle, Deduplication, Multi-Module Sync, Incident Promotion)** |
| **M11** | Incident & Evidence Mgmt | RECOVER | `IncidentManagementView.tsx`<br>`EvidenceReportsView.tsx`<br>`IncidentEvidenceView.tsx` | `backend/app/services/incident_service.py`<br>`backend/app/services/evidence_service.py`<br>`backend/app/services/report_service.py`<br>`GET/POST /api/v1/incidents/*`<br>`GET/POST/DELETE /api/v1/evidence/*`<br>`GET/POST /api/v1/reports/*` | `incidents`<br>`incident_alert_links`<br>`incident_timeline_events`<br>`evidence_records`<br>`evidence_access_logs`<br>`evidence_reports` | 35 tests (`test_incident_evidence.py`) | **Operational (IDG-INC-YYYYMMDD-XXXX Cases, Master SHA-256 Digest, 8-Stage Lifecycle, Evidence Vault, Access Logs, ReportLab PDF Dossiers & CSV/JSON Exports)** |
| **M12** | Comprehensive Security Dashboard & Navigation | ALL | `DashboardView.tsx`<br>`QuickScannerModal.tsx`<br>`Header.tsx`<br>`Sidebar.tsx` | `GET /api/v1/alerts/metrics`<br>`GET /api/v1/risk/overview`<br>`GET /api/v1/incidents/`<br>`POST /api/v1/phishing/scan`<br>`GET /api/v1/search` | Aggregation across all 38 normalized tables | 21 tests (`test_search.py`, `test_m16_integration.py`) | **Operational (Real-time telemetry aggregation, live Quick Threat Scanner, multi-tenant global search, dynamic unread alert counters, React Bits Pro pastel atmosphere, GradientWaves canvas & CrystalizedBall 3D WebGL plasma orb, 8 React Bits components, 7 shared interaction wrappers, gated guest preview mode, desktop 72px rail collapse with WarmTooltip hover, mobile responsive drawer with background scroll lock and Escape dismiss, 68-control interaction matrix)** |
| **M13** | Family Protection Network | PREVENT / PROTECT | `FamilyProtectionView.tsx` | Scheduled for Milestone 15 | `family_networks`<br>`family_members` | Scheduled for M15 | UI Demonstration / Backend Scheduled |

---

## 7. Safety, Compliance and Ethical Architecture Boundaries

IDGuard enforces non-negotiable security boundaries throughout its design:

1. **Biometric Ethics & Consent**: Biometric comparison (Module 02) cannot be invoked without explicit affirmative user consent. Raw biometric nodal points are analyzed ephemerally in memory; raw facial images are never permanently archived or monetized.
2. **Zero Raw Secrets Policy**: IDGuard will never request, store, or transmit banking passwords, PIN codes, debit card CVVs, or SMS/authenticator OTPs.
3. **Non-Executable Link Sanitization**: Phishing detection (Module 04) presents all scanned URLs as sanitized, unlinked text representations to prevent drive-by malware execution.
4. **Transparent Explainability & Uncertainty**: Risk algorithms must output confidence intervals (e.g. $88\% \pm 3\%$) and human-readable causal features. The platform is architecturally forbidden from claiming $100\%$ certainty or marketing unvalidated models as operational.
5. **Tamper-Evident Chain of Custody**: All evidence records, user session events, and incident files calculate SHA-256 cryptographic hashes upon ingestion to preserve forensic validity for legal or regulatory audits.

# IDGuard AI — Academic Digital Identity Verification & Cybersecurity Prototype

[![Python](https://img.shields.io/badge/Python-3.13-blue.svg)](https://python.org)
[![Flask](https://img.shields.io/badge/Flask-3.1-black.svg)](https://flask.palletsprojects.com/)
[![React](https://img.shields.io/badge/React-18.3-61DAFB.svg)](https://react.dev/)
[![TypeScript](https://img.shields.io/badge/TypeScript-5.7-blue.svg)](https://www.typescriptlang.org/)
[![Vite](https://img.shields.io/badge/Vite-6.0-646CFF.svg)](https://vitejs.dev/)
[![MySQL](https://img.shields.io/badge/MySQL-8.0-orange.svg)](https://www.mysql.com/)

> [!WARNING]
> **Academic Prototype Notice:** IDGuard is an academic cybersecurity research prototype developed for educational and demonstration purposes. It is **not** a commercially certified, externally audited, or production-ready security product and must not be relied upon as a substitute for certified identity verification, legal compliance advice, or enterprise security operations.

---

## 1. Project Overview

IDGuard explores a full-stack architecture uniting identity verification, synthetic media screening, phishing and fraud heuristics, account telemetry monitoring, privacy rights tracking, and forensic evidence packaging in a single web platform:

```text
PREVENT  --->  DETECT  --->  ALERT  --->  PROTECT  --->  RECOVER
```

- **Frontend:** React 18, TypeScript (strict), Vite 6, Tailwind CSS 4, Recharts, OGL WebGL, Lucide React, and open-source React Bits interactive components.
- **Backend:** Python 3.13, Flask 3.1 modular application factory, Argon2id password hashing, HttpOnly session cookies + CSRF validation, Flask-Limiter rate limiting, and Gunicorn/Waitress WSGI entry points.
- **Database:** MySQL 8.0+ relational schema (`database/schema.sql`) and 13 incremental migrations (`database/migrations/001` through `013`) spanning 38 normalized InnoDB tables.
- **Vision & Forensic Tooling:** OpenCV (`opencv-python-headless`), ONNX Runtime (`onnxruntime`), PyPDF (`pypdf`), PyPDFium2 (`pypdfium2`), Tesseract OCR (`pytesseract`), scikit-learn, and ReportLab PDF export.

---

## 2. Important Experimental Limitations & Disclosures

Before running or evaluating this prototype, note the following technical and legal boundaries:

1. **Liveness Is Not Verified from Still Images:**
   Module 02 performs 1:1 still-image facial comparison (YuNet detection + SFace cosine similarity). It explicitly marks liveness as `not_verified_still_image` (`score = 0.0`) and does **not** perform Presentation Attack Detection (PAD), depth sensing, or active challenge-response liveness checks.
2. **AI Screening Results Are Not Guaranteed Detection or Proof of Fraud:**
   - **Deepfake Screening (Module 03):** Combines a quantized Vision Transformer image classifier (`ViT-Base Patch16-224`) with heuristic FFT spectral, Error Level Analysis (ELA), boundary gradient, and metadata inspections. Video analysis uses bounded frame sampling without 3D spatiotemporal convolutions or audio deepfake analysis. Results represent provisional screening indicators—not proof of synthetic manipulation or confirmed forgery.
   - **OCR & Document Verification (Module 01):** Extracts text and checks heuristic consistency/metadata artifacts; it cannot authenticate official government documents.
   - **Phishing (Module 04) & Payment Fraud (Module 06):** Deterministic heuristic rules and an unsupervised Isolation Forest anomaly model provide explainable screening indicators rather than guaranteed detection.
   - **Unified Risk Engine (Module 09):** Produces an evidence-weighted *Unified Identity Security Screening Score* (`null` when coverage is insufficient), not a calibrated statistical probability of compromise.
3. **Privacy & Legal Workflows Require Independent Legal Review:**
   Module 08 models GDPR (Article 12(3) calendar-month deadlines), CCPA, and future India DPDP Act 2023 workflows (marking Sections 11–17 as advance preparation ahead of scheduled May 2027 commencement). Templates, checklists, and request trackers do not constitute legal advice, and logging an internal withdrawal intent does not stop external processing without third-party confirmation.
4. **External Integrations Status:**
   External third-party services are **not active unless explicitly configured and verified**:
   - **HaveIBeenPwned (Module 05):** An optional HIBP v3 adapter activates only when `HIBP_API_KEY` is provided. By default (`IDENTITY_DEMO_MODE=true`), identity exposure screening uses a clearly labeled synthetic demonstration provider.
   - **Data Broker Catalogue (Module 08):** Provides static reference guidance and California DROP informational context (`has_live_api_integration = False`); it does **not** transmit automated API opt-out requests to third-party brokers.
   - **Banking / Card Networks (Module 06):** Operates strictly on manual entries and uploaded CSV batches—no live financial institution or payment processor APIs are connected.
   - **Family Protection Network (Module 13):** Implemented as an interactive frontend demonstration sandbox (`FamilyProtectionView.tsx`) without multi-account backend synchronization.

---

## 3. Implemented Modules & Architecture

| Module | Workflow Stage | Primary Capabilities |
|:---|:---:|:---|
| **01. Document Verification** | DETECT | Native PDF text extraction (`pypdf`), rasterized PDF/image OCR fallback (`pypdfium2` + `pytesseract`), dimension/magic-byte checks, field consistency, metadata inspection, `.txt` report download |
| **02. Face Verification** | DETECT | Explicit biometric consent gate, optical quality checks (Laplacian sharpness, brightness, contrast), YuNet face/landmark detection, SFace 128-d cosine similarity comparison, zero embedding persistence, soft delete |
| **03. Deepfake Detection** | DETECT | Quantized ViT ONNX classifier, 2D FFT spectral & ELA heuristics, bounded MP4 frame sampling, separate `deepfake_evaluation.py` benchmark helper, Right to Erasure soft delete |
| **04. Phishing Detection** | DETECT / PROTECT | Rule-based URL, SMS, email, and QR payload analysis, Punycode/homoglyph inspection, urgency & credential-harvesting patterns, sanitized non-clickable URL display |
| **05. Identity Exposure** | PREVENT / DETECT | Monitored asset registry (email, domain, masked phone), ownership consent verification, opt-in HIBP v3 adapter or synthetic demo mode, remediation tracking, impersonation reporting |
| **06. Payment Fraud** | DETECT | Manual entry & batch CSV screening ($\le 500$ rows), 10-indicator rule heuristics, per-user historical baseline profiling, Isolation Forest anomaly scoring, analyst triage & CSV/JSON/TXT exports |
| **07. Account Security** | PREVENT / PROTECT | Coarse User-Agent profile detection (no invasive canvas/WebGL probing), HttpOnly `idguard_device_id` tokens, ATO heuristics, DST-aware IANA timezone off-hours checks, session revocation, masked IP defaults |
| **08. Privacy Protection** | PREVENT / PROTECT | Masked privacy profile, exposure scoring, broker reference catalogue, draft statutory notice helpers (GDPR/CCPA/DPDP 2027), 3-stage internal vs external consent withdrawal tracking |
| **09. Unified Risk Engine** | ALERT | Evidence-based fusion across 8 modules, 4-tier freshness decay, direct-link vs temporal-association rules, 7 module coverage states, capped experimental ViT alerts |
| **10. Threat Alerts** | ALERT | Multi-module alert synchronization, normalized severities, deterministic deduplication, 6-stage triage lifecycle, audit trail, promotion to formal incidents |
| **11. Incidents & Evidence Vault** | RECOVER | Case management (`IDG-INC-...`), master SHA-256 case digest, chronological timelines, private non-public evidence vault with SHA-256 integrity verification & access logs, ReportLab PDF/JSON/CSV reports |
| **12. Security Dashboard** | ALL | Telemetry overview, Recharts trend charts, Global Search (`GET /api/v1/search`), Quick Scanner modal, dynamic alert badges, responsive desktop/tablet/mobile layout |
| **13. Family Protection** | PREVENT / PROTECT | Interactive frontend demonstration sandbox showcasing role/consent concepts (no backend multi-user family persistence) |

---

## 4. Repository Structure

```text
IDGuard/
├── backend/
│   ├── app/
│   │   ├── api/                 # Flask REST blueprints (/api/health, /api/v1/*)
│   │   ├── models/weights/      # .gitkeep + gitignored .onnx weights via setup_models.py
│   │   ├── services/            # Detection engines, risk fusion, vault & MySQL repositories
│   │   ├── utils/               # Security decorators (@login_required, @csrf_protect) & validators
│   │   ├── __init__.py          # create_app() factory, ProxyFix, Limiter, CORS & error handlers
│   │   ├── config.py            # Development / Testing / Production configuration classes
│   │   ├── db.py                # PyMySQL connection helper & health probes
│   │   └── limiter.py           # Flask-Limiter setup
│   ├── scripts/
│   │   └── setup_models.py      # Downloads & SHA-256 verifies YuNet, SFace & ViT ONNX weights
│   ├── storage/                 # Gitignored runtime storage root (.gitkeep preserved)
│   ├── tests/                   # Pytest backend test suites & isolated testing DB fixture
│   ├── .env.example             # Safe backend environment template
│   ├── requirements.txt         # Runtime Python dependencies
│   ├── requirements-dev.txt     # Test & lint dependencies (pytest, flake8)
│   ├── run.py                   # Local Flask development entry point
│   └── wsgi.py                  # Production WSGI entry point
├── database/
│   ├── migrations/              # Incremental SQL migrations (001 through 013)
│   ├── schema.sql               # Base MySQL 8.0 relational schema (utf8mb4)
│   ├── init_db.py               # Initial schema & app-user provisioning helper
│   ├── run_migrations.py        # Idempotent migration runner for dev and test DBs
│   └── verify_database_integrity.py
├── frontend/
│   ├── src/
│   │   ├── components/          # UI primitives, layout shell, React Bits visual components
│   │   ├── context/             # React auth context
│   │   ├── services/            # Typed REST API client with CSRF cookie support
│   │   ├── types/               # TypeScript definitions across all modules
│   │   └── views/               # Route views & forensic workflows
│   ├── .env.example             # Safe frontend environment template
│   ├── package.json & package-lock.json
│   └── vite.config.ts           # Dev server & /api proxy to Flask (:5000)
├── docs/                        # Architecture specification, roadmap & technical audit reports
├── scripts/                     # Verification, runtime acceptance & audit utilities
├── tests/                       # Root API integration smoke test
├── .env.example                 # Root reference environment template
├── .dockerignore
├── .gitignore
├── Dockerfile
├── pytest.ini
└── wsgi.py
```

---

## 5. Installation & Local Setup

### Prerequisites
- **Python:** 3.13+ (note: `onnxruntime` prebuilt wheels currently target Python $\le$ 3.13)
- **Node.js & npm:** Node 20+ (Node 24 tested) and npm 10+
- **MySQL Server:** 8.0+
- **Tesseract OCR (Optional for image/scanned-PDF OCR):**
  - Windows: [UB-Mannheim Tesseract Installer](https://github.com/UB-Mannheim/tesseract/wiki) (default path `C:\Program Files\Tesseract-OCR\tesseract.exe`)
  - Debian/Ubuntu: `sudo apt-get install tesseract-ocr tesseract-ocr-eng`
  - Without Tesseract, native vector PDF extraction still operates and image scans fall back cleanly to physical metadata checks or `inconclusive` OCR status.

### Step 1: Clone & Configure Environment Variables

```bash
git clone https://github.com/antonyfigo-02/IDGuard-AI.git
cd IDGuard-AI
```

Copy the safe example templates and populate local credentials (never commit `.env` files):

```bash
# Windows PowerShell
Copy-Item backend\.env.example backend\.env
Copy-Item frontend\.env.example frontend\.env
```

Edit `backend\.env` with your local `DB_PASSWORD`, `SECRET_KEY`, and `TESSERACT_CMD` path if needed. Keep `TEST_DB_NAME=idguard_test_db` separate from `DB_NAME=idguard_db`.

### Step 2: Python Virtual Environment & Dependencies

```powershell
# Windows (inside project root)
py -3.13 -m venv backend\.venv
.\backend\.venv\Scripts\python.exe -m pip install --upgrade pip
.\backend\.venv\Scripts\pip.exe install -r backend\requirements-dev.txt
```

```bash
# macOS / Linux
python3.13 -m venv backend/.venv
source backend/.venv/bin/activate
pip install --upgrade pip
pip install -r backend/requirements-dev.txt
```

### Step 3: Download & Verify ONNX Model Weights (~120 MB total)

Model binaries are excluded from Git tracking. Download and SHA-256 verify YuNet, SFace, and the quantized ViT model using the setup script:

```bash
python backend/scripts/setup_models.py
```

Models downloaded and verified against upstream SHA-256 digests:
- `face_detection_yunet_2023mar.onnx` (OpenCV Zoo, MIT / Apache-2.0)
- `face_recognition_sface_2021dec.onnx` (OpenCV Zoo, Apache-2.0)
- `deepfake_detector_vit_v2_quantized.onnx` (Hugging Face `onnx-community`, Apache-2.0)

### Step 4: Initialize & Migrate MySQL Databases

Ensure MySQL 8 is running locally, set `MYSQL_ROOT_PASSWORD` in your shell if initializing via `init_db.py`, and run migrations `001`–`013`:

```bash
# Initialize idguard_db and idguard_test_db + least-privilege app user
MYSQL_ROOT_PASSWORD="<your_mysql_root_password>" python database/init_db.py

# Apply migrations 001–013 idempotently
python database/run_migrations.py

# Optional schema integrity check
python database/verify_database_integrity.py
```

### Step 5: Install Frontend Dependencies

```bash
npm --prefix frontend ci
```

### Step 6: Run Locally

Start the Flask backend and Vite frontend in separate terminals:

```bash
# Terminal 1 — Backend API (http://127.0.0.1:5000)
python backend/run.py

# Terminal 2 — Frontend Dev Server (http://localhost:5173)
npm --prefix frontend run dev
```

Visit `http://localhost:5173` in your browser. Vite proxies `/api/*` requests directly to `http://127.0.0.1:5000`.

---

## 6. Verification & Testing

- **Backend Tests (uses `TEST_DB_NAME=idguard_test_db` exclusively):**
  ```bash
  .\backend\.venv\Scripts\pytest.exe
  ```
- **Frontend TypeScript Check & Production Build:**
  ```bash
  npm --prefix frontend run build
  ```
- **Frontend Dependency Vulnerability Audit:**
  ```bash
  npm --prefix frontend audit
  ```

---

## 7. Security & Privacy Design Notes

- **Secret Isolation:** Real `.env`, `.env.local`, OIDC tokens, local storage artifacts, database dumps, virtual environments, and model `.onnx` binaries are excluded via `.gitignore`.
- **Auth & Session Hygiene:** Passwords use Argon2id; session tokens are 32-byte URL-safe random values stored server-side solely as SHA-256 digests in `user_sessions`; cookies use `HttpOnly` and `SameSite=Lax`; state-changing requests require session-bound `X-CSRF-Token` validation.
- **No Raw Credential Harvesting:** Payment fraud checks accept synthetic/reference fields only and never collect banking passwords, PINs, CVVs, or OTPs.
- **Biometric Data Minimization:** Face verification processes images ephemerally without storing 128-d embeddings or raw portrait files in MySQL, and supports user deletion (`DELETE /api/v1/face/<id>`).
- **Safe URL Display:** Scanned URLs in the phishing console are neutralized before storage/display to prevent accidental click-through execution.

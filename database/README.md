# IDGuard Database Architecture & Schema Documentation
## MySQL 8.0+ Relational Schema for Comprehensive 13-Module Cybersecurity Platform

---

## 1. Overview & Storage Engine Configuration

The IDGuard data tier is engineered for **MySQL 8.0+** using the **InnoDB** transactional storage engine. The schema guarantees relational integrity via foreign key constraints, optimizes high-velocity queries using targeted b-tree indexes, and enforces forensic non-repudiation using cryptographic SHA-256 integrity digests.

- **Default Character Set**: `utf8mb4` (Full 4-byte Unicode support for internationalized text, emojis, and forensic artifact ingestion).
- **Default Collation**: `utf8mb4_unicode_ci`.
- **Relational Integrity**: Cascading deletes for user-owned transient entities; `ON DELETE RESTRICT` / `SET NULL` for audit trails and forensic dossiers.
- **Forensic Checksums**: Column `sha256_hash` / `integrity_hash` / `file_sha256` ensures tamper detection across all uploaded artifacts and exported incident reports.

---

## 2. Table Directory by Domain Subsystem

The database comprises seventeen normalized tables structured into six domain subsystems corresponding to the platform's thirteen core modules:

```
                                  [ users ]
                                      │
            ┌─────────────────────────┼─────────────────────────┐
            ▼                         ▼                         ▼
    [ user_sessions ]         [ audit_logs ]          [ family_networks ]
            │                                                   │
            │                                                   ▼
            │                                           [ family_members ]
            ▼
┌────────────────────────────────────────────────────────────────────────────────────────┐
│                               OPERATIONAL MODULE ENTITIES                              │
├────────────────────────────┬─────────────────────────────┬─────────────────────────────┤
│ Identity Verification      │ Threat & Content Detection  │ Telemetry & Governance      │
│  - document_verifications  │  - phishing_scans           │  - payment_transactions     │
│  - face_verifications      │  - monitored_identities     │  - privacy_checklists       │
│  - deepfake_analyses       │  - identity_breach_records  │  - composite_risk_evals     │
└────────────────────────────┴─────────────────────────────┴─────────────────────────────┘
                                      │
                                      ▼
                        ┌───────────────────────────┐
                        │    Response & Forensics   │
                        │  - threat_alerts          │
                        │  - incidents              │
                        │  - evidence_reports       │
                        └───────────────────────────┘
```

---

## 3. Detailed Table Specifications

### 3.1 Subsystem 1: User Identity, Authentication & Auditing
- **`users`**: Master user records containing email, salted password hash, role (`user`, `analyst`, `admin`, `auditor`), MFA enrollment status, and account activity state.
- **`user_sessions`**: Active authenticated sessions tracking token hashes, device type, browser/OS user agents, client IP address, geolocation, Tor/suspicious access flags, and expiration timestamps.
- **`audit_logs`**: Tamper-resistant security log capturing operator actions, target resource types, IP address, and detailed JSON modification payloads.

### 3.2 Subsystem 2: Identity & Biometric Verification
- **`document_verifications`** *(Module 01)*: Records identity document scans (Passport, Driver's License, National ID). Stores file SHA-256 fingerprint, structured OCR extracted fields (excluding raw PINs), authenticity status (`verified`, `suspicious`, `altered`, `inconclusive`), confidence score, tamper artifact score, and consistency check matrices.
- **`face_verifications`** *(Module 02)*: Stores biometric face comparisons between ID portrait and selfie. Enforces `has_user_consent` boolean flag, similarity score, verdict (`match`, `mismatch`, `inconclusive`), liveness detection score, and 68-point landmark topology metadata. *Raw biometric image vectors are never permanently stored.*
- **`deepfake_analyses`** *(Module 03)*: Stores synthetic media inspection results for images and videos. Contains file SHA-256 digest, manipulation index, classification (`synthetic`, `authentic`, `uncertain`), Fourier spectral artifact measurements, and uncertainty-bounded explanations.

### 3.3 Subsystem 3: Threat Detection & Content Analysis
- **`phishing_scans`** *(Module 04)*: Records scanned URLs, suspicious messages, and decoded QR codes. Stores target SHA-256 hash, sanitized preview, threat category (`Deceptive URL`, `Credential Harvester`, `Brand Impersonation`, `Legitimate`), risk score, severity, structural indicator flags, and recommended remediation playbooks.
- **`monitored_identities`** *(Module 05)*: Tracks user-registered identity assets (email, domain, username, masked phone) under active surveillance. Tracks overall status (`monitored`, `at_risk`, `breached`), breach exposure counts, and impersonation alerts.
- **`identity_breach_records`** *(Module 05)*: Details individual breach disclosures linked to monitored assets. Stores breach source name, incident date, exposed data classes JSON, severity level, and user resolution state.

### 3.4 Subsystem 4: Payment Fraud & Privacy Governance
- **`payment_transactions`** *(Module 06)*: Financial transaction ledger for velocity and anomaly analysis. Stores transaction reference, amount, currency, merchant, processing channel (`card_not_present`, `pos_terminal`, `wire_transfer`, `peer_to_peer`), calculated fraud score, status (`flagged`, `cleared`, `under_review`), and risk flag attributes. *Zero banking passwords, PINs, or OTPs are permitted.*
- **`privacy_checklists`** *(Module 08)*: User privacy audits covering data brokers, public registries, and tracking telemetry. Contains item category, title, severity, remediation instructions, and interactive resolution status.

### 3.5 Subsystem 5: Risk Intelligence & Incident Response
- **`composite_risk_evaluations`** *(Module 09)*: Stores synthesized Explainable AI (XAI) risk scores (0.00 to 100.00). Contains classification level (`low`, `medium`, `high`, `critical`), 8-domain weighted contribution breakdown JSON, key attribution factors JSON, and statistical confidence intervals (`confidence_lower`, `confidence_upper`).
- **`threat_alerts`** *(Module 10)*: User threat notifications with severity tiers, module provenance, read/unread states, direct incident cross-references, and immediate action guidance.
- **`incidents`** *(Module 11 Part A)*: Security incident dossiers with unique case identifiers (`IDG-XXXX-XXXX`), severity rankings, assigned lead analyst, SHA-256 chain-of-custody checksum, and structured chronological timelines in JSON.
- **`evidence_reports`** *(Module 11 Part B)*: Exported forensic reports (PDF, JSON, CSV). Tracks generating user, storage file path, and digital integrity hash verifying that exported files remain unchanged.

### 3.6 Subsystem 6: Multi-Profile & Family Protection
- **`family_networks`** *(Module 13)*: Top-level multi-profile groups owned by a primary user account.
- **`family_members`** *(Module 13)*: Member profiles within a protection network. Stores member name, family relationship (`Self`, `Spouse`, `Teen`, `Child`, `Elderly Parent`), role-based permission tier (`Administrator`, `Monitored Account`, `Protected Child`, `Senior Shield`), health score, and explicit consent tracking.

---

## 4. Security & Compliance Principles in Database Design

1. **Zero Raw Secrets Policy**: Plaintext passwords, banking PINs, and OTP codes are strictly barred from all table schemas.
2. **Cryptographic Chain of Custody**: Scanned documents, deepfake media, phishing artifacts, and exported incident reports store deterministic SHA-256 hashes for non-repudiation.
3. **Data Anonymization**: Monitored phone numbers must be masked (e.g., `+1 (555) ***-8921`) before insertion into `monitored_identities`.
4. **Consent Recording**: Biometric and family governance tables mandate affirmative consent flags (`has_user_consent`, `consent_granted`) with audit logs.

---

## 5. Local MySQL Setup Instructions

To deploy the schema to your local MySQL 8 instance:

1. Open a terminal and log into your MySQL server:
   ```bash
   mysql -u root -p
   ```

2. Create the database and dedicated application user:
   ```sql
   CREATE DATABASE idguard_db CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
   CREATE USER 'idguard_user'@'localhost' IDENTIFIED BY 'your_secure_password';
   GRANT ALL PRIVILEGES ON idguard_db.* TO 'idguard_user'@'localhost';
   FLUSH PRIVILEGES;
   ```

3. Import the schema script:
   ```bash
   mysql -u idguard_user -p idguard_db < database/schema.sql
   ```

4. Verify that all 17 tables have been initialized:
   ```sql
   USE idguard_db;
   SHOW TABLES;
   ```

5. Configure `backend/.env` with your matching database credentials:
   ```env
   DB_HOST=127.0.0.1
   DB_PORT=3306
   DB_NAME=idguard_db
   DB_USER=idguard_user
   DB_PASSWORD=your_secure_password
   ```

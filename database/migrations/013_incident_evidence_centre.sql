-- =====================================================================
-- Migration 013: Unified Threat Alerts, Incident Management & Evidence Centre
-- Module 10 (Alerts & Triage) and Module 11 (Incidents & Evidence Preservation)
-- =====================================================================

-- 1. Threat Alerts Hardening
ALTER TABLE `threat_alerts`
ADD COLUMN `alert_id` VARCHAR(64) NULL AFTER `id`,
ADD COLUMN `source_alert_reference` VARCHAR(120) NULL AFTER `module_source`,
ADD COLUMN `alert_category` VARCHAR(100) NOT NULL DEFAULT 'threat_detection' AFTER `source_alert_reference`,
ADD COLUMN `normalized_severity` ENUM('critical', 'high', 'medium', 'low', 'informational') NOT NULL DEFAULT 'medium' AFTER `severity`,
ADD COLUMN `status` ENUM('new', 'acknowledged', 'investigating', 'resolved', 'false_positive', 'archived') NOT NULL DEFAULT 'new' AFTER `is_read`,
ADD COLUMN `evidence_references` JSON NULL AFTER `recommended_action`,
ADD COLUMN `related_incident_id` BIGINT UNSIGNED NULL AFTER `evidence_references`,
ADD COLUMN `acknowledged_at` TIMESTAMP NULL AFTER `read_at`,
ADD COLUMN `resolved_at` TIMESTAMP NULL AFTER `acknowledged_at`,
ADD COLUMN `resolution_notes` TEXT NULL AFTER `resolved_at`,
ADD COLUMN `deduplication_reference` VARCHAR(160) NULL AFTER `resolution_notes`,
ADD COLUMN `is_experimental` BOOLEAN NOT NULL DEFAULT FALSE AFTER `deduplication_reference`,
ADD COLUMN `is_synthetic` BOOLEAN NOT NULL DEFAULT FALSE AFTER `is_experimental`,
ADD COLUMN `updated_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP AFTER `is_synthetic`;

-- Add unique / index constraints on threat_alerts
ALTER TABLE `threat_alerts`
ADD UNIQUE KEY `uniq_threat_alerts_alert_id` (`alert_id`),
ADD KEY `idx_threat_alerts_status` (`status`),
ADD KEY `idx_threat_alerts_dedup` (`user_id`, `deduplication_reference`);

-- 2. Alert Status Transition History
CREATE TABLE IF NOT EXISTS `alert_status_history` (
    `id` BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    `alert_id` BIGINT UNSIGNED NOT NULL,
    `user_id` BIGINT UNSIGNED NOT NULL,
    `previous_status` VARCHAR(50) NOT NULL,
    `new_status` VARCHAR(50) NOT NULL,
    `actor` VARCHAR(100) NOT NULL DEFAULT 'user',
    `explanation` TEXT NULL,
    `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    KEY `idx_ash_alert` (`alert_id`),
    KEY `idx_ash_user` (`user_id`),
    CONSTRAINT `fk_ash_alert` FOREIGN KEY (`alert_id`) REFERENCES `threat_alerts` (`id`) ON DELETE CASCADE,
    CONSTRAINT `fk_ash_user` FOREIGN KEY (`user_id`) REFERENCES `users` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 3. Enhance Incidents Table
ALTER TABLE `incidents`
ADD COLUMN `category` VARCHAR(100) NOT NULL DEFAULT 'multiple_related_security_events' AFTER `title`,
ADD COLUMN `description` TEXT NULL AFTER `category`,
MODIFY COLUMN `status` ENUM('open', 'triaged', 'investigating', 'contained', 'resolved', 'false_positive', 'remediated', 'closed') NOT NULL DEFAULT 'open',
ADD COLUMN `related_alert_ids` JSON NULL AFTER `timeline`,
ADD COLUMN `contributing_modules` JSON NULL AFTER `related_alert_ids`,
ADD COLUMN `evidence_references` JSON NULL AFTER `contributing_modules`,
ADD COLUMN `first_observed_at` TIMESTAMP NULL AFTER `evidence_references`,
ADD COLUMN `last_activity_at` TIMESTAMP NULL AFTER `first_observed_at`,
ADD COLUMN `resolution_notes` TEXT NULL AFTER `last_activity_at`,
ADD COLUMN `updated_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP AFTER `created_at`;

-- 4. Incident Alert Links
CREATE TABLE IF NOT EXISTS `incident_alert_links` (
    `id` BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    `incident_id` BIGINT UNSIGNED NOT NULL,
    `alert_id` BIGINT UNSIGNED NOT NULL,
    `user_id` BIGINT UNSIGNED NOT NULL,
    `relationship_type` ENUM('directly_linked_association', 'temporal_association', 'unverified') NOT NULL DEFAULT 'directly_linked_association',
    `association_notes` TEXT NULL,
    `is_removed` BOOLEAN NOT NULL DEFAULT FALSE,
    `removal_reason` TEXT NULL,
    `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    `updated_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    UNIQUE KEY `uniq_inc_alert` (`incident_id`, `alert_id`),
    KEY `idx_ial_incident` (`incident_id`),
    KEY `idx_ial_alert` (`alert_id`),
    KEY `idx_ial_user` (`user_id`),
    CONSTRAINT `fk_ial_incident` FOREIGN KEY (`incident_id`) REFERENCES `incidents` (`id`) ON DELETE CASCADE,
    CONSTRAINT `fk_ial_alert` FOREIGN KEY (`alert_id`) REFERENCES `threat_alerts` (`id`) ON DELETE CASCADE,
    CONSTRAINT `fk_ial_user` FOREIGN KEY (`user_id`) REFERENCES `users` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 5. Incident Timeline Events
CREATE TABLE IF NOT EXISTS `incident_timeline_events` (
    `id` BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    `incident_id` BIGINT UNSIGNED NOT NULL,
    `user_id` BIGINT UNSIGNED NOT NULL,
    `event_type` VARCHAR(60) NOT NULL,
    `event_title` VARCHAR(255) NOT NULL,
    `event_description` TEXT NOT NULL,
    `source_module` VARCHAR(50) NULL,
    `event_occurred_at` TIMESTAMP NOT NULL,
    `event_ingested_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    `actor` VARCHAR(100) NOT NULL DEFAULT 'system',
    `metadata` JSON NULL,
    `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    KEY `idx_ite_incident` (`incident_id`, `event_occurred_at`),
    KEY `idx_ite_user` (`user_id`),
    CONSTRAINT `fk_ite_incident` FOREIGN KEY (`incident_id`) REFERENCES `incidents` (`id`) ON DELETE CASCADE,
    CONSTRAINT `fk_ite_user` FOREIGN KEY (`user_id`) REFERENCES `users` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 6. Central Evidence Records Table
CREATE TABLE IF NOT EXISTS `evidence_records` (
    `id` BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    `evidence_id` VARCHAR(64) NOT NULL UNIQUE,
    `user_id` BIGINT UNSIGNED NOT NULL,
    `incident_id` BIGINT UNSIGNED NULL,
    `source_module` VARCHAR(50) NOT NULL,
    `source_record_type` VARCHAR(60) NOT NULL,
    `source_record_id` VARCHAR(100) NOT NULL,
    `evidence_type` VARCHAR(60) NOT NULL,
    `title` VARCHAR(255) NOT NULL,
    `description` TEXT NULL,
    `original_filename` VARCHAR(255) NULL,
    `mime_type` VARCHAR(100) NOT NULL DEFAULT 'application/json',
    `file_size` BIGINT UNSIGNED NOT NULL DEFAULT 0,
    `sha256_checksum` VARCHAR(64) NOT NULL,
    `evidence_origin` ENUM('system_generated', 'user_submitted', 'externally_sourced', 'synthetic_demonstration', 'experimental_model_output') NOT NULL DEFAULT 'system_generated',
    `capture_timestamp` TIMESTAMP NOT NULL,
    `ingestion_timestamp` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    `created_by` VARCHAR(100) NOT NULL DEFAULT 'system',
    `verification_status` ENUM('verified', 'unverified', 'compromised', 'inconclusive') NOT NULL DEFAULT 'verified',
    `last_integrity_check_at` TIMESTAMP NULL,
    `last_integrity_outcome` ENUM('intact', 'checksum_mismatch', 'missing', 'unchecked') NOT NULL DEFAULT 'unchecked',
    `retention_status` ENUM('active', 'preservation_hold', 'scheduled_for_purge', 'purged') NOT NULL DEFAULT 'active',
    `retention_expires_at` TIMESTAMP NULL,
    `storage_reference` VARCHAR(255) NOT NULL,
    `evidence_payload` JSON NULL,
    `is_deleted` BOOLEAN NOT NULL DEFAULT FALSE,
    `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    `updated_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    KEY `idx_er_user` (`user_id`),
    KEY `idx_er_incident` (`incident_id`),
    KEY `idx_er_module` (`source_module`),
    KEY `idx_er_source` (`source_record_type`, `source_record_id`),
    KEY `idx_er_retention` (`retention_status`, `retention_expires_at`),
    CONSTRAINT `fk_er_user` FOREIGN KEY (`user_id`) REFERENCES `users` (`id`) ON DELETE CASCADE,
    CONSTRAINT `fk_er_incident` FOREIGN KEY (`incident_id`) REFERENCES `incidents` (`id`) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 7. Evidence Access Logs
CREATE TABLE IF NOT EXISTS `evidence_access_logs` (
    `id` BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    `evidence_id` BIGINT UNSIGNED NOT NULL,
    `user_id` BIGINT UNSIGNED NOT NULL,
    `action` ENUM('view', 'download', 'verify', 'attach_to_incident', 'delete') NOT NULL,
    `ip_address` VARCHAR(45) NULL,
    `user_agent` VARCHAR(255) NULL,
    `integrity_check_passed` BOOLEAN NULL,
    `details` TEXT NULL,
    `accessed_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    KEY `idx_eal_evidence` (`evidence_id`),
    KEY `idx_eal_user` (`user_id`),
    CONSTRAINT `fk_eal_evidence` FOREIGN KEY (`evidence_id`) REFERENCES `evidence_records` (`id`) ON DELETE CASCADE,
    CONSTRAINT `fk_eal_user` FOREIGN KEY (`user_id`) REFERENCES `users` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 8. Enhance Evidence Reports Table (Generated Security Reports)
ALTER TABLE `evidence_reports`
MODIFY COLUMN `incident_id` BIGINT UNSIGNED NULL,
ADD COLUMN `report_id` VARCHAR(64) NULL AFTER `id`,
ADD COLUMN `user_id` BIGINT UNSIGNED NULL AFTER `report_id`,
ADD COLUMN `report_scope` ENUM('alert', 'incident', 'unified_assessment', 'comprehensive_summary') NOT NULL DEFAULT 'incident' AFTER `user_id`,
ADD COLUMN `target_reference_id` VARCHAR(100) NULL AFTER `report_scope`,
ADD COLUMN `title` VARCHAR(255) NOT NULL DEFAULT 'IDGuard Security Report' AFTER `target_reference_id`,
ADD COLUMN `file_size` BIGINT UNSIGNED NOT NULL DEFAULT 0 AFTER `file_path`,
ADD COLUMN `download_count` INT UNSIGNED NOT NULL DEFAULT 0 AFTER `file_size`,
ADD COLUMN `status` ENUM('ready', 'generating', 'failed') NOT NULL DEFAULT 'ready' AFTER `download_count`,
ADD COLUMN `is_deleted` BOOLEAN NOT NULL DEFAULT FALSE AFTER `status`,
ADD COLUMN `report_metadata` JSON NULL AFTER `is_deleted`;

ALTER TABLE `evidence_reports`
ADD UNIQUE KEY `uniq_reports_report_id` (`report_id`),
ADD KEY `idx_reports_user` (`user_id`),
ADD KEY `idx_reports_scope` (`report_scope`);

-- 9. Seed Policy Version v1.1.0 (Directly Linked Association & Explicit Overrides)
UPDATE `risk_policy_versions` SET `is_active` = FALSE WHERE `version_tag` = 'v1.0.0';

INSERT INTO `risk_policy_versions` (
    `version_tag`, `policy_name`, `domain_weights`, `freshness_policy`, `correlation_rules`, `is_active`
) VALUES (
    'v1.1.0',
    'Unified Explainable Risk Assessment — Evidence-Based Fusion v1.1',
    '{
        "phishing_detection": 0.20,
        "identity_exposure": 0.18,
        "account_security": 0.15,
        "face_verification": 0.12,
        "deepfake_detection": 0.10,
        "payment_fraud": 0.10,
        "document_verification": 0.08,
        "privacy_protection": 0.07
    }',
    '{
        "fresh_days": 30,
        "aging_days": 90,
        "aging_degradation_factor": 0.70,
        "stale_days": 180,
        "stale_degradation_factor": 0.20,
        "max_historical_days": 180,
        "by_module": {
            "account_security": {
                "fresh_days": 14,
                "aging_days": 45,
                "stale_days": 45,
                "max_historical_days": 90
            },
            "payment_fraud": {
                "fresh_days": 14,
                "aging_days": 60,
                "stale_days": 60,
                "max_historical_days": 180
            },
            "document_verification": {
                "fresh_days": 60,
                "aging_days": 180,
                "stale_days": 180,
                "max_historical_days": 365
            },
            "face_verification": {
                "fresh_days": 60,
                "aging_days": 180,
                "stale_days": 180,
                "max_historical_days": 365
            },
            "phishing_detection": {
                "fresh_days": 30,
                "aging_days": 90,
                "stale_days": 90,
                "max_historical_days": 180
            },
            "identity_exposure": {
                "fresh_days": 30,
                "aging_days": 90,
                "stale_days": 90,
                "max_historical_days": 180
            },
            "deepfake_detection": {
                "fresh_days": 30,
                "aging_days": 90,
                "stale_days": 90,
                "max_historical_days": 180
            },
            "privacy_protection": {
                "fresh_days": 30,
                "aging_days": 90,
                "stale_days": 90,
                "max_historical_days": 180
            }
        }
    }',
    '[
        {
            "id": "CR-DOC-FACE",
            "name": "Document Alteration & Facial Mismatch Correlation",
            "required_modules": ["document_verification", "face_verification"],
            "window_hours": 24,
            "risk_boost": 15.0,
            "temporal_risk_boost": 5.2,
            "severity": "critical",
            "evidence_linkage_key": "document_verification_id",
            "description": "Altered or tampered identity document accompanied by biometric face mismatch within 24 hours. Directly linked when face verification explicitly references the document verification ID."
        },
        {
            "id": "CR-PHISH-ATO",
            "name": "Credential Harvesting & Account Takeover Sequence",
            "required_modules": ["phishing_detection", "account_security"],
            "window_hours": 48,
            "risk_boost": 15.0,
            "temporal_risk_boost": 6.0,
            "severity": "high",
            "evidence_linkage_key": "attempted_email",
            "description": "High or critical deceptive communication preceding suspicious authentication attempts. Directly linked when target URL or message payload targets the user account identifier."
        },
        {
            "id": "CR-BREACH-ATO",
            "name": "Verified Credential Breach & Attack Velocity",
            "required_modules": ["identity_exposure", "account_security"],
            "window_hours": 168,
            "risk_boost": 20.0,
            "temporal_risk_boost": 8.0,
            "severity": "critical",
            "evidence_linkage_key": "asset_value",
            "description": "Verified credential breach record followed by burst of authentication anomalies within 7 days. Directly linked when breached asset matches active account email."
        },
        {
            "id": "CR-PAY-ATO",
            "name": "Compromised Device & Financial Transaction Anomaly",
            "required_modules": ["payment_fraud", "account_security"],
            "window_hours": 24,
            "risk_boost": 15.0,
            "temporal_risk_boost": 6.0,
            "severity": "high",
            "evidence_linkage_key": "device_fingerprint_hash",
            "description": "High-risk financial transaction executed from a device associated with suspicious authentication events. Directly linked by matching device fingerprint hash."
        },
        {
            "id": "CR-MULTI-IDENTITY",
            "name": "Multi-Vector Identity Exposure & Impersonation Campaign",
            "required_modules": ["identity_exposure", "privacy_protection"],
            "window_hours": 720,
            "risk_boost": 12.0,
            "temporal_risk_boost": 4.8,
            "severity": "high",
            "evidence_linkage_key": "asset_value",
            "description": "Active impersonator report combined with elevated public digital footprint exposure. Directly linked when target platform or impersonator handle matches monitored identity assets."
        }
    ]',
    TRUE
);


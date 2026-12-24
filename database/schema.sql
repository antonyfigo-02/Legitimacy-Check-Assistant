-- =============================================================================
-- IDGuard — AI-Powered Digital Identity Verification & Protection Platform
-- Database: MySQL 8.0+
-- Character Set: utf8mb4 / Collation: utf8mb4_unicode_ci
-- Comprehensive 13-Module Relational Schema Specification
-- =============================================================================

CREATE DATABASE IF NOT EXISTS `idguard_db` 
  CHARACTER SET utf8mb4 
  COLLATE utf8mb4_unicode_ci;

USE `idguard_db`;

-- -----------------------------------------------------------------------------
-- 1. USER AUTHENTICATION & ACCESS CONTROL (SETTINGS & CORE)
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS `users` (
    `id` BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    `email` VARCHAR(255) NOT NULL UNIQUE,
    `password_hash` VARCHAR(255) NOT NULL,
    `full_name` VARCHAR(150) NOT NULL,
    `role` ENUM('user', 'analyst', 'admin', 'auditor') NOT NULL DEFAULT 'user',
    `mfa_enabled` BOOLEAN NOT NULL DEFAULT FALSE,
    `mfa_secret` VARCHAR(255) NULL,
    `is_active` BOOLEAN NOT NULL DEFAULT TRUE,
    `failed_login_attempts` INT UNSIGNED NOT NULL DEFAULT 0,
    `locked_until` TIMESTAMP NULL DEFAULT NULL,
    `last_login_at` TIMESTAMP NULL DEFAULT NULL,
    `password_changed_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    `preferences` JSON NULL,
    `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    `updated_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    INDEX `idx_users_email` (`email`),
    INDEX `idx_users_role` (`role`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS `user_sessions` (
    `id` BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    `user_id` BIGINT UNSIGNED NOT NULL,
    `session_token_hash` VARCHAR(64) NOT NULL UNIQUE,
    `csrf_token_hash` VARCHAR(64) NULL,
    `device_type` ENUM('desktop', 'mobile', 'tablet') NOT NULL DEFAULT 'desktop',
    `browser` VARCHAR(100) NULL,
    `os` VARCHAR(100) NULL,
    `ip_address` VARCHAR(45) NULL,
    `location` VARCHAR(150) NULL,
    `is_suspicious` BOOLEAN NOT NULL DEFAULT FALSE,
    `expires_at` TIMESTAMP NOT NULL,
    `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    `last_active_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    FOREIGN KEY (`user_id`) REFERENCES `users`(`id`) ON DELETE CASCADE,
    INDEX `idx_sessions_user` (`user_id`),
    INDEX `idx_sessions_hash` (`session_token_hash`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS `audit_logs` (
    `id` BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    `user_id` BIGINT UNSIGNED NULL,
    `action` VARCHAR(100) NOT NULL,
    `resource_type` VARCHAR(50) NOT NULL,
    `resource_id` BIGINT UNSIGNED NULL,
    `ip_address` VARCHAR(45) NULL,
    `details` JSON NULL,
    `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (`user_id`) REFERENCES `users`(`id`) ON DELETE SET NULL,
    INDEX `idx_audit_logs_user` (`user_id`),
    INDEX `idx_audit_logs_action` (`action`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- -----------------------------------------------------------------------------
-- 2. MODULE 01 — DOCUMENT VERIFICATION & OCR
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS `document_verifications` (
    `id` BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    `user_id` BIGINT UNSIGNED NOT NULL,
    `document_type` VARCHAR(50) NOT NULL,
    `verification_profile` ENUM('identity', 'educational', 'supporting') NOT NULL DEFAULT 'identity',
    `document_file_name` VARCHAR(255) NOT NULL,
    `file_format` VARCHAR(10) NOT NULL,
    `file_size_bytes` INT UNSIGNED NOT NULL DEFAULT 0,
    `file_sha256` VARCHAR(64) NOT NULL,
    `ocr_extracted_fields` JSON NOT NULL COMMENT 'Extracted metadata without sensitive PINs',
    `authenticity_status` ENUM('verified', 'suspicious', 'altered', 'inconclusive') NOT NULL,
    `risk_level` ENUM('low', 'medium', 'high', 'critical', 'inconclusive') NOT NULL DEFAULT 'inconclusive',
    `confidence_score` DECIMAL(5,2) NOT NULL,
    `ocr_quality_score` DECIMAL(5,2) NOT NULL DEFAULT 0.00,
    `tamper_artifact_score` DECIMAL(5,2) NOT NULL DEFAULT 0.00,
    `consistency_checks` JSON NOT NULL,
    `alteration_indicators` JSON NULL,
    `recommendations` JSON NULL,
    `explanation` TEXT NOT NULL,
    `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (`user_id`) REFERENCES `users`(`id`) ON DELETE CASCADE,
    INDEX `idx_doc_user` (`user_id`),
    INDEX `idx_doc_status` (`authenticity_status`),
    INDEX `idx_doc_profile` (`verification_profile`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- -----------------------------------------------------------------------------
-- 3. MODULE 02 — FACE BIOMETRICS & LIVENESS VERIFICATION
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS `face_verifications` (
    `id` BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    `user_id` BIGINT UNSIGNED NOT NULL,
    `document_verification_id` BIGINT UNSIGNED NULL,
    `has_user_consent` BOOLEAN NOT NULL DEFAULT FALSE,
    `similarity_score` DECIMAL(5,2) NOT NULL,
    `verdict` ENUM('match', 'mismatch', 'inconclusive') NOT NULL,
    `liveness_score` DECIMAL(5,2) NOT NULL,
    `facial_landmarks_count` INT UNSIGNED NOT NULL DEFAULT 68,
    `explanation` TEXT NOT NULL,
    `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (`user_id`) REFERENCES `users`(`id`) ON DELETE CASCADE,
    FOREIGN KEY (`document_verification_id`) REFERENCES `document_verifications`(`id`) ON DELETE SET NULL,
    INDEX `idx_face_user` (`user_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- -----------------------------------------------------------------------------
-- 4. MODULE 03 — DEEPFAKE & SYNTHETIC MEDIA DETECTION
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS `deepfake_analyses` (
    `id` BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    `user_id` BIGINT UNSIGNED NOT NULL,
    `media_type` ENUM('image', 'video') NOT NULL,
    `file_name` VARCHAR(255) NOT NULL,
    `file_sha256` VARCHAR(64) NOT NULL,
    `manipulation_score` DECIMAL(5,2) NOT NULL,
    `verdict` ENUM('synthetic', 'authentic', 'uncertain') NOT NULL,
    `confidence_score` DECIMAL(5,2) NOT NULL,
    `spectral_indicators` JSON NOT NULL,
    `explanation` TEXT NOT NULL,
    `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (`user_id`) REFERENCES `users`(`id`) ON DELETE CASCADE,
    INDEX `idx_deepfake_user` (`user_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- -----------------------------------------------------------------------------
-- 5. MODULE 04 — PHISHING & DECEPTIVE URL DETECTION
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS `phishing_scans` (
    `id` BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    `user_id` BIGINT UNSIGNED NULL,
    `scan_id` VARCHAR(64) NOT NULL UNIQUE,
    `input_type` ENUM('url', 'sms', 'email', 'qr_code') NOT NULL,
    `target_hash` VARCHAR(64) NOT NULL,
    `sanitized_input` TEXT NOT NULL,
    `threat_category` VARCHAR(100) NOT NULL,
    `risk_score` DECIMAL(5,2) NOT NULL,
    `classification` ENUM('Safe', 'Low', 'Medium', 'High', 'Critical', 'Inconclusive') NOT NULL,
    `severity` ENUM('critical', 'warning', 'info', 'safe') NOT NULL,
    `indicators` JSON NOT NULL,
    `recommended_actions` JSON NOT NULL,
    `explanation` TEXT NOT NULL,
    `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (`user_id`) REFERENCES `users`(`id`) ON DELETE SET NULL,
    INDEX `idx_phishing_user` (`user_id`),
    INDEX `idx_phishing_risk` (`risk_score`),
    INDEX `idx_phishing_scan_id` (`scan_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- -----------------------------------------------------------------------------
-- 6. MODULE 05 — IDENTITY THEFT & EXPOSURE MONITORING
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS `monitored_identities` (
    `id` BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    `user_id` BIGINT UNSIGNED NOT NULL,
    `asset_type` ENUM('email', 'domain', 'username', 'phone_masked') NOT NULL,
    `asset_value` VARCHAR(255) NOT NULL,
    `label` VARCHAR(100) NULL,
    `status` ENUM('monitored', 'at_risk', 'breached') NOT NULL DEFAULT 'monitored',
    `exposure_count` INT UNSIGNED NOT NULL DEFAULT 0,
    `impersonation_alerts_count` INT UNSIGNED NOT NULL DEFAULT 0,
    `last_audited_at` TIMESTAMP NULL,
    `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (`user_id`) REFERENCES `users`(`id`) ON DELETE CASCADE,
    UNIQUE KEY `uk_user_asset` (`user_id`, `asset_type`, `asset_value`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS `identity_breach_records` (
    `id` BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    `monitored_identity_id` BIGINT UNSIGNED NOT NULL,
    `breach_source` VARCHAR(200) NOT NULL,
    `breach_date` DATE NULL,
    `exposed_data_classes` JSON NOT NULL,
    `severity` ENUM('low', 'medium', 'high', 'critical') NOT NULL,
    `is_resolved` BOOLEAN NOT NULL DEFAULT FALSE,
    `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (`monitored_identity_id`) REFERENCES `monitored_identities`(`id`) ON DELETE CASCADE,
    INDEX `idx_breach_identity` (`monitored_identity_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- -----------------------------------------------------------------------------
-- 7. MODULE 06 — PAYMENT FRAUD & TRANSACTION VELOCITY
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS `payment_transactions` (
    `id` BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    `user_id` BIGINT UNSIGNED NOT NULL,
    `transaction_reference` VARCHAR(64) NOT NULL UNIQUE,
    `amount` DECIMAL(12,2) NOT NULL,
    `currency` VARCHAR(3) NOT NULL DEFAULT 'USD',
    `merchant` VARCHAR(150) NOT NULL,
    `channel` ENUM('card_not_present', 'pos_terminal', 'wire_transfer', 'peer_to_peer') NOT NULL,
    `fraud_score` DECIMAL(5,2) NOT NULL,
    `status` ENUM('flagged', 'cleared', 'under_review') NOT NULL,
    `risk_flags` JSON NULL,
    `transaction_timestamp` TIMESTAMP NOT NULL,
    `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (`user_id`) REFERENCES `users`(`id`) ON DELETE CASCADE,
    INDEX `idx_tx_user` (`user_id`),
    INDEX `idx_tx_fraud` (`fraud_score`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- -----------------------------------------------------------------------------
-- 8. MODULE 08 — PRIVACY PROTECTION & DATA BROKERS
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS `privacy_checklists` (
    `id` BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    `user_id` BIGINT UNSIGNED NOT NULL,
    `category` ENUM('data_broker', 'public_registry', 'browser_telemetry', 'app_permission') NOT NULL,
    `title` VARCHAR(200) NOT NULL,
    `severity` ENUM('critical', 'warning', 'info', 'safe') NOT NULL,
    `is_resolved` BOOLEAN NOT NULL DEFAULT FALSE,
    `description` TEXT NOT NULL,
    `remediation_steps` TEXT NOT NULL,
    `updated_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    FOREIGN KEY (`user_id`) REFERENCES `users`(`id`) ON DELETE CASCADE,
    INDEX `idx_privacy_user` (`user_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- -----------------------------------------------------------------------------
-- 9. MODULE 09 — AI-BASED UNIFIED RISK ENGINE
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS `composite_risk_evaluations` (
    `id` BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    `user_id` BIGINT UNSIGNED NOT NULL,
    `overall_score` DECIMAL(5,2) NOT NULL,
    `classification` ENUM('low', 'medium', 'high', 'critical') NOT NULL,
    `domain_scores` JSON NOT NULL COMMENT 'Scores and contributions for 8 domains',
    `key_attribution_factors` JSON NOT NULL,
    `confidence_lower` DECIMAL(5,2) NOT NULL,
    `confidence_upper` DECIMAL(5,2) NOT NULL,
    `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (`user_id`) REFERENCES `users`(`id`) ON DELETE CASCADE,
    INDEX `idx_risk_user` (`user_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- -----------------------------------------------------------------------------
-- 10. MODULE 10 — REAL-TIME THREAT ALERTS
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS `threat_alerts` (
    `id` BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    `user_id` BIGINT UNSIGNED NOT NULL,
    `title` VARCHAR(200) NOT NULL,
    `summary` TEXT NOT NULL,
    `severity` ENUM('critical', 'warning', 'info', 'safe') NOT NULL,
    `module_source` VARCHAR(50) NOT NULL,
    `is_read` BOOLEAN NOT NULL DEFAULT FALSE,
    `incident_reference` VARCHAR(50) NULL,
    `recommended_action` TEXT NOT NULL,
    `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    `read_at` TIMESTAMP NULL,
    FOREIGN KEY (`user_id`) REFERENCES `users`(`id`) ON DELETE CASCADE,
    INDEX `idx_alerts_user_read` (`user_id`, `is_read`),
    INDEX `idx_alerts_severity` (`severity`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- -----------------------------------------------------------------------------
-- 11. MODULE 11 — INCIDENTS, EVIDENCE & FORENSIC REPORTS
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS `incidents` (
    `id` BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    `user_id` BIGINT UNSIGNED NOT NULL,
    `incident_number` VARCHAR(50) NOT NULL UNIQUE,
    `title` VARCHAR(255) NOT NULL,
    `status` ENUM('open', 'investigating', 'remediated', 'closed') NOT NULL DEFAULT 'open',
    `severity` ENUM('critical', 'warning', 'info', 'safe') NOT NULL,
    `lead_analyst` VARCHAR(100) NOT NULL,
    `sha256_hash` VARCHAR(64) NOT NULL,
    `timeline` JSON NOT NULL,
    `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (`user_id`) REFERENCES `users`(`id`) ON DELETE CASCADE,
    INDEX `idx_incidents_user` (`user_id`),
    INDEX `idx_incidents_number` (`incident_number`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS `evidence_reports` (
    `id` BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    `incident_id` BIGINT UNSIGNED NOT NULL,
    `generated_by` BIGINT UNSIGNED NOT NULL,
    `report_format` ENUM('pdf', 'json', 'csv') NOT NULL DEFAULT 'pdf',
    `file_path` VARCHAR(255) NULL,
    `integrity_hash` VARCHAR(64) NOT NULL,
    `generated_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (`incident_id`) REFERENCES `incidents`(`id`) ON DELETE CASCADE,
    FOREIGN KEY (`generated_by`) REFERENCES `users`(`id`) ON DELETE CASCADE,
    INDEX `idx_reports_incident` (`incident_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- -----------------------------------------------------------------------------
-- 12. MODULE 13 — FAMILY PROTECTION NETWORK
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS `family_networks` (
    `id` BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    `owner_user_id` BIGINT UNSIGNED NOT NULL,
    `network_name` VARCHAR(100) NOT NULL,
    `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (`owner_user_id`) REFERENCES `users`(`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS `family_members` (
    `id` BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    `family_network_id` BIGINT UNSIGNED NOT NULL,
    `name` VARCHAR(150) NOT NULL,
    `relationship` ENUM('Self', 'Spouse', 'Teen', 'Child', 'Elderly Parent') NOT NULL,
    `permission_tier` ENUM('Administrator', 'Monitored Account', 'Protected Child', 'Senior Shield') NOT NULL,
    `health_score` DECIMAL(5,2) NOT NULL DEFAULT 100.00,
    `consent_granted` BOOLEAN NOT NULL DEFAULT TRUE,
    `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (`family_network_id`) REFERENCES `family_networks`(`id`) ON DELETE CASCADE,
    INDEX `idx_fam_network` (`family_network_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

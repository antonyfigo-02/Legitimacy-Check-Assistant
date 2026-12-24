-- =====================================================================
-- Migration 012: Unified Explainable AI Risk Assessment Engine (Module 09)
-- Creates risk_policy_versions, risk_assessments, unified_risk_signals, 
-- and risk_assessment_evidence.
-- Adds is_timezone_configured to users table for explicit timezone semantics.
-- =====================================================================

-- 1. Explicit timezone configuration flag on users
ALTER TABLE `users` 
ADD COLUMN `is_timezone_configured` BOOLEAN NOT NULL DEFAULT FALSE AFTER `timezone`;

-- 2. Risk Policy Versions
CREATE TABLE IF NOT EXISTS `risk_policy_versions` (
    `id` BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    `version_tag` VARCHAR(30) NOT NULL UNIQUE,
    `policy_name` VARCHAR(120) NOT NULL,
    `domain_weights` JSON NOT NULL,
    `freshness_policy` JSON NOT NULL,
    `correlation_rules` JSON NOT NULL,
    `is_active` BOOLEAN NOT NULL DEFAULT TRUE,
    `created_at` TIMESTAMP DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Seed initial policy version v1.0.0
INSERT INTO `risk_policy_versions` (
    `version_tag`, `policy_name`, `domain_weights`, `freshness_policy`, `correlation_rules`, `is_active`
) VALUES (
    'v1.0.0',
    'Unified Explainable Risk Assessment — Evidence-Based Fusion v1',
    '{
        "account_security": 0.20,
        "payment_fraud": 0.18,
        "identity_exposure": 0.18,
        "phishing_detection": 0.14,
        "document_verification": 0.10,
        "face_verification": 0.08,
        "deepfake_detection": 0.06,
        "privacy_protection": 0.06
    }',
    '{
        "tiers": {
            "fresh": {"max_days": 30, "factor": 1.0},
            "aging": {"max_days": 90, "factor": 0.70},
            "decayed": {"max_days": 180, "factor": 0.20},
            "expired": {"max_days": null, "factor": 0.0}
        },
        "fresh_days": 30,
        "aging_days": 90,
        "aging_degradation_factor": 0.70,
        "stale_days": 180,
        "stale_degradation_factor": 0.20,
        "max_historical_days": 180,
        "by_module": {
            "account_security": {"aging_days": 14, "stale_days": 45, "stale_degradation_factor": 0.15},
            "payment_fraud": {"aging_days": 30, "stale_days": 90, "stale_degradation_factor": 0.20},
            "document_verification": {"aging_days": 60, "stale_days": 180, "stale_degradation_factor": 0.50}
        }
    }',
    '[
        {
            "rule_id": "CR-DOC-FACE",
            "name": "Synthetic Document with Face Mismatch Anomaly",
            "modules": ["document_verification", "face_verification"],
            "window_hours": 24,
            "risk_boost": 15.0,
            "severity": "critical",
            "explanation": "Document verification flagged suspicious tampering/alteration within 24 hours of a biometric face comparison mismatch."
        },
        {
            "rule_id": "CR-PHISH-ATO",
            "name": "Phishing Incident followed by Account Anomaly",
            "modules": ["phishing_detection", "account_security"],
            "window_hours": 48,
            "risk_boost": 15.0,
            "severity": "high",
            "explanation": "Critical phishing interaction was detected followed by account security anomalies or new device activity within 48 hours."
        },
        {
            "rule_id": "CR-BREACH-ATO",
            "name": "Credential Exposure Correlated with Authentication Failure Burst",
            "modules": ["identity_exposure", "account_security"],
            "window_hours": 168,
            "risk_boost": 20.0,
            "severity": "critical",
            "explanation": "Verified external credential breach detected alongside repeated authentication failures or suspicious session access within 7 days."
        },
        {
            "rule_id": "CR-PAY-ATO",
            "name": "High-Risk Transaction from Anomalous Device Session",
            "modules": ["payment_fraud", "account_security"],
            "window_hours": 24,
            "risk_boost": 15.0,
            "severity": "critical",
            "explanation": "Payment fraud detection flagged high-risk or impossible travel transaction while account security logged concurrent suspicious session creation."
        },
        {
            "rule_id": "CR-MULTI-IDENTITY",
            "name": "Active Impersonation Report with Unresolved High-Severity Breach",
            "modules": ["identity_exposure", "privacy_protection"],
            "window_hours": 720,
            "risk_boost": 12.0,
            "severity": "high",
            "explanation": "User reported an active impersonation incident while multiple high-exposure breach or data broker records remain unaddressed."
        }
    ]',
    TRUE
) ON DUPLICATE KEY UPDATE `is_active` = TRUE;

-- 3. Risk Assessments Table
CREATE TABLE IF NOT EXISTS `risk_assessments` (
    `id` BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    `assessment_id` VARCHAR(64) NOT NULL UNIQUE,
    `user_id` BIGINT UNSIGNED NOT NULL,
    `status` ENUM('evaluated', 'partial', 'insufficient_data') NOT NULL,
    `risk_score` DECIMAL(5,2) NULL,
    `risk_tier` ENUM('low', 'moderate', 'high', 'critical', 'insufficient_data') NOT NULL,
    `policy_version` VARCHAR(30) NOT NULL,
    `coverage_summary` JSON NOT NULL,
    `domain_breakdown` JSON NOT NULL,
    `key_findings` JSON NOT NULL,
    `correlations` JSON NOT NULL,
    `recommendations` JSON NOT NULL,
    `summary_narrative` TEXT NOT NULL,
    `total_signals_analyzed` INT UNSIGNED NOT NULL DEFAULT 0,
    `total_active_threats` INT UNSIGNED NOT NULL DEFAULT 0,
    `evaluated_at` TIMESTAMP NOT NULL,
    `created_at` TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    INDEX `idx_risk_assessments_user_eval` (`user_id`, `evaluated_at`),
    INDEX `idx_risk_assessments_status` (`user_id`, `status`),
    CONSTRAINT `fk_risk_assessments_user` FOREIGN KEY (`user_id`) REFERENCES `users` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 4. Unified Risk Signals Table
CREATE TABLE IF NOT EXISTS `unified_risk_signals` (
    `id` BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    `signal_id` VARCHAR(64) NOT NULL UNIQUE,
    `assessment_id` VARCHAR(64) NOT NULL,
    `user_id` BIGINT UNSIGNED NOT NULL,
    `source_module` VARCHAR(50) NOT NULL,
    `source_service` VARCHAR(80) NOT NULL,
    `source_record_type` VARCHAR(60) NOT NULL,
    `source_record_id` VARCHAR(64) NOT NULL,
    `signal_category` VARCHAR(60) NOT NULL,
    `signal_name` VARCHAR(100) NOT NULL,
    `severity` ENUM('informational', 'low', 'medium', 'high', 'critical') NOT NULL,
    `signal_status` ENUM('actionable', 'informational', 'inconclusive', 'historical', 'synthetic', 'unavailable', 'stale') NOT NULL,
    `raw_score` DECIMAL(8,4) NULL,
    `measurement_type` VARCHAR(50) NOT NULL,
    `measurement_direction` ENUM('higher_is_risk', 'higher_is_safe') NOT NULL DEFAULT 'higher_is_risk',
    `score_contribution` DECIMAL(5,2) NOT NULL DEFAULT 0.00,
    `is_synthetic` BOOLEAN NOT NULL DEFAULT FALSE,
    `is_experimental` BOOLEAN NOT NULL DEFAULT FALSE,
    `evidence_references` JSON NOT NULL,
    `explanation` TEXT NOT NULL,
    `observed_at` TIMESTAMP NOT NULL,
    `created_at` TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    INDEX `idx_signals_assessment` (`assessment_id`),
    INDEX `idx_signals_user_module` (`user_id`, `source_module`),
    INDEX `idx_signals_source_record` (`source_record_id`),
    CONSTRAINT `fk_signals_assessment` FOREIGN KEY (`assessment_id`) REFERENCES `risk_assessments` (`assessment_id`) ON DELETE CASCADE,
    CONSTRAINT `fk_signals_user` FOREIGN KEY (`user_id`) REFERENCES `users` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 5. Risk Assessment Evidence (Correlations & Chains) Table
CREATE TABLE IF NOT EXISTS `risk_assessment_evidence` (
    `id` BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    `correlation_id` VARCHAR(64) NOT NULL UNIQUE,
    `assessment_id` VARCHAR(64) NOT NULL,
    `user_id` BIGINT UNSIGNED NOT NULL,
    `correlation_rule_id` VARCHAR(50) NOT NULL,
    `rule_title` VARCHAR(150) NOT NULL,
    `severity` ENUM('low', 'medium', 'high', 'critical') NOT NULL,
    `risk_boost` DECIMAL(5,2) NOT NULL DEFAULT 0.00,
    `contributing_modules` JSON NOT NULL,
    `contributing_signal_ids` JSON NOT NULL,
    `evidence_references` JSON NOT NULL,
    `explanation` TEXT NOT NULL,
    `created_at` TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    INDEX `idx_evidence_assessment` (`assessment_id`),
    INDEX `idx_evidence_user_rule` (`user_id`, `correlation_rule_id`),
    CONSTRAINT `fk_evidence_assessment` FOREIGN KEY (`assessment_id`) REFERENCES `risk_assessments` (`assessment_id`) ON DELETE CASCADE,
    CONSTRAINT `fk_evidence_user` FOREIGN KEY (`user_id`) REFERENCES `users` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

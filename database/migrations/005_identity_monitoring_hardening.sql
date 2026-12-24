-- =============================================================================
-- Migration 005: Identity Exposure & Impersonation Monitoring Hardening
-- Adds HMAC fingerprinting, masked display values, verification workflow,
-- consent tracking, exposure score metrics, breach source attribution,
-- remediation tracking, soft-deletion, and the impersonation_reports table.
-- =============================================================================

-- 1. Hardening monitored_identities table
ALTER TABLE `monitored_identities`
    ADD COLUMN `identity_fingerprint` VARCHAR(64) NULL AFTER `asset_value`,
    ADD COLUMN `masked_value` VARCHAR(255) NULL AFTER `identity_fingerprint`,
    ADD COLUMN `verification_token` VARCHAR(64) NULL AFTER `masked_value`,
    ADD COLUMN `verification_status` ENUM('pending', 'verified', 'rejected') NOT NULL DEFAULT 'pending' AFTER `verification_token`,
    ADD COLUMN `verified_at` TIMESTAMP NULL DEFAULT NULL AFTER `verification_status`,
    ADD COLUMN `monitoring_consent` BOOLEAN NOT NULL DEFAULT FALSE AFTER `verified_at`,
    ADD COLUMN `current_exposure_score` DECIMAL(5,2) NOT NULL DEFAULT 0.00 AFTER `exposure_count`,
    ADD COLUMN `deleted_at` TIMESTAMP NULL DEFAULT NULL AFTER `last_audited_at`;

ALTER TABLE `monitored_identities`
    ADD INDEX `idx_monitored_user_deleted` (`user_id`, `deleted_at`),
    ADD INDEX `idx_monitored_fingerprint` (`identity_fingerprint`);

-- 2. Hardening identity_breach_records table
ALTER TABLE `identity_breach_records`
    ADD COLUMN `exposure_id` VARCHAR(64) NULL AFTER `id`,
    ADD COLUMN `source_type` ENUM('provider_verified', 'synthetic_demo', 'user_reported') NOT NULL DEFAULT 'synthetic_demo' AFTER `exposure_id`,
    ADD COLUMN `provider_name` VARCHAR(100) NOT NULL DEFAULT 'Synthetic Demonstration Provider' AFTER `source_type`,
    ADD COLUMN `provider_reference` VARCHAR(150) NULL AFTER `provider_name`,
    ADD COLUMN `remediation_status` ENUM('unresolved', 'in_progress', 'resolved', 'ignored') NOT NULL DEFAULT 'unresolved' AFTER `is_resolved`,
    ADD COLUMN `remediation_notes` TEXT NULL AFTER `remediation_status`,
    ADD COLUMN `resolved_at` TIMESTAMP NULL DEFAULT NULL AFTER `remediation_notes`,
    ADD COLUMN `raw_details` JSON NULL AFTER `resolved_at`,
    ADD COLUMN `deleted_at` TIMESTAMP NULL DEFAULT NULL AFTER `created_at`;

ALTER TABLE `identity_breach_records`
    ADD UNIQUE INDEX `idx_breach_exposure_id` (`exposure_id`),
    ADD INDEX `idx_breach_source_type` (`source_type`),
    ADD INDEX `idx_breach_remediation` (`remediation_status`);

-- 3. Create impersonation_reports table
CREATE TABLE IF NOT EXISTS `impersonation_reports` (
    `id` BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    `report_id` VARCHAR(64) NOT NULL UNIQUE,
    `user_id` BIGINT UNSIGNED NOT NULL,
    `monitored_identity_id` BIGINT UNSIGNED NULL,
    `target_platform` VARCHAR(100) NOT NULL,
    `impersonator_handle_url` VARCHAR(255) NOT NULL,
    `evidence_notes` TEXT NOT NULL,
    `status` ENUM('submitted', 'investigating', 'action_taken', 'dismissed') NOT NULL DEFAULT 'submitted',
    `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    `deleted_at` TIMESTAMP NULL DEFAULT NULL,
    FOREIGN KEY (`user_id`) REFERENCES `users`(`id`) ON DELETE CASCADE,
    FOREIGN KEY (`monitored_identity_id`) REFERENCES `monitored_identities`(`id`) ON DELETE SET NULL,
    INDEX `idx_impersonation_user` (`user_id`, `created_at`),
    INDEX `idx_impersonation_status` (`status`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;


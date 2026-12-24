-- =============================================================================
-- Migration 006: Payment Fraud Detection & Transaction Velocity Hardening
-- Adds analysis identifier, merchant category, geographic metadata, card-present flag,
-- device reference, payment method, risk classification, structured findings JSON,
-- observed facts JSON, review workflows, and soft-deletion for Module 06.
-- =============================================================================

ALTER TABLE `payment_transactions`
    ADD COLUMN `analysis_id` VARCHAR(64) NULL AFTER `id`,
    ADD COLUMN `merchant_category` VARCHAR(100) NOT NULL DEFAULT 'general_retail' AFTER `merchant`,
    ADD COLUMN `country_code` VARCHAR(10) NOT NULL DEFAULT 'US' AFTER `merchant_category`,
    ADD COLUMN `is_card_present` BOOLEAN NOT NULL DEFAULT FALSE AFTER `country_code`,
    ADD COLUMN `device_reference` VARCHAR(100) NULL AFTER `is_card_present`,
    ADD COLUMN `payment_method` VARCHAR(50) NOT NULL DEFAULT 'credit_card' AFTER `device_reference`,
    ADD COLUMN `classification` ENUM('low', 'medium', 'high', 'critical', 'inconclusive') NOT NULL DEFAULT 'low' AFTER `fraud_score`,
    ADD COLUMN `detection_findings` JSON NULL AFTER `risk_flags`,
    ADD COLUMN `observed_facts` JSON NULL AFTER `detection_findings`,
    ADD COLUMN `recommended_actions` JSON NULL AFTER `observed_facts`,
    ADD COLUMN `explanation` TEXT NULL AFTER `recommended_actions`,
    ADD COLUMN `review_status` ENUM('unreviewed', 'flagged', 'cleared', 'escalated') NOT NULL DEFAULT 'unreviewed' AFTER `status`,
    ADD COLUMN `reviewer_notes` TEXT NULL AFTER `review_status`,
    ADD COLUMN `reviewed_at` TIMESTAMP NULL DEFAULT NULL AFTER `reviewer_notes`,
    ADD COLUMN `deleted_at` TIMESTAMP NULL DEFAULT NULL AFTER `created_at`;

ALTER TABLE `payment_transactions`
    ADD UNIQUE INDEX `idx_tx_analysis_id` (`analysis_id`),
    ADD INDEX `idx_tx_user_created` (`user_id`, `created_at`),
    ADD INDEX `idx_tx_user_deleted` (`user_id`, `deleted_at`),
    ADD INDEX `idx_tx_classification` (`classification`),
    ADD INDEX `idx_tx_review_status` (`review_status`),
    ADD INDEX `idx_tx_reference` (`user_id`, `transaction_reference`);

-- Drop UNIQUE constraint on transaction_reference to allow audit trail logging of replay attacks and duplicate reference probes
ALTER TABLE `payment_transactions` DROP INDEX `transaction_reference`;

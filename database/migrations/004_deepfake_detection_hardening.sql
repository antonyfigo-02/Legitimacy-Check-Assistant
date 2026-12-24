-- =============================================================================
-- Migration 004: Deepfake Detection & Synthetic Media Forensic Hardening
-- Adds analysis identifier, model versioning, risk classifications, calibrated scores,
-- structured forensic findings JSON, video/image processing metadata, and soft-deletion.
-- =============================================================================

ALTER TABLE `deepfake_analyses`
    ADD COLUMN `analysis_id` VARCHAR(64) NULL AFTER `id`,
    ADD COLUMN `model_name` VARCHAR(100) NOT NULL DEFAULT 'vit_base_patch16_224_deepfake' AFTER `file_sha256`,
    ADD COLUMN `model_version` VARCHAR(50) NOT NULL DEFAULT 'v2' AFTER `model_name`,
    ADD COLUMN `risk_classification` ENUM('low_suspicion', 'medium_suspicion', 'high_suspicion', 'inconclusive') NOT NULL DEFAULT 'inconclusive' AFTER `verdict`,
    ADD COLUMN `model_score` DECIMAL(6,4) NOT NULL DEFAULT 0.0000 AFTER `risk_classification`,
    ADD COLUMN `findings` JSON NULL AFTER `spectral_indicators`,
    ADD COLUMN `processing_metadata` JSON NULL AFTER `findings`,
    ADD COLUMN `deleted_at` TIMESTAMP NULL DEFAULT NULL AFTER `created_at`;

-- Index for unique analysis lookup and chronological user history queries
ALTER TABLE `deepfake_analyses`
    ADD UNIQUE INDEX `idx_deepfake_analysis_id` (`analysis_id`),
    ADD INDEX `idx_deepfake_user_created` (`user_id`, `created_at`);


-- IDGuard Migration 003: Face Verification Schema Hardening
-- Adds support for model identification, consent tracking, detailed quality assessment,
-- calibrated decision outcomes, threshold tracking, and ephemeral deletion.

ALTER TABLE `face_verifications`
    ADD COLUMN `model_name` VARCHAR(100) NOT NULL DEFAULT 'yunet_sface' AFTER `document_verification_id`,
    ADD COLUMN `model_version` VARCHAR(50) NOT NULL DEFAULT '2023mar_2021dec' AFTER `model_name`,
    ADD COLUMN `consent_reference` VARCHAR(100) NULL AFTER `has_user_consent`,
    ADD COLUMN `consent_timestamp` TIMESTAMP NULL AFTER `consent_reference`,
    ADD COLUMN `quality_assessment` JSON NULL AFTER `verdict`,
    ADD COLUMN `decision_outcome` ENUM('match_candidate', 'no_match', 'inconclusive') NOT NULL DEFAULT 'inconclusive' AFTER `quality_assessment`,
    ADD COLUMN `threshold_used` DECIMAL(5,2) NOT NULL DEFAULT 0.36 AFTER `decision_outcome`,
    ADD COLUMN `liveness_status` VARCHAR(50) NOT NULL DEFAULT 'not_verified_still_image' AFTER `liveness_score`,
    ADD COLUMN `is_ephemeral` BOOLEAN NOT NULL DEFAULT TRUE AFTER `explanation`,
    ADD COLUMN `deleted_at` TIMESTAMP NULL DEFAULT NULL AFTER `is_ephemeral`;

ALTER TABLE `face_verifications`
    ADD INDEX `idx_face_decision` (`decision_outcome`),
    ADD INDEX `idx_face_consent` (`consent_reference`);


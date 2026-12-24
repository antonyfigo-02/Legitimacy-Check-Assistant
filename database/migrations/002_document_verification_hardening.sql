-- IDGuard Migration 002: Document Verification Schema Hardening
-- Adds support for multi-profile document verification, OCR quality,
-- alteration indicators, recommendations, file metrics, and wider document types.

ALTER TABLE `document_verifications`
    MODIFY COLUMN `document_type` VARCHAR(50) NOT NULL;

ALTER TABLE `document_verifications`
    ADD COLUMN `verification_profile` ENUM('identity', 'educational', 'supporting') NOT NULL DEFAULT 'identity' AFTER `document_type`,
    ADD COLUMN `file_size_bytes` INT UNSIGNED NOT NULL DEFAULT 0 AFTER `file_format`,
    ADD COLUMN `risk_level` ENUM('low', 'medium', 'high', 'critical', 'inconclusive') NOT NULL DEFAULT 'inconclusive' AFTER `authenticity_status`,
    ADD COLUMN `ocr_quality_score` DECIMAL(5,2) NOT NULL DEFAULT 0.00 AFTER `confidence_score`,
    ADD COLUMN `alteration_indicators` JSON NULL AFTER `consistency_checks`,
    ADD COLUMN `recommendations` JSON NULL AFTER `alteration_indicators`;


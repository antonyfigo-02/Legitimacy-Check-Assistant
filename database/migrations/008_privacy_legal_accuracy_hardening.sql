-- =============================================================================
-- Migration 008: Privacy Legal Accuracy & Provider Catalogue Audit Hardening
-- Adds provider classifications (commercial broker, business directory, people-search,
-- government deletion platform), source verification status, multi-stage consent
-- withdrawal lifecycle, dynamic statutory deadline metadata, and GDPR extensions.
-- =============================================================================

-- 1. Hardening data_brokers table with provider classifications and verification status
ALTER TABLE `data_brokers`
    ADD COLUMN `provider_category` ENUM(
        'commercial_data_broker',
        'business_directory',
        'people_search_service',
        'government_deletion_platform',
        'other_privacy_service'
    ) NOT NULL DEFAULT 'commercial_data_broker' AFTER `name`,
    ADD COLUMN `source_verification_status` ENUM(
        'verified',
        'pending_source_review',
        'unverified'
    ) NOT NULL DEFAULT 'pending_source_review' AFTER `documentation_source`;

ALTER TABLE `data_brokers`
    ADD INDEX `idx_db_provider_category` (`provider_category`),
    ADD INDEX `idx_db_source_verification` (`source_verification_status`);

-- 2. Audit and update existing seeded data_brokers entries
UPDATE `data_brokers` 
SET `provider_category` = 'business_directory',
    `source_verification_status` = 'pending_source_review'
WHERE `broker_code` IN ('IN_JUSTDIAL', 'IN_INDIAMART', 'IN_TRADEINDIA', 'IN_QUIKR', 'IN_ZAUBA_CORP');

UPDATE `data_brokers`
SET `provider_category` = 'commercial_data_broker',
    `source_verification_status` = 'verified'
WHERE `broker_code` IN ('US_ACXIOM', 'US_LEXISNEXIS', 'EU_EPSILON');

UPDATE `data_brokers`
SET `provider_category` = 'people_search_service',
    `source_verification_status` = 'verified'
WHERE `broker_code` IN ('US_SPOKEO', 'US_WHITEPAGES');

-- California DROP is an official government regulatory platform under Delete Act (SB 362), NOT a commercial broker
UPDATE `data_brokers`
SET `name` = 'California DROP Platform (CPPA Delete Act)',
    `provider_category` = 'government_deletion_platform',
    `source_verification_status` = 'verified',
    `documentation_source` = 'California Delete Act (SB 362) Official State Platform (CPPA)'
WHERE `broker_code` = 'CA_CPPA_DROP';

-- 3. Hardening privacy_consents table with 3-stage withdrawal tracking
ALTER TABLE `privacy_consents`
    MODIFY COLUMN `status` ENUM(
        'active',
        'internal_withdrawal_logged',
        'request_dispatched',
        'external_confirmed_withdrawn',
        'withdrawn',
        'pending_withdrawal',
        'expired'
    ) NOT NULL DEFAULT 'active',
    ADD COLUMN `dispatch_reference` VARCHAR(120) NULL AFTER `withdrawal_method`,
    ADD COLUMN `dispatched_at` TIMESTAMP NULL DEFAULT NULL AFTER `dispatch_reference`,
    ADD COLUMN `external_acknowledgment_reference` VARCHAR(120) NULL AFTER `withdrawal_confirmed_at`,
    ADD COLUMN `external_acknowledged_at` TIMESTAMP NULL DEFAULT NULL AFTER `external_acknowledgment_reference`;

ALTER TABLE `privacy_consents`
    ADD INDEX `idx_pc_dispatched` (`dispatched_at`),
    ADD INDEX `idx_pc_ext_ack` (`external_acknowledged_at`);

-- 4. Hardening privacy_rights_requests with statutory deadline engine fields and GDPR extensions
ALTER TABLE `privacy_rights_requests`
    ADD COLUMN `is_currently_enforceable` BOOLEAN NOT NULL DEFAULT TRUE AFTER `target_jurisdiction`,
    ADD COLUMN `commencement_date` DATE NULL AFTER `is_currently_enforceable`,
    ADD COLUMN `enforceability_note` VARCHAR(255) NULL AFTER `commencement_date`,
    ADD COLUMN `statutory_deadline_type` VARCHAR(64) NULL AFTER `statutory_deadline_days`,
    ADD COLUMN `is_extended` BOOLEAN NOT NULL DEFAULT FALSE AFTER `statutory_deadline_type`,
    ADD COLUMN `extension_due_date` DATE NULL AFTER `is_extended`,
    ADD COLUMN `extension_reason` TEXT NULL AFTER `extension_due_date`;

ALTER TABLE `privacy_rights_requests`
    MODIFY COLUMN `status` ENUM(
        'draft',
        'submitted',
        'in_review',
        'action_taken',
        'rejected',
        'escalated_to_board',
        'extended'
    ) NOT NULL DEFAULT 'draft';


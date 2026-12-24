-- =============================================================================
-- Migration 009: Privacy Compliance Semantics and Verification Evidence Hardening
-- Adds provider catalogue verification evidence, GDPR Art 12(3) notification tracking,
-- DPDP operational follow-up separation from statutory deadlines, and granular
-- consent withdrawal lifecycle statuses.
-- =============================================================================

-- 1. Hardening data_brokers with verifiable evidence fields
ALTER TABLE `data_brokers`
    ADD COLUMN `official_source_url` VARCHAR(512) NULL AFTER `documentation_source`,
    ADD COLUMN `verification_date` DATE NULL AFTER `official_source_url`,
    ADD COLUMN `verification_scope` TEXT NULL AFTER `verification_date`,
    ADD COLUMN `verification_notes` TEXT NULL AFTER `verification_scope`,
    ADD COLUMN `opt_out_process_tested` BOOLEAN NOT NULL DEFAULT FALSE AFTER `verification_notes`,
    ADD COLUMN `has_live_api_integration` BOOLEAN NOT NULL DEFAULT FALSE AFTER `opt_out_process_tested`;

ALTER TABLE `data_brokers`
    ADD INDEX `idx_db_opt_out_tested` (`opt_out_process_tested`),
    ADD INDEX `idx_db_live_api` (`has_live_api_integration`);

-- 2. Populate verifiable audit evidence for all catalogue entries

-- Commercial Data Brokers (Verified)
UPDATE `data_brokers`
SET `official_source_url` = 'https://www.acxiom.com/privacy',
    `verification_date` = '2026-03-01',
    `verification_scope` = 'Commercial data broker registered on California CPPA and Vermont registries. Consumer directory and advertising profiles.',
    `verification_notes` = 'Verified against California CPPA Registry. Opt-out form tested. No third-party direct removal API - uses web portal and email dispatch.',
    `opt_out_process_tested` = TRUE,
    `has_live_api_integration` = FALSE
WHERE `broker_code` = 'US_ACXIOM';

UPDATE `data_brokers`
SET `official_source_url` = 'https://consumer.risk.lexisnexis.com',
    `verification_date` = '2026-03-01',
    `verification_scope` = 'Commercial risk and consumer reporting data broker registered under California Delete Act and FCRA provisions.',
    `verification_notes` = 'Verified on California CPPA registry. Portal opt-out tested. Consumer identity verification required. No live automated third-party API.',
    `opt_out_process_tested` = TRUE,
    `has_live_api_integration` = FALSE
WHERE `broker_code` = 'US_LEXISNEXIS';

UPDATE `data_brokers`
SET `official_source_url` = 'https://www.epsilon.com/emea/privacy-policy',
    `verification_date` = '2026-03-01',
    `verification_scope` = 'Commercial marketing data broker in EU/EMEA. GDPR Article 17 erasure and Article 21 objection mechanisms.',
    `verification_notes` = 'Verified DPO registry and preference center. Email double opt-in tested. No live automated third-party API.',
    `opt_out_process_tested` = TRUE,
    `has_live_api_integration` = FALSE
WHERE `broker_code` = 'EU_EPSILON';

-- People-Search Services (Verified Directory, NOT Registered Brokers)
UPDATE `data_brokers`
SET `official_source_url` = 'https://www.spokeo.com/optout',
    `verification_date` = '2026-03-01',
    `verification_scope` = 'Public records search aggregator and people directory. Classified as people_search_service, not a registered commercial broker.',
    `verification_notes` = 'Listing URL suppression workflow tested. Automated web suppression engine verified. No authenticated direct API integration.',
    `opt_out_process_tested` = TRUE,
    `has_live_api_integration` = FALSE
WHERE `broker_code` = 'US_SPOKEO';

UPDATE `data_brokers`
SET `official_source_url` = 'https://www.whitepages.com/suppression-requests',
    `verification_date` = '2026-03-01',
    `verification_scope` = 'Public directory and identity search platform. Classified as people_search_service, not a registered commercial broker.',
    `verification_notes` = 'Phone code verification required for suppression. Removal tested. No live automated third-party API.',
    `opt_out_process_tested` = TRUE,
    `has_live_api_integration` = FALSE
WHERE `broker_code` = 'US_WHITEPAGES';

-- California DROP (Government Deletion Platform - Delete Act SB 362)
UPDATE `data_brokers`
SET `official_source_url` = 'https://cppa.ca.gov/drop',
    `verification_date` = '2026-03-01',
    `verification_scope` = 'Official California Privacy Protection Agency (CPPA) accessible deletion mechanism established by SB 362 (Delete Act).',
    `verification_notes` = 'Statutory government registry, NOT a commercial broker. California consumers access directly with state verified credentials. Third-party direct API access does not exist.',
    `opt_out_process_tested` = TRUE,
    `has_live_api_integration` = FALSE
WHERE `broker_code` = 'CA_CPPA_DROP';

-- Indian Business Directories (Pending Source Review)
UPDATE `data_brokers`
SET `official_source_url` = 'https://www.justdial.com/terms-of-use',
    `verification_date` = '2026-03-01',
    `verification_scope` = 'Indian commercial B2B/B2C local search directory. Classified as business_directory, not a registered data broker.',
    `verification_notes` = 'Pending DPDP commencement. Voluntary commercial suppression request handled via contact form. No direct API integration.',
    `opt_out_process_tested` = FALSE,
    `has_live_api_integration` = FALSE
WHERE `broker_code` = 'IN_JUSTDIAL';

UPDATE `data_brokers`
SET `official_source_url` = 'https://help.indiamart.com/privacy-policy',
    `verification_date` = '2026-03-01',
    `verification_scope` = 'Indian B2B marketplace and business directory. Classified as business_directory.',
    `verification_notes` = 'Pending DPDP commencement. Voluntary commercial listing update. No direct API integration.',
    `opt_out_process_tested` = FALSE,
    `has_live_api_integration` = FALSE
WHERE `broker_code` = 'IN_INDIAMART';

UPDATE `data_brokers`
SET `official_source_url` = 'https://www.tradeindia.com/terms-and-conditions',
    `verification_date` = '2026-03-01',
    `verification_scope` = 'Indian trade portal and business directory. Classified as business_directory.',
    `verification_notes` = 'Pending DPDP commencement. Listing suppression requested via email. No direct API integration.',
    `opt_out_process_tested` = FALSE,
    `has_live_api_integration` = FALSE
WHERE `broker_code` = 'IN_TRADEINDIA';

UPDATE `data_brokers`
SET `official_source_url` = 'https://www.quikr.com/privacy-policy',
    `verification_date` = '2026-03-01',
    `verification_scope` = 'Indian online classifieds directory. Classified as business_directory.',
    `verification_notes` = 'Pending DPDP commencement. User profile suppression via support ticket. No direct API integration.',
    `opt_out_process_tested` = FALSE,
    `has_live_api_integration` = FALSE
WHERE `broker_code` = 'IN_QUIKR';

UPDATE `data_brokers`
SET `official_source_url` = 'https://www.zaubacorp.com/terms-and-conditions',
    `verification_date` = '2026-03-01',
    `verification_scope` = 'Indian corporate registry records portal. Classified as business_directory.',
    `verification_notes` = 'Public MCA statutory filings aggregator. Rectification/suppression handled per MCA guidelines. No direct API integration.',
    `opt_out_process_tested` = FALSE,
    `has_live_api_integration` = FALSE
WHERE `broker_code` = 'IN_ZAUBA_CORP';

-- 3. Hardening privacy_rights_requests with GDPR notification metadata and DPDP operational separation
ALTER TABLE `privacy_rights_requests`
    MODIFY COLUMN `statutory_deadline_days` INT NULL DEFAULT NULL,
    ADD COLUMN `initial_due_date` DATE NULL AFTER `statutory_due_date`,
    ADD COLUMN `operational_follow_up_date` DATE NULL AFTER `initial_due_date`,
    ADD COLUMN `notification_timestamp` TIMESTAMP NULL DEFAULT NULL AFTER `extension_reason`,
    ADD COLUMN `notification_method` VARCHAR(64) NULL AFTER `notification_timestamp`,
    ADD COLUMN `delivery_reference` VARCHAR(128) NULL AFTER `notification_method`;

ALTER TABLE `privacy_rights_requests`
    ADD INDEX `idx_prr_notification_ts` (`notification_timestamp`),
    ADD INDEX `idx_prr_initial_due` (`initial_due_date`),
    ADD INDEX `idx_prr_op_follow_up` (`operational_follow_up_date`);

-- Ensure existing DPDP records do not carry active statutory due dates prior to May 13, 2027
UPDATE `privacy_rights_requests`
SET `is_currently_enforceable` = FALSE,
    `statutory_due_date` = NULL,
    `statutory_deadline_days` = NULL,
    `statutory_deadline_type` = 'dpdp_advance_preparation_no_active_statutory_deadline',
    `operational_follow_up_date` = DATE(DATE_ADD(`created_at`, INTERVAL 30 DAY))
WHERE `target_jurisdiction` = 'IN_DPDP';

-- 4. Hardening privacy_consents with granular withdrawal statuses and verification evidence
ALTER TABLE `privacy_consents`
    MODIFY COLUMN `status` ENUM(
        'active',
        'internal_withdrawal_intent_recorded',
        'manual_dispatch_recorded',
        'automated_provider_dispatch_completed',
        'external_ack_manually_recorded',
        'external_ack_verified',
        'expired',
        'withdrawn',
        'pending_withdrawal',
        'internal_withdrawal_logged',
        'request_dispatched',
        'external_confirmed_withdrawn'
    ) NOT NULL DEFAULT 'active',
    ADD COLUMN `is_external_ack_verified` BOOLEAN NOT NULL DEFAULT FALSE AFTER `external_acknowledged_at`,
    ADD COLUMN `verification_notes` TEXT NULL AFTER `is_external_ack_verified`;

ALTER TABLE `privacy_consents`
    ADD INDEX `idx_pc_ack_verified` (`is_external_ack_verified`);

-- Map any existing transitional statuses to new granular statuses
UPDATE `privacy_consents`
SET `status` = 'internal_withdrawal_intent_recorded'
WHERE `status` = 'internal_withdrawal_logged';

UPDATE `privacy_consents`
SET `status` = 'manual_dispatch_recorded'
WHERE `status` = 'request_dispatched';

UPDATE `privacy_consents`
SET `status` = 'external_ack_manually_recorded'
WHERE `status` = 'external_confirmed_withdrawn';

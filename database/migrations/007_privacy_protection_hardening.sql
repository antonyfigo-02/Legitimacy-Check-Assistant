-- =============================================================================
-- Migration 007: Privacy Protection Centre Hardening (Module 08)
-- Tables:
--   1. privacy_profiles (User privacy assets, masked identifiers, verification)
--   2. data_brokers (Jurisdiction-aware data broker & directory catalogue)
--   3. privacy_assessments (Explainable privacy risk assessments & scores)
--   4. privacy_removal_requests (Data broker opt-out & removal requests)
--   5. privacy_rights_requests (Statutory DPDP / GDPR / CCPA data rights requests)
--   6. privacy_consents (Consent tracking & withdrawal records)
--   7. privacy_status_history (Audit timeline for request status transitions)
-- =============================================================================

-- 1. Privacy Profiles Table
CREATE TABLE IF NOT EXISTS `privacy_profiles` (
    `id` BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    `user_id` BIGINT UNSIGNED NOT NULL,
    `full_name` VARCHAR(150) NULL,
    `primary_email` VARCHAR(255) NOT NULL,
    `secondary_emails` JSON NULL,
    `phone_numbers` JSON NULL,
    `public_usernames` JSON NULL,
    `social_profiles` JSON NULL,
    `website_urls` JSON NULL,
    `authorized_domains` JSON NULL,
    `known_exposure_notes` TEXT NULL,
    `consent_granted` BOOLEAN NOT NULL DEFAULT FALSE,
    `consent_timestamp` TIMESTAMP NULL DEFAULT NULL,
    `is_verified` BOOLEAN NOT NULL DEFAULT FALSE,
    `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    `updated_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    `deleted_at` TIMESTAMP NULL DEFAULT NULL,
    FOREIGN KEY (`user_id`) REFERENCES `users`(`id`) ON DELETE CASCADE,
    UNIQUE INDEX `idx_pp_user` (`user_id`),
    INDEX `idx_pp_deleted` (`user_id`, `deleted_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 2. Data Brokers Catalogue Table
CREATE TABLE IF NOT EXISTS `data_brokers` (
    `id` BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    `broker_code` VARCHAR(64) NOT NULL UNIQUE,
    `name` VARCHAR(150) NOT NULL,
    `website_url` VARCHAR(255) NOT NULL,
    `jurisdiction` VARCHAR(50) NOT NULL DEFAULT 'GLOBAL',
    `country_code` VARCHAR(10) NOT NULL DEFAULT 'IN',
    `data_categories` JSON NOT NULL,
    `privacy_policy_url` VARCHAR(500) NULL,
    `opt_out_url` VARCHAR(500) NULL,
    `contact_email` VARCHAR(255) NULL,
    `request_methods` JSON NOT NULL,
    `verification_requirements` TEXT NULL,
    `documentation_source` VARCHAR(255) NOT NULL,
    `last_verified_date` DATE NOT NULL,
    `removal_difficulty` ENUM('easy', 'moderate', 'complex') NOT NULL DEFAULT 'moderate',
    `typical_turnaround_days` INT UNSIGNED NOT NULL DEFAULT 14,
    `is_active` BOOLEAN NOT NULL DEFAULT TRUE,
    `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    INDEX `idx_db_jurisdiction` (`jurisdiction`),
    INDEX `idx_db_country` (`country_code`),
    INDEX `idx_db_active` (`is_active`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 3. Privacy Assessments Table
CREATE TABLE IF NOT EXISTS `privacy_assessments` (
    `id` BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    `assessment_id` VARCHAR(64) NOT NULL UNIQUE,
    `user_id` BIGINT UNSIGNED NOT NULL,
    `privacy_score` DECIMAL(5,2) NOT NULL DEFAULT 0.00,
    `risk_tier` ENUM('low', 'medium', 'high', 'critical') NOT NULL DEFAULT 'low',
    `findings` JSON NOT NULL,
    `data_sources_evaluated` JSON NOT NULL,
    `causal_factors` JSON NOT NULL,
    `recommended_actions` JSON NOT NULL,
    `summary_narrative` TEXT NULL,
    `provider_statuses` JSON NULL,
    `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    `deleted_at` TIMESTAMP NULL DEFAULT NULL,
    FOREIGN KEY (`user_id`) REFERENCES `users`(`id`) ON DELETE CASCADE,
    INDEX `idx_pa_user_created` (`user_id`, `created_at`),
    INDEX `idx_pa_tier` (`risk_tier`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 4. Privacy Removal Requests Table
CREATE TABLE IF NOT EXISTS `privacy_removal_requests` (
    `id` BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    `request_id` VARCHAR(64) NOT NULL UNIQUE,
    `user_id` BIGINT UNSIGNED NOT NULL,
    `broker_id` BIGINT UNSIGNED NULL,
    `target_organisation` VARCHAR(150) NOT NULL,
    `request_type` VARCHAR(50) NOT NULL DEFAULT 'opt_out',
    `status` ENUM(
        'draft',
        'awaiting_approval',
        'ready_to_submit',
        'submitted',
        'pending_response',
        'action_required',
        'confirmed_removed',
        'rejected',
        'failed',
        'expired'
    ) NOT NULL DEFAULT 'draft',
    `request_method` ENUM('email', 'web_form', 'api', 'portal', 'manual_instructions', 'drop_registry') NOT NULL DEFAULT 'email',
    `recipient_contact` VARCHAR(255) NULL,
    `request_payload` JSON NOT NULL,
    `generated_template` TEXT NOT NULL,
    `user_approved` BOOLEAN NOT NULL DEFAULT FALSE,
    `approved_at` TIMESTAMP NULL DEFAULT NULL,
    `submitted_at` TIMESTAMP NULL DEFAULT NULL,
    `completed_at` TIMESTAMP NULL DEFAULT NULL,
    `confirmation_reference` VARCHAR(120) NULL,
    `follow_up_date` DATE NULL,
    `submission_notes` TEXT NULL,
    `status_reason` TEXT NULL,
    `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    `updated_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    `deleted_at` TIMESTAMP NULL DEFAULT NULL,
    FOREIGN KEY (`user_id`) REFERENCES `users`(`id`) ON DELETE CASCADE,
    FOREIGN KEY (`broker_id`) REFERENCES `data_brokers`(`id`) ON DELETE SET NULL,
    INDEX `idx_prr_user_status` (`user_id`, `status`),
    INDEX `idx_prr_followup` (`follow_up_date`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 5. Personal Data Rights Requests Table (DPDP 2023, GDPR, CCPA)
CREATE TABLE IF NOT EXISTS `privacy_rights_requests` (
    `id` BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    `request_id` VARCHAR(64) NOT NULL UNIQUE,
    `user_id` BIGINT UNSIGNED NOT NULL,
    `request_type` ENUM('access', 'correction', 'update', 'erasure', 'consent_withdrawal', 'grievance') NOT NULL,
    `target_organisation` VARCHAR(150) NOT NULL,
    `target_jurisdiction` ENUM('IN_DPDP', 'EU_GDPR', 'US_CCPA', 'OTHER') NOT NULL DEFAULT 'IN_DPDP',
    `legal_basis` VARCHAR(200) NOT NULL,
    `subject_details` JSON NOT NULL,
    `justification` TEXT NOT NULL,
    `generated_notice` TEXT NOT NULL,
    `status` ENUM('draft', 'submitted', 'in_review', 'action_taken', 'rejected', 'escalated_to_board') NOT NULL DEFAULT 'draft',
    `statutory_deadline_days` INT UNSIGNED NOT NULL DEFAULT 30,
    `statutory_due_date` DATE NULL,
    `tracking_reference` VARCHAR(120) NULL,
    `organisation_response` TEXT NULL,
    `submitted_at` TIMESTAMP NULL DEFAULT NULL,
    `resolved_at` TIMESTAMP NULL DEFAULT NULL,
    `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    `updated_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    `deleted_at` TIMESTAMP NULL DEFAULT NULL,
    FOREIGN KEY (`user_id`) REFERENCES `users`(`id`) ON DELETE CASCADE,
    INDEX `idx_prights_user_type` (`user_id`, `request_type`),
    INDEX `idx_prights_status` (`status`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 6. Privacy Consents Table
CREATE TABLE IF NOT EXISTS `privacy_consents` (
    `id` BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    `consent_id` VARCHAR(64) NOT NULL UNIQUE,
    `user_id` BIGINT UNSIGNED NOT NULL,
    `organisation_name` VARCHAR(150) NOT NULL,
    `permission_name` VARCHAR(150) NOT NULL,
    `purpose` VARCHAR(255) NOT NULL,
    `data_categories` JSON NOT NULL,
    `granted_date` DATE NOT NULL,
    `status` ENUM('active', 'withdrawn', 'expired', 'pending_withdrawal') NOT NULL DEFAULT 'active',
    `withdrawal_process` VARCHAR(255) NOT NULL,
    `withdrawal_method` ENUM('email_notice', 'portal_toggle', 'formal_letter', 'in_app') NOT NULL DEFAULT 'email_notice',
    `withdrawal_requested_at` TIMESTAMP NULL DEFAULT NULL,
    `withdrawal_confirmed_at` TIMESTAMP NULL DEFAULT NULL,
    `reminder_cadence_days` INT UNSIGNED NOT NULL DEFAULT 180,
    `next_reminder_date` DATE NULL,
    `notes` TEXT NULL,
    `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    `updated_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    `deleted_at` TIMESTAMP NULL DEFAULT NULL,
    FOREIGN KEY (`user_id`) REFERENCES `users`(`id`) ON DELETE CASCADE,
    INDEX `idx_pc_user_status` (`user_id`, `status`),
    INDEX `idx_pc_reminder` (`next_reminder_date`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 7. Privacy Request Status History Table (Audit Trail)
CREATE TABLE IF NOT EXISTS `privacy_status_history` (
    `id` BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    `request_type` ENUM('removal_request', 'rights_request', 'consent_withdrawal') NOT NULL,
    `request_record_id` BIGINT UNSIGNED NOT NULL,
    `previous_status` VARCHAR(50) NULL,
    `new_status` VARCHAR(50) NOT NULL,
    `action_by_user_id` BIGINT UNSIGNED NOT NULL,
    `reason_or_notes` TEXT NULL,
    `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (`action_by_user_id`) REFERENCES `users`(`id`) ON DELETE CASCADE,
    INDEX `idx_psh_record` (`request_type`, `request_record_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;


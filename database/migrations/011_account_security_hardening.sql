-- =============================================================================
-- IDGuard Migration 011: Account Security Hardening & Device Tokens (Module 07)
-- =============================================================================
-- 1. Adds timezone support to users for accurate local-time anomaly screening.
-- 2. Creates user_device_identifiers for cryptographically secure first-party
--    device identifier cookies (random 256-bit token hashes, 90-day expiry).
-- 3. Updates account_security_evaluations to allow NULL risk_score for
--    insufficient history and adds status/screening_title fields.
-- 4. Updates account_security_events to add identifier_hash for privacy-preserving
--    failed login correlation without account enumeration.
-- =============================================================================

-- 1. Add timezone to users table if not present
SET @col_tz = (
    SELECT COUNT(*) 
    FROM INFORMATION_SCHEMA.COLUMNS 
    WHERE TABLE_SCHEMA = DATABASE() 
      AND TABLE_NAME = 'users' 
      AND COLUMN_NAME = 'timezone'
);

SET @stmt_tz = IF(@col_tz = 0,
    'ALTER TABLE `users` ADD COLUMN `timezone` VARCHAR(64) NOT NULL DEFAULT \'UTC\' AFTER `last_login_at`;',
    'SELECT 1;'
);

PREPARE alter_users_tz FROM @stmt_tz;
EXECUTE alter_users_tz;
DEALLOCATE PREPARE alter_users_tz;

-- 2. First-party cryptographically random device identifiers
CREATE TABLE IF NOT EXISTS `user_device_identifiers` (
    `id` BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    `user_id` BIGINT UNSIGNED NOT NULL,
    `device_identifier_hash` VARCHAR(64) NOT NULL,
    `browser_family` VARCHAR(100) NULL,
    `os_family` VARCHAR(100) NULL,
    `device_category` VARCHAR(30) NOT NULL DEFAULT 'desktop',
    `first_seen_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    `last_seen_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    `expires_at` TIMESTAMP NOT NULL,
    `revoked_at` TIMESTAMP NULL,
    `is_revoked` BOOLEAN NOT NULL DEFAULT FALSE,
    `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (`user_id`) REFERENCES `users`(`id`) ON DELETE CASCADE,
    UNIQUE KEY `uk_user_device_id` (`user_id`, `device_identifier_hash`),
    INDEX `idx_device_expires` (`expires_at`),
    INDEX `idx_device_user_active` (`user_id`, `is_revoked`, `expires_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 3. Modify account_security_evaluations to allow NULL risk_score and add status/screening_title
ALTER TABLE `account_security_evaluations` MODIFY COLUMN `risk_score` INT UNSIGNED NULL;
ALTER TABLE `account_security_evaluations` MODIFY COLUMN `risk_tier` VARCHAR(30) NOT NULL DEFAULT 'low';

SET @col_status = (
    SELECT COUNT(*) 
    FROM INFORMATION_SCHEMA.COLUMNS 
    WHERE TABLE_SCHEMA = DATABASE() 
      AND TABLE_NAME = 'account_security_evaluations' 
      AND COLUMN_NAME = 'status'
);

SET @stmt_status = IF(@col_status = 0,
    'ALTER TABLE `account_security_evaluations` ADD COLUMN `status` VARCHAR(30) NOT NULL DEFAULT \'evaluated\' AFTER `is_inconclusive`, ADD COLUMN `screening_title` VARCHAR(120) NOT NULL DEFAULT \'Explainable Account Security Screening Score\' AFTER `status`;',
    'SELECT 1;'
);

PREPARE alter_eval_status FROM @stmt_status;
EXECUTE alter_eval_status;
DEALLOCATE PREPARE alter_eval_status;

-- 4. Add identifier_hash to account_security_events for correlation without storing plaintext email
SET @col_ident_hash = (
    SELECT COUNT(*) 
    FROM INFORMATION_SCHEMA.COLUMNS 
    WHERE TABLE_SCHEMA = DATABASE() 
      AND TABLE_NAME = 'account_security_events' 
      AND COLUMN_NAME = 'identifier_hash'
);

SET @stmt_ident_hash = IF(@col_ident_hash = 0,
    'ALTER TABLE `account_security_events` ADD COLUMN `identifier_hash` VARCHAR(64) NULL AFTER `device_fingerprint_hash`, ADD INDEX `idx_ase_ident_hash` (`identifier_hash`);',
    'SELECT 1;'
);

PREPARE alter_ase_ident FROM @stmt_ident_hash;
EXECUTE alter_ase_ident;
DEALLOCATE PREPARE alter_ase_ident;


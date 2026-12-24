-- =============================================================================
-- IDGuard Migration 010: Account Security Monitoring Hardening (Module 07)
-- =============================================================================
-- Creates dedicated tables for privacy-preserving device recognition,
-- account security event monitoring, explainable risk scoring evaluations,
-- and links user sessions to known device fingerprints.
-- =============================================================================

-- 1. Privacy-conscious user known devices
CREATE TABLE IF NOT EXISTS `user_known_devices` (
    `id` BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    `user_id` BIGINT UNSIGNED NOT NULL,
    `device_fingerprint_hash` VARCHAR(64) NOT NULL,
    `browser_family` VARCHAR(100) NOT NULL,
    `browser_version_family` VARCHAR(50) NULL,
    `os_family` VARCHAR(100) NOT NULL,
    `device_category` ENUM('desktop', 'mobile', 'tablet') NOT NULL DEFAULT 'desktop',
    `first_seen_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    `last_seen_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    `is_trusted` BOOLEAN NOT NULL DEFAULT TRUE,
    `total_logins` INT UNSIGNED NOT NULL DEFAULT 1,
    `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (`user_id`) REFERENCES `users`(`id`) ON DELETE CASCADE,
    UNIQUE KEY `uk_user_device` (`user_id`, `device_fingerprint_hash`),
    INDEX `idx_user_devices_last_seen` (`user_id`, `last_seen_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 2. Account security events ledger
CREATE TABLE IF NOT EXISTS `account_security_events` (
    `id` BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    `event_id` VARCHAR(64) NOT NULL UNIQUE,
    `user_id` BIGINT UNSIGNED NULL,
    `attempted_email` VARCHAR(255) NULL,
    `event_type` VARCHAR(80) NOT NULL,
    `severity` ENUM('low', 'medium', 'high', 'critical') NOT NULL DEFAULT 'low',
    `device_category` VARCHAR(50) NULL,
    `browser_family` VARCHAR(100) NULL,
    `os_family` VARCHAR(100) NULL,
    `ip_address` VARCHAR(45) NULL,
    `device_fingerprint_hash` VARCHAR(64) NULL,
    `is_new_device` BOOLEAN NOT NULL DEFAULT FALSE,
    `risk_indicators` JSON NULL,
    `event_status` ENUM('normal', 'flagged', 'investigated', 'cleared') NOT NULL DEFAULT 'normal',
    `source_module` VARCHAR(50) NOT NULL DEFAULT 'account_security',
    `details` JSON NULL,
    `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (`user_id`) REFERENCES `users`(`id`) ON DELETE CASCADE,
    INDEX `idx_ase_user_time` (`user_id`, `created_at`),
    INDEX `idx_ase_event_type` (`event_type`),
    INDEX `idx_ase_ip_time` (`ip_address`, `created_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 3. Account security risk evaluations
CREATE TABLE IF NOT EXISTS `account_security_evaluations` (
    `id` BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    `evaluation_id` VARCHAR(64) NOT NULL UNIQUE,
    `user_id` BIGINT UNSIGNED NOT NULL,
    `risk_score` INT UNSIGNED NOT NULL DEFAULT 0,
    `risk_tier` ENUM('low', 'moderate', 'high', 'critical') NOT NULL DEFAULT 'low',
    `is_inconclusive` BOOLEAN NOT NULL DEFAULT FALSE,
    `evaluation_reason` VARCHAR(255) NOT NULL,
    `active_indicators` JSON NOT NULL,
    `recommendations` JSON NOT NULL,
    `total_events_analyzed` INT UNSIGNED NOT NULL DEFAULT 0,
    `evaluated_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (`user_id`) REFERENCES `users`(`id`) ON DELETE CASCADE,
    INDEX `idx_ase_eval_user` (`user_id`, `evaluated_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 4. Add device_fingerprint_hash to user_sessions if not present
SET @col_exists = (
    SELECT COUNT(*) 
    FROM INFORMATION_SCHEMA.COLUMNS 
    WHERE TABLE_SCHEMA = DATABASE() 
      AND TABLE_NAME = 'user_sessions' 
      AND COLUMN_NAME = 'device_fingerprint_hash'
);

SET @stmt = IF(@col_exists = 0,
    'ALTER TABLE `user_sessions` ADD COLUMN `device_fingerprint_hash` VARCHAR(64) NULL AFTER `os`, ADD INDEX `idx_sessions_device_hash` (`device_fingerprint_hash`);',
    'SELECT 1;'
);

PREPARE alter_sessions FROM @stmt;
EXECUTE alter_sessions;
DEALLOCATE PREPARE alter_sessions;


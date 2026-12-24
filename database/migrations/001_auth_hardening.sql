-- =============================================================================
-- Migration 001: Authentication Hardening & Rate Limiting
-- Adds account security metadata, failed login counters, lockout timers,
-- and session CSRF tracking to support Milestone 05.
-- =============================================================================

ALTER TABLE `users`
    ADD COLUMN IF NOT EXISTS `failed_login_attempts` INT UNSIGNED NOT NULL DEFAULT 0 AFTER `is_active`,
    ADD COLUMN IF NOT EXISTS `locked_until` TIMESTAMP NULL DEFAULT NULL AFTER `failed_login_attempts`,
    ADD COLUMN IF NOT EXISTS `last_login_at` TIMESTAMP NULL DEFAULT NULL AFTER `locked_until`,
    ADD COLUMN IF NOT EXISTS `password_changed_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP AFTER `last_login_at`,
    ADD COLUMN IF NOT EXISTS `preferences` JSON NULL AFTER `password_changed_at`;

ALTER TABLE `user_sessions`
    ADD COLUMN IF NOT EXISTS `csrf_token_hash` VARCHAR(64) NULL AFTER `session_token_hash`;


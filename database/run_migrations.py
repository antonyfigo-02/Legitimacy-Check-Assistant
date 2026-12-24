"""
IDGuard Database Migration Runner
Executes versioned migrations safely and idempotently on both development and test databases.
"""
import os
import pymysql
from pathlib import Path
from dotenv import load_dotenv

ROOT_DIR = Path(__file__).resolve().parent.parent
load_dotenv(ROOT_DIR / "backend" / ".env")


def split_sql_statements(sql: str) -> list:
    """Safely split SQL script into individual statements ignoring semicolons inside quotes."""
    statements = []
    current = []
    in_single_quote = False
    in_double_quote = False
    in_backtick = False

    for line in sql.splitlines():
        stripped = line.strip()
        if stripped.startswith("--") or stripped.startswith("#"):
            continue
        i = 0
        while i < len(line):
            ch = line[i]
            if ch == "'" and not in_double_quote and not in_backtick:
                if i > 0 and line[i - 1] == "\\":
                    pass
                else:
                    in_single_quote = not in_single_quote
            elif ch == '"' and not in_single_quote and not in_backtick:
                if i > 0 and line[i - 1] == "\\":
                    pass
                else:
                    in_double_quote = not in_double_quote
            elif ch == '`' and not in_single_quote and not in_double_quote:
                in_backtick = not in_backtick
            elif ch == ';' and not in_single_quote and not in_double_quote and not in_backtick:
                stmt = "".join(current).strip()
                if stmt:
                    statements.append(stmt)
                current = []
                i += 1
                continue
            current.append(ch)
            i += 1
        current.append("\n")

    stmt = "".join(current).strip()
    if stmt:
        statements.append(stmt)
    return statements


def execute_sql_safely(cur, stmt: str):
    """Executes a single SQL statement, ignoring harmless duplicate column/key warnings."""
    try:
        cur.execute(stmt)
    except (pymysql.err.OperationalError, pymysql.err.ProgrammingError) as e:
        # 1060: Duplicate column name, 1061: Duplicate key name
        if len(e.args) > 0 and e.args[0] in (1060, 1061):
            pass
        else:
            raise


def run_migration_on_db(db_name: str):
    conn = pymysql.connect(
        host=os.getenv("DB_HOST", "127.0.0.1"),
        port=int(os.getenv("DB_PORT", 3306)),
        user=os.getenv("DB_USER", "idguard_user"),
        password=os.getenv("DB_PASSWORD", ""),
        database=db_name,
        charset="utf8mb4"
    )
    
    print(f"[*] Running migrations on `{db_name}`...")
    
    # Check existing columns in users
    with conn.cursor() as cur:
        cur.execute("""
            SELECT COLUMN_NAME 
            FROM INFORMATION_SCHEMA.COLUMNS 
            WHERE TABLE_SCHEMA = %s AND TABLE_NAME = 'users';
        """, (db_name,))
        user_cols = {row[0] for row in cur.fetchall()}
        
        # Add failed_login_attempts
        if "failed_login_attempts" not in user_cols:
            cur.execute("ALTER TABLE `users` ADD COLUMN `failed_login_attempts` INT UNSIGNED NOT NULL DEFAULT 0 AFTER `is_active`;")
            print(f"    [+] Added `users.failed_login_attempts` to `{db_name}`")
            
        if "locked_until" not in user_cols:
            cur.execute("ALTER TABLE `users` ADD COLUMN `locked_until` TIMESTAMP NULL DEFAULT NULL AFTER `failed_login_attempts`;")
            print(f"    [+] Added `users.locked_until` to `{db_name}`")
            
        if "last_login_at" not in user_cols:
            cur.execute("ALTER TABLE `users` ADD COLUMN `last_login_at` TIMESTAMP NULL DEFAULT NULL AFTER `locked_until`;")
            print(f"    [+] Added `users.last_login_at` to `{db_name}`")
            
        if "password_changed_at" not in user_cols:
            cur.execute("ALTER TABLE `users` ADD COLUMN `password_changed_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP AFTER `last_login_at`;")
            print(f"    [+] Added `users.password_changed_at` to `{db_name}`")
            
        if "preferences" not in user_cols:
            cur.execute("ALTER TABLE `users` ADD COLUMN `preferences` JSON NULL AFTER `password_changed_at`;")
            print(f"    [+] Added `users.preferences` to `{db_name}`")

        if "is_timezone_configured" not in user_cols:
            cur.execute("ALTER TABLE `users` ADD COLUMN `is_timezone_configured` BOOLEAN NOT NULL DEFAULT FALSE AFTER `timezone`;")
            print(f"    [+] Added `users.is_timezone_configured` to `{db_name}`")

        # Check existing columns in user_sessions
        cur.execute("""
            SELECT COLUMN_NAME 
            FROM INFORMATION_SCHEMA.COLUMNS 
            WHERE TABLE_SCHEMA = %s AND TABLE_NAME = 'user_sessions';
        """, (db_name,))
        session_cols = {row[0] for row in cur.fetchall()}
        
        if "csrf_token_hash" not in session_cols:
            cur.execute("ALTER TABLE `user_sessions` ADD COLUMN `csrf_token_hash` VARCHAR(64) NULL AFTER `session_token_hash`;")
            print(f"    [+] Added `user_sessions.csrf_token_hash` to `{db_name}`")

        # Check existing columns in document_verifications
        cur.execute("""
            SELECT COLUMN_NAME 
            FROM INFORMATION_SCHEMA.COLUMNS 
            WHERE TABLE_SCHEMA = %s AND TABLE_NAME = 'document_verifications';
        """, (db_name,))
        doc_cols = {row[0] for row in cur.fetchall()}

        if doc_cols:
            # Check document_type data type
            cur.execute("""
                SELECT DATA_TYPE 
                FROM INFORMATION_SCHEMA.COLUMNS 
                WHERE TABLE_SCHEMA = %s AND TABLE_NAME = 'document_verifications' AND COLUMN_NAME = 'document_type';
            """, (db_name,))
            dtype_row = cur.fetchone()
            if dtype_row and dtype_row[0].lower() == 'enum':
                cur.execute("ALTER TABLE `document_verifications` MODIFY COLUMN `document_type` VARCHAR(50) NOT NULL;")
                print(f"    [+] Modified `document_verifications.document_type` to VARCHAR(50) in `{db_name}`")

            if "verification_profile" not in doc_cols:
                cur.execute("ALTER TABLE `document_verifications` ADD COLUMN `verification_profile` ENUM('identity', 'educational', 'supporting') NOT NULL DEFAULT 'identity' AFTER `document_type`;")
                print(f"    [+] Added `document_verifications.verification_profile` to `{db_name}`")

            if "file_size_bytes" not in doc_cols:
                cur.execute("ALTER TABLE `document_verifications` ADD COLUMN `file_size_bytes` INT UNSIGNED NOT NULL DEFAULT 0 AFTER `file_format`;")
                print(f"    [+] Added `document_verifications.file_size_bytes` to `{db_name}`")

            if "risk_level" not in doc_cols:
                cur.execute("ALTER TABLE `document_verifications` ADD COLUMN `risk_level` ENUM('low', 'medium', 'high', 'critical', 'inconclusive') NOT NULL DEFAULT 'inconclusive' AFTER `authenticity_status`;")
                print(f"    [+] Added `document_verifications.risk_level` to `{db_name}`")

            if "ocr_quality_score" not in doc_cols:
                cur.execute("ALTER TABLE `document_verifications` ADD COLUMN `ocr_quality_score` DECIMAL(5,2) NOT NULL DEFAULT 0.00 AFTER `confidence_score`;")
                print(f"    [+] Added `document_verifications.ocr_quality_score` to `{db_name}`")

            if "alteration_indicators" not in doc_cols:
                cur.execute("ALTER TABLE `document_verifications` ADD COLUMN `alteration_indicators` JSON NULL AFTER `consistency_checks`;")
                print(f"    [+] Added `document_verifications.alteration_indicators` to `{db_name}`")

            if "recommendations" not in doc_cols:
                cur.execute("ALTER TABLE `document_verifications` ADD COLUMN `recommendations` JSON NULL AFTER `alteration_indicators`;")
                print(f"    [+] Added `document_verifications.recommendations` to `{db_name}`")

        # Check existing columns in face_verifications
        cur.execute("""
            SELECT COLUMN_NAME 
            FROM INFORMATION_SCHEMA.COLUMNS 
            WHERE TABLE_SCHEMA = %s AND TABLE_NAME = 'face_verifications';
        """, (db_name,))
        face_cols = {row[0] for row in cur.fetchall()}

        if face_cols:
            if "model_name" not in face_cols:
                cur.execute("ALTER TABLE `face_verifications` ADD COLUMN `model_name` VARCHAR(100) NOT NULL DEFAULT 'yunet_sface' AFTER `document_verification_id`;")
                print(f"    [+] Added `face_verifications.model_name` to `{db_name}`")

            if "model_version" not in face_cols:
                cur.execute("ALTER TABLE `face_verifications` ADD COLUMN `model_version` VARCHAR(50) NOT NULL DEFAULT '2023mar_2021dec' AFTER `model_name`;")
                print(f"    [+] Added `face_verifications.model_version` to `{db_name}`")

            if "consent_reference" not in face_cols:
                cur.execute("ALTER TABLE `face_verifications` ADD COLUMN `consent_reference` VARCHAR(100) NULL AFTER `has_user_consent`;")
                print(f"    [+] Added `face_verifications.consent_reference` to `{db_name}`")

            if "consent_timestamp" not in face_cols:
                cur.execute("ALTER TABLE `face_verifications` ADD COLUMN `consent_timestamp` TIMESTAMP NULL AFTER `consent_reference`;")
                print(f"    [+] Added `face_verifications.consent_timestamp` to `{db_name}`")

            if "quality_assessment" not in face_cols:
                cur.execute("ALTER TABLE `face_verifications` ADD COLUMN `quality_assessment` JSON NULL AFTER `verdict`;")
                print(f"    [+] Added `face_verifications.quality_assessment` to `{db_name}`")

            if "decision_outcome" not in face_cols:
                cur.execute("ALTER TABLE `face_verifications` ADD COLUMN `decision_outcome` ENUM('match_candidate', 'no_match', 'inconclusive') NOT NULL DEFAULT 'inconclusive' AFTER `quality_assessment`;")
                print(f"    [+] Added `face_verifications.decision_outcome` to `{db_name}`")

            if "threshold_used" not in face_cols:
                cur.execute("ALTER TABLE `face_verifications` ADD COLUMN `threshold_used` DECIMAL(5,2) NOT NULL DEFAULT 0.36 AFTER `decision_outcome`;")
                print(f"    [+] Added `face_verifications.threshold_used` to `{db_name}`")

            if "liveness_status" not in face_cols:
                cur.execute("ALTER TABLE `face_verifications` ADD COLUMN `liveness_status` VARCHAR(50) NOT NULL DEFAULT 'not_verified_still_image' AFTER `liveness_score`;")
                print(f"    [+] Added `face_verifications.liveness_status` to `{db_name}`")

            if "is_ephemeral" not in face_cols:
                cur.execute("ALTER TABLE `face_verifications` ADD COLUMN `is_ephemeral` BOOLEAN NOT NULL DEFAULT TRUE AFTER `explanation`;")
                print(f"    [+] Added `face_verifications.is_ephemeral` to `{db_name}`")

            if "deleted_at" not in face_cols:
                cur.execute("ALTER TABLE `face_verifications` ADD COLUMN `deleted_at` TIMESTAMP NULL DEFAULT NULL AFTER `is_ephemeral`;")
                print(f"    [+] Added `face_verifications.deleted_at` to `{db_name}`")

        # Check existing columns in deepfake_analyses
        cur.execute("""
            SELECT COLUMN_NAME 
            FROM INFORMATION_SCHEMA.COLUMNS 
            WHERE TABLE_SCHEMA = %s AND TABLE_NAME = 'deepfake_analyses';
        """, (db_name,))
        df_cols = {row[0] for row in cur.fetchall()}

        if df_cols:
            if "analysis_id" not in df_cols:
                cur.execute("ALTER TABLE `deepfake_analyses` ADD COLUMN `analysis_id` VARCHAR(64) NULL AFTER `id`;")
                cur.execute("ALTER TABLE `deepfake_analyses` ADD UNIQUE INDEX `idx_deepfake_analysis_id` (`analysis_id`);")
                print(f"    [+] Added `deepfake_analyses.analysis_id` to `{db_name}`")

            if "model_name" not in df_cols:
                cur.execute("ALTER TABLE `deepfake_analyses` ADD COLUMN `model_name` VARCHAR(100) NOT NULL DEFAULT 'vit_base_patch16_224_deepfake' AFTER `file_sha256`;")
                print(f"    [+] Added `deepfake_analyses.model_name` to `{db_name}`")

            if "model_version" not in df_cols:
                cur.execute("ALTER TABLE `deepfake_analyses` ADD COLUMN `model_version` VARCHAR(50) NOT NULL DEFAULT 'v2' AFTER `model_name`;")
                print(f"    [+] Added `deepfake_analyses.model_version` to `{db_name}`")

            if "risk_classification" not in df_cols:
                cur.execute("ALTER TABLE `deepfake_analyses` ADD COLUMN `risk_classification` ENUM('low_suspicion', 'medium_suspicion', 'high_suspicion', 'inconclusive') NOT NULL DEFAULT 'inconclusive' AFTER `verdict`;")
                print(f"    [+] Added `deepfake_analyses.risk_classification` to `{db_name}`")

            if "model_score" not in df_cols:
                cur.execute("ALTER TABLE `deepfake_analyses` ADD COLUMN `model_score` DECIMAL(6,4) NOT NULL DEFAULT 0.0000 AFTER `risk_classification`;")
                print(f"    [+] Added `deepfake_analyses.model_score` to `{db_name}`")

            if "findings" not in df_cols:
                cur.execute("ALTER TABLE `deepfake_analyses` ADD COLUMN `findings` JSON NULL AFTER `spectral_indicators`;")
                print(f"    [+] Added `deepfake_analyses.findings` to `{db_name}`")

            if "processing_metadata" not in df_cols:
                cur.execute("ALTER TABLE `deepfake_analyses` ADD COLUMN `processing_metadata` JSON NULL AFTER `findings`;")
                print(f"    [+] Added `deepfake_analyses.processing_metadata` to `{db_name}`")

            if "deleted_at" not in df_cols:
                cur.execute("ALTER TABLE `deepfake_analyses` ADD COLUMN `deleted_at` TIMESTAMP NULL DEFAULT NULL AFTER `created_at`;")
                cur.execute("ALTER TABLE `deepfake_analyses` ADD INDEX `idx_deepfake_user_created` (`user_id`, `created_at`);")
                print(f"    [+] Added `deepfake_analyses.deleted_at` to `{db_name}`")

        # Check existing columns in monitored_identities
        cur.execute("""
            SELECT COLUMN_NAME 
            FROM INFORMATION_SCHEMA.COLUMNS 
            WHERE TABLE_SCHEMA = %s AND TABLE_NAME = 'monitored_identities';
        """, (db_name,))
        mon_cols = {row[0] for row in cur.fetchall()}

        if mon_cols:
            if "identity_fingerprint" not in mon_cols:
                cur.execute("ALTER TABLE `monitored_identities` ADD COLUMN `identity_fingerprint` VARCHAR(64) NULL AFTER `asset_value`;")
                print(f"    [+] Added `monitored_identities.identity_fingerprint` to `{db_name}`")

            if "masked_value" not in mon_cols:
                cur.execute("ALTER TABLE `monitored_identities` ADD COLUMN `masked_value` VARCHAR(255) NULL AFTER `identity_fingerprint`;")
                print(f"    [+] Added `monitored_identities.masked_value` to `{db_name}`")

            if "verification_token" not in mon_cols:
                cur.execute("ALTER TABLE `monitored_identities` ADD COLUMN `verification_token` VARCHAR(64) NULL AFTER `masked_value`;")
                print(f"    [+] Added `monitored_identities.verification_token` to `{db_name}`")

            if "verification_status" not in mon_cols:
                cur.execute("ALTER TABLE `monitored_identities` ADD COLUMN `verification_status` ENUM('pending', 'verified', 'rejected') NOT NULL DEFAULT 'pending' AFTER `verification_token`;")
                print(f"    [+] Added `monitored_identities.verification_status` to `{db_name}`")

            if "verified_at" not in mon_cols:
                cur.execute("ALTER TABLE `monitored_identities` ADD COLUMN `verified_at` TIMESTAMP NULL DEFAULT NULL AFTER `verification_status`;")
                print(f"    [+] Added `monitored_identities.verified_at` to `{db_name}`")

            if "monitoring_consent" not in mon_cols:
                cur.execute("ALTER TABLE `monitored_identities` ADD COLUMN `monitoring_consent` BOOLEAN NOT NULL DEFAULT FALSE AFTER `verified_at`;")
                print(f"    [+] Added `monitored_identities.monitoring_consent` to `{db_name}`")

            if "current_exposure_score" not in mon_cols:
                cur.execute("ALTER TABLE `monitored_identities` ADD COLUMN `current_exposure_score` DECIMAL(5,2) NOT NULL DEFAULT 0.00 AFTER `exposure_count`;")
                print(f"    [+] Added `monitored_identities.current_exposure_score` to `{db_name}`")

            if "deleted_at" not in mon_cols:
                cur.execute("ALTER TABLE `monitored_identities` ADD COLUMN `deleted_at` TIMESTAMP NULL DEFAULT NULL AFTER `last_audited_at`;")
                cur.execute("ALTER TABLE `monitored_identities` ADD INDEX `idx_monitored_user_deleted` (`user_id`, `deleted_at`);")
                cur.execute("ALTER TABLE `monitored_identities` ADD INDEX `idx_monitored_fingerprint` (`identity_fingerprint`);")
                print(f"    [+] Added `monitored_identities.deleted_at` and indexes to `{db_name}`")

        # Check existing columns in identity_breach_records
        cur.execute("""
            SELECT COLUMN_NAME 
            FROM INFORMATION_SCHEMA.COLUMNS 
            WHERE TABLE_SCHEMA = %s AND TABLE_NAME = 'identity_breach_records';
        """, (db_name,))
        breach_cols = {row[0] for row in cur.fetchall()}

        if breach_cols:
            if "exposure_id" not in breach_cols:
                cur.execute("ALTER TABLE `identity_breach_records` ADD COLUMN `exposure_id` VARCHAR(64) NULL AFTER `id`;")
                cur.execute("ALTER TABLE `identity_breach_records` ADD UNIQUE INDEX `idx_breach_exposure_id` (`exposure_id`);")
                print(f"    [+] Added `identity_breach_records.exposure_id` to `{db_name}`")

            if "source_type" not in breach_cols:
                cur.execute("ALTER TABLE `identity_breach_records` ADD COLUMN `source_type` ENUM('provider_verified', 'synthetic_demo', 'user_reported') NOT NULL DEFAULT 'synthetic_demo' AFTER `exposure_id`;")
                cur.execute("ALTER TABLE `identity_breach_records` ADD INDEX `idx_breach_source_type` (`source_type`);")
                print(f"    [+] Added `identity_breach_records.source_type` to `{db_name}`")

            if "provider_name" not in breach_cols:
                cur.execute("ALTER TABLE `identity_breach_records` ADD COLUMN `provider_name` VARCHAR(100) NOT NULL DEFAULT 'Synthetic Demonstration Provider' AFTER `source_type`;")
                print(f"    [+] Added `identity_breach_records.provider_name` to `{db_name}`")

            if "provider_reference" not in breach_cols:
                cur.execute("ALTER TABLE `identity_breach_records` ADD COLUMN `provider_reference` VARCHAR(150) NULL AFTER `provider_name`;")
                print(f"    [+] Added `identity_breach_records.provider_reference` to `{db_name}`")

            if "remediation_status" not in breach_cols:
                cur.execute("ALTER TABLE `identity_breach_records` ADD COLUMN `remediation_status` ENUM('unresolved', 'in_progress', 'resolved', 'ignored') NOT NULL DEFAULT 'unresolved' AFTER `is_resolved`;")
                cur.execute("ALTER TABLE `identity_breach_records` ADD INDEX `idx_breach_remediation` (`remediation_status`);")
                print(f"    [+] Added `identity_breach_records.remediation_status` to `{db_name}`")

            if "remediation_notes" not in breach_cols:
                cur.execute("ALTER TABLE `identity_breach_records` ADD COLUMN `remediation_notes` TEXT NULL AFTER `remediation_status`;")
                print(f"    [+] Added `identity_breach_records.remediation_notes` to `{db_name}`")

            if "resolved_at" not in breach_cols:
                cur.execute("ALTER TABLE `identity_breach_records` ADD COLUMN `resolved_at` TIMESTAMP NULL DEFAULT NULL AFTER `remediation_notes`;")
                print(f"    [+] Added `identity_breach_records.resolved_at` to `{db_name}`")

            if "raw_details" not in breach_cols:
                cur.execute("ALTER TABLE `identity_breach_records` ADD COLUMN `raw_details` JSON NULL AFTER `resolved_at`;")
                print(f"    [+] Added `identity_breach_records.raw_details` to `{db_name}`")

            if "deleted_at" not in breach_cols:
                cur.execute("ALTER TABLE `identity_breach_records` ADD COLUMN `deleted_at` TIMESTAMP NULL DEFAULT NULL AFTER `created_at`;")
                print(f"    [+] Added `identity_breach_records.deleted_at` to `{db_name}`")

        # Check if impersonation_reports exists
        cur.execute("""
            SELECT TABLE_NAME 
            FROM INFORMATION_SCHEMA.TABLES 
            WHERE TABLE_SCHEMA = %s AND TABLE_NAME = 'impersonation_reports';
        """, (db_name,))
        has_imp_table = cur.fetchone()

        if not has_imp_table:
            cur.execute("""
                CREATE TABLE `impersonation_reports` (
                    `id` BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
                    `report_id` VARCHAR(64) NOT NULL UNIQUE,
                    `user_id` BIGINT UNSIGNED NOT NULL,
                    `monitored_identity_id` BIGINT UNSIGNED NULL,
                    `target_platform` VARCHAR(100) NOT NULL,
                    `impersonator_handle_url` VARCHAR(255) NOT NULL,
                    `evidence_notes` TEXT NOT NULL,
                    `status` ENUM('submitted', 'investigating', 'action_taken', 'dismissed') NOT NULL DEFAULT 'submitted',
                    `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    `deleted_at` TIMESTAMP NULL DEFAULT NULL,
                    FOREIGN KEY (`user_id`) REFERENCES `users`(`id`) ON DELETE CASCADE,
                    FOREIGN KEY (`monitored_identity_id`) REFERENCES `monitored_identities`(`id`) ON DELETE SET NULL,
                    INDEX `idx_impersonation_user` (`user_id`, `created_at`),
                    INDEX `idx_impersonation_status` (`status`)
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
            """)
            print(f"    [+] Created `impersonation_reports` table in `{db_name}`")

        # Check existing columns in payment_transactions (Migration 006)
        cur.execute("""
            SELECT COLUMN_NAME 
            FROM INFORMATION_SCHEMA.COLUMNS 
            WHERE TABLE_SCHEMA = %s AND TABLE_NAME = 'payment_transactions';
        """, (db_name,))
        tx_cols = {row[0] for row in cur.fetchall()}

        if tx_cols:
            if "analysis_id" not in tx_cols:
                cur.execute("ALTER TABLE `payment_transactions` ADD COLUMN `analysis_id` VARCHAR(64) NULL AFTER `id`;")
                cur.execute("ALTER TABLE `payment_transactions` ADD UNIQUE INDEX `idx_tx_analysis_id` (`analysis_id`);")
                print(f"    [+] Added `payment_transactions.analysis_id` to `{db_name}`")

            if "merchant_category" not in tx_cols:
                cur.execute("ALTER TABLE `payment_transactions` ADD COLUMN `merchant_category` VARCHAR(100) NOT NULL DEFAULT 'general_retail' AFTER `merchant`;")
                print(f"    [+] Added `payment_transactions.merchant_category` to `{db_name}`")

            if "country_code" not in tx_cols:
                cur.execute("ALTER TABLE `payment_transactions` ADD COLUMN `country_code` VARCHAR(10) NOT NULL DEFAULT 'US' AFTER `merchant_category`;")
                print(f"    [+] Added `payment_transactions.country_code` to `{db_name}`")

            if "is_card_present" not in tx_cols:
                cur.execute("ALTER TABLE `payment_transactions` ADD COLUMN `is_card_present` BOOLEAN NOT NULL DEFAULT FALSE AFTER `country_code`;")
                print(f"    [+] Added `payment_transactions.is_card_present` to `{db_name}`")

            if "device_reference" not in tx_cols:
                cur.execute("ALTER TABLE `payment_transactions` ADD COLUMN `device_reference` VARCHAR(100) NULL AFTER `is_card_present`;")
                print(f"    [+] Added `payment_transactions.device_reference` to `{db_name}`")

            if "payment_method" not in tx_cols:
                cur.execute("ALTER TABLE `payment_transactions` ADD COLUMN `payment_method` VARCHAR(50) NOT NULL DEFAULT 'credit_card' AFTER `device_reference`;")
                print(f"    [+] Added `payment_transactions.payment_method` to `{db_name}`")

            if "classification" not in tx_cols:
                cur.execute("ALTER TABLE `payment_transactions` ADD COLUMN `classification` ENUM('low', 'medium', 'high', 'critical', 'inconclusive') NOT NULL DEFAULT 'low' AFTER `fraud_score`;")
                cur.execute("ALTER TABLE `payment_transactions` ADD INDEX `idx_tx_classification` (`classification`);")
                print(f"    [+] Added `payment_transactions.classification` to `{db_name}`")

            if "detection_findings" not in tx_cols:
                cur.execute("ALTER TABLE `payment_transactions` ADD COLUMN `detection_findings` JSON NULL AFTER `risk_flags`;")
                print(f"    [+] Added `payment_transactions.detection_findings` to `{db_name}`")

            if "observed_facts" not in tx_cols:
                cur.execute("ALTER TABLE `payment_transactions` ADD COLUMN `observed_facts` JSON NULL AFTER `detection_findings`;")
                print(f"    [+] Added `payment_transactions.observed_facts` to `{db_name}`")

            if "recommended_actions" not in tx_cols:
                cur.execute("ALTER TABLE `payment_transactions` ADD COLUMN `recommended_actions` JSON NULL AFTER `observed_facts`;")
                print(f"    [+] Added `payment_transactions.recommended_actions` to `{db_name}`")

            if "explanation" not in tx_cols:
                cur.execute("ALTER TABLE `payment_transactions` ADD COLUMN `explanation` TEXT NULL AFTER `recommended_actions`;")
                print(f"    [+] Added `payment_transactions.explanation` to `{db_name}`")

            if "review_status" not in tx_cols:
                cur.execute("ALTER TABLE `payment_transactions` ADD COLUMN `review_status` ENUM('unreviewed', 'flagged', 'cleared', 'escalated') NOT NULL DEFAULT 'unreviewed' AFTER `status`;")
                cur.execute("ALTER TABLE `payment_transactions` ADD INDEX `idx_tx_review_status` (`review_status`);")
                print(f"    [+] Added `payment_transactions.review_status` to `{db_name}`")

            if "reviewer_notes" not in tx_cols:
                cur.execute("ALTER TABLE `payment_transactions` ADD COLUMN `reviewer_notes` TEXT NULL AFTER `review_status`;")
                print(f"    [+] Added `payment_transactions.reviewer_notes` to `{db_name}`")

            if "reviewed_at" not in tx_cols:
                cur.execute("ALTER TABLE `payment_transactions` ADD COLUMN `reviewed_at` TIMESTAMP NULL DEFAULT NULL AFTER `reviewer_notes`;")
                print(f"    [+] Added `payment_transactions.reviewed_at` to `{db_name}`")

            if "deleted_at" not in tx_cols:
                cur.execute("ALTER TABLE `payment_transactions` ADD COLUMN `deleted_at` TIMESTAMP NULL DEFAULT NULL AFTER `created_at`;")
                cur.execute("ALTER TABLE `payment_transactions` ADD INDEX `idx_tx_user_created` (`user_id`, `created_at`);")
                cur.execute("ALTER TABLE `payment_transactions` ADD INDEX `idx_tx_user_deleted` (`user_id`, `deleted_at`);")
                print(f"    [+] Added `payment_transactions.deleted_at` and indexes to `{db_name}`")

            # Check if transaction_reference has a UNIQUE index and drop it to allow duplicate reference fraud auditing
            cur.execute("""
                SELECT INDEX_NAME, NON_UNIQUE 
                FROM INFORMATION_SCHEMA.STATISTICS 
                WHERE TABLE_SCHEMA = %s AND TABLE_NAME = 'payment_transactions' AND INDEX_NAME = 'transaction_reference';
            """, (db_name,))
            ref_idx = cur.fetchone()
            if ref_idx and ref_idx[1] == 0:
                cur.execute("ALTER TABLE `payment_transactions` DROP INDEX `transaction_reference`;")
                cur.execute("ALTER TABLE `payment_transactions` ADD INDEX `idx_tx_reference` (`user_id`, `transaction_reference`);")
                print(f"    [+] Replaced UNIQUE constraint on `transaction_reference` with non-unique index in `{db_name}`")

            # -----------------------------------------------------------------
            # Migration 007: Privacy Protection Centre (Module 08)
            # -----------------------------------------------------------------
            migration_007_file = ROOT_DIR / "database" / "migrations" / "007_privacy_protection_hardening.sql"
            if migration_007_file.exists():
                with open(migration_007_file, "r", encoding="utf-8") as f:
                    sql_content = f.read()
                raw_statements = sql_content.split(";")
                for raw in raw_statements:
                    lines = [line for line in raw.splitlines() if not line.strip().startswith("--")]
                    cleaned = "\n".join(lines).strip()
                    if cleaned:
                        cur.execute(cleaned + ";")
                print(f"    [+] Migration 007 schema tables verified/applied to `{db_name}`")

            # Seed Data Brokers Catalogue if empty
            cur.execute("SELECT COUNT(*) FROM `data_brokers`;")
            broker_count = cur.fetchone()[0]
            if broker_count == 0:
                brokers_data = [
                    (
                        "IN_JUSTDIAL",
                        "Justdial Directory Services",
                        "https://www.justdial.com",
                        "IN_DPDP",
                        "IN",
                        '["contact_details", "phone_numbers", "local_business_listings", "consumer_inquiries"]',
                        "https://www.justdial.com/Privacy-Policy",
                        "https://www.justdial.com/Terms-of-Use",
                        "privacy@justdial.com",
                        '["email", "web_form"]',
                        "Mobile OTP verification or email ownership proof",
                        "Official Justdial Privacy Policy and Terms of Service (DPDP Act, 2023 Compliance Desk)",
                        "2026-03-01",
                        "moderate",
                        14
                    ),
                    (
                        "IN_INDIAMART",
                        "IndiaMART InterMESH Ltd",
                        "https://www.indiamart.com",
                        "IN_DPDP",
                        "IN",
                        '["business_contacts", "mobile_numbers", "email_addresses", "trade_profiles"]',
                        "https://www.indiamart.com/privacy-policy.html",
                        "https://help.indiamart.com/opt-out",
                        "grievance@indiamart.com",
                        '["email", "portal"]',
                        "Registered email verification and user profile authentication",
                        "IndiaMART Grievance Redressal and Privacy Policy Desk",
                        "2026-03-01",
                        "easy",
                        7
                    ),
                    (
                        "IN_TRADEINDIA",
                        "TradeIndia (Infocom Network Pvt Ltd)",
                        "https://www.tradeindia.com",
                        "IN_DPDP",
                        "IN",
                        '["merchant_profiles", "contact_numbers", "corporate_emails", "inquiry_logs"]',
                        "https://www.tradeindia.com/terms_and_conditions.html",
                        "https://www.tradeindia.com/feedback_complaint.html",
                        "helpdesk@tradeindia.com",
                        '["email", "web_form"]',
                        "Company identification and email confirmation",
                        "TradeIndia Terms & Conditions and Support Desk",
                        "2026-03-01",
                        "moderate",
                        14
                    ),
                    (
                        "IN_QUIKR",
                        "Quikr India Classifieds",
                        "https://www.quikr.com",
                        "IN_DPDP",
                        "IN",
                        '["classified_postings", "mobile_numbers", "approximate_location", "user_reviews"]',
                        "https://www.quikr.com/html/privacy_policy.php",
                        "https://www.quikr.com/html/help.php",
                        "privacy@quikr.com",
                        '["email", "web_form"]',
                        "Registered telephone number authentication",
                        "Quikr Privacy Policy and User Redressal Notice",
                        "2026-03-01",
                        "moderate",
                        10
                    ),
                    (
                        "IN_ZAUBA_CORP",
                        "Zauba Corp Corporate Registry",
                        "https://www.zaubacorp.com",
                        "IN_DPDP",
                        "IN",
                        '["director_identification_numbers", "corporate_directorships", "registered_addresses"]',
                        "https://www.zaubacorp.com/privacy",
                        "https://www.zaubacorp.com/contact-us",
                        "support@zaubacorp.com",
                        '["email"]',
                        "Government DIN proof and personal identity document redaction request",
                        "Ministry of Corporate Affairs Public Filing Aggregation Policy",
                        "2026-03-01",
                        "complex",
                        30
                    ),
                    (
                        "US_ACXIOM",
                        "Acxiom LLC",
                        "https://www.acxiom.com",
                        "US_CCPA",
                        "US",
                        '["consumer_demographics", "household_income", "marketing_segments", "postal_addresses"]',
                        "https://www.acxiom.com/privacy-philosophy/",
                        "https://isapps.acxiom.com/optout/optout.aspx",
                        "consumercare@acxiom.com",
                        '["portal", "web_form"]',
                        "Full legal name, physical address, and email identity verification",
                        "Acxiom Consumer Care Portal & California Privacy Rights Form",
                        "2026-03-01",
                        "easy",
                        14
                    ),
                    (
                        "US_LEXISNEXIS",
                        "LexisNexis Risk Solutions",
                        "https://risk.lexisnexis.com",
                        "US_CCPA",
                        "US",
                        '["public_records", "property_holdings", "court_records", "professional_licenses"]',
                        "https://risk.lexisnexis.com/privacy-policy",
                        "https://optout.lexisnexis.com/",
                        "privacy.inquiry@lexisnexis.com",
                        '["web_form", "email"]',
                        "Government photo identification and state residency documentation",
                        "LexisNexis Public Records Opt-Out Policy (US Law Enforcement & Consumer Rights)",
                        "2026-03-01",
                        "complex",
                        30
                    ),
                    (
                        "US_SPOKEO",
                        "Spokeo People Search",
                        "https://www.spokeo.com",
                        "US_CCPA",
                        "US",
                        '["people_search_records", "phone_directories", "social_media_profiles", "family_ties"]',
                        "https://www.spokeo.com/privacy",
                        "https://www.spokeo.com/optout",
                        "privacy@spokeo.com",
                        '["web_form", "api"]',
                        "Spokeo listing URL confirmation and recipient email verification",
                        "Spokeo Automated Opt-Out Suppression Engine",
                        "2026-03-01",
                        "easy",
                        3
                    ),
                    (
                        "US_WHITEPAGES",
                        "Whitepages Inc",
                        "https://www.whitepages.com",
                        "US_CCPA",
                        "US",
                        '["landline_mobile_numbers", "historical_addresses", "relatives_associations"]',
                        "https://www.whitepages.com/privacy",
                        "https://www.whitepages.com/suppression-requests",
                        "support@whitepages.com",
                        '["web_form", "manual_instructions"]',
                        "Verification phone call verification code entry",
                        "Whitepages Automated Record Suppression Portal",
                        "2026-03-01",
                        "moderate",
                        5
                    ),
                    (
                        "CA_CPPA_DROP",
                        "California DROP Registry (CPPA)",
                        "https://cppa.ca.gov",
                        "US_CCPA",
                        "US",
                        '["statewide_consumer_profiles", "cross_broker_identifiers", "advertising_segments"]',
                        "https://cppa.ca.gov/regulations/delete_act.html",
                        "https://cppa.ca.gov/drop",
                        "deleteact@cppa.ca.gov",
                        '["drop_registry", "portal"]',
                        "California residency proof and state verified digital credential",
                        "California Delete Act (SB 362) Statutory Data Rights Option Platform",
                        "2026-03-01",
                        "moderate",
                        45
                    ),
                    (
                        "EU_EPSILON",
                        "Epsilon International",
                        "https://www.epsilon.com",
                        "EU_GDPR",
                        "EU",
                        '["lifestyle_demographics", "transaction_intent", "email_marketing_lists"]',
                        "https://www.epsilon.com/emea/privacy-policy",
                        "https://www.epsilon.com/emea/consumer-preference-center",
                        "eudpo@epsilon.com",
                        '["portal", "email"]',
                        "Double opt-in email validation",
                        "Epsilon EMEA Data Protection Office & GDPR Preference Center",
                        "2026-03-01",
                        "easy",
                        14
                    )
                ]
                broker_sql = """
                    INSERT INTO `data_brokers` (
                        `broker_code`, `name`, `website_url`, `jurisdiction`, `country_code`,
                        `data_categories`, `privacy_policy_url`, `opt_out_url`, `contact_email`,
                        `request_methods`, `verification_requirements`, `documentation_source`,
                        `last_verified_date`, `removal_difficulty`, `typical_turnaround_days`
                    ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s);
                """
                cur.executemany(broker_sql, brokers_data)
                print(f"    [+] Seeded {len(brokers_data)} data broker entries into `{db_name}`")

            # -----------------------------------------------------------------
            # Migration 008: Privacy Legal Accuracy & Provider Catalogue Audit
            # -----------------------------------------------------------------
            cur.execute("""
                SELECT COLUMN_NAME 
                FROM INFORMATION_SCHEMA.COLUMNS 
                WHERE TABLE_SCHEMA = %s AND TABLE_NAME = 'data_brokers' AND COLUMN_NAME = 'provider_category';
            """, (db_name,))
            has_provider_category = cur.fetchone() is not None

            if not has_provider_category:
                migration_008_file = ROOT_DIR / "database" / "migrations" / "008_privacy_legal_accuracy_hardening.sql"
                if migration_008_file.exists():
                    with open(migration_008_file, "r", encoding="utf-8") as f:
                        sql_content = f.read()
                    statements = split_sql_statements(sql_content)
                    for stmt in statements:
                        execute_sql_safely(cur, stmt)
                    print(f"    [+] Migration 008 schema and provider audits applied to `{db_name}`")

            # -----------------------------------------------------------------
            # Migration 009: Privacy Semantics & Evidence Hardening
            # -----------------------------------------------------------------
            cur.execute("""
                SELECT COLUMN_NAME 
                FROM INFORMATION_SCHEMA.COLUMNS 
                WHERE TABLE_SCHEMA = %s AND TABLE_NAME = 'privacy_rights_requests' AND COLUMN_NAME = 'initial_due_date';
            """, (db_name,))
            has_initial_due_date = cur.fetchone() is not None

            if not has_initial_due_date:
                migration_009_file = ROOT_DIR / "database" / "migrations" / "009_privacy_semantics_and_evidence_hardening.sql"
                if migration_009_file.exists():
                    with open(migration_009_file, "r", encoding="utf-8") as f:
                        sql_content = f.read()
                    statements = split_sql_statements(sql_content)
                    for stmt in statements:
                        execute_sql_safely(cur, stmt)
                    print(f"    [+] Migration 009 semantics & evidence hardening applied to `{db_name}`")

            # -----------------------------------------------------------------
            # Migration 010: Account Security Monitoring Hardening (Module 07)
            # -----------------------------------------------------------------
            cur.execute("""
                SELECT TABLE_NAME 
                FROM INFORMATION_SCHEMA.TABLES 
                WHERE TABLE_SCHEMA = %s AND TABLE_NAME = 'account_security_events';
            """, (db_name,))
            has_account_security_events = cur.fetchone() is not None

            if not has_account_security_events:
                migration_010_file = ROOT_DIR / "database" / "migrations" / "010_account_security_monitoring.sql"
                if migration_010_file.exists():
                    with open(migration_010_file, "r", encoding="utf-8") as f:
                        sql_content = f.read()
                    statements = split_sql_statements(sql_content)
                    for stmt in statements:
                        execute_sql_safely(cur, stmt)
                    print(f"    [+] Migration 010 account security monitoring applied to `{db_name}`")

            # -----------------------------------------------------------------
            # Migration 011: Account Security Hardening & Device Tokens
            # -----------------------------------------------------------------
            cur.execute("""
                SELECT TABLE_NAME 
                FROM INFORMATION_SCHEMA.TABLES 
                WHERE TABLE_SCHEMA = %s AND TABLE_NAME = 'user_device_identifiers';
            """, (db_name,))
            has_user_device_identifiers = cur.fetchone() is not None

            if not has_user_device_identifiers:
                migration_011_file = ROOT_DIR / "database" / "migrations" / "011_account_security_hardening.sql"
                if migration_011_file.exists():
                    with open(migration_011_file, "r", encoding="utf-8") as f:
                        sql_content = f.read()
                    statements = split_sql_statements(sql_content)
                    for stmt in statements:
                        execute_sql_safely(cur, stmt)
                    print(f"    [+] Migration 011 account security hardening applied to `{db_name}`")

            # -----------------------------------------------------------------
            # Migration 012: Unified Risk Assessment Engine (Module 09)
            # -----------------------------------------------------------------
            cur.execute("""
                SELECT TABLE_NAME 
                FROM INFORMATION_SCHEMA.TABLES 
                WHERE TABLE_SCHEMA = %s AND TABLE_NAME = 'risk_assessments';
            """, (db_name,))
            has_risk_assessments = cur.fetchone() is not None

            if not has_risk_assessments:
                migration_012_file = ROOT_DIR / "database" / "migrations" / "012_unified_risk_engine.sql"
                if migration_012_file.exists():
                    with open(migration_012_file, "r", encoding="utf-8") as f:
                        sql_content = f.read()
                    statements = split_sql_statements(sql_content)
                    for stmt in statements:
                        execute_sql_safely(cur, stmt)
                    print(f"    [+] Migration 012 unified risk engine applied to `{db_name}`")

            # -----------------------------------------------------------------
            # Migration 013: Unified Threat Alerts, Incident Mgmt & Evidence Centre (Modules 10 & 11)
            # -----------------------------------------------------------------
            cur.execute("""
                SELECT TABLE_NAME 
                FROM INFORMATION_SCHEMA.TABLES 
                WHERE TABLE_SCHEMA = %s AND TABLE_NAME = 'evidence_records';
            """, (db_name,))
            has_evidence_records = cur.fetchone() is not None

            if not has_evidence_records:
                migration_013_file = ROOT_DIR / "database" / "migrations" / "013_incident_evidence_centre.sql"
                if migration_013_file.exists():
                    with open(migration_013_file, "r", encoding="utf-8") as f:
                        sql_content = f.read()
                    statements = split_sql_statements(sql_content)
                    for stmt in statements:
                        execute_sql_safely(cur, stmt)
                    print(f"    [+] Migration 013 incident evidence centre applied to `{db_name}`")

    conn.commit()
    conn.close()
    print(f"[+] Migrations completed successfully for `{db_name}`.")


def main():
    dev_db = os.getenv("DB_NAME", "idguard_db")
    test_db = os.getenv("TEST_DB_NAME", "idguard_test_db")
    
    for db in [dev_db, test_db]:
        run_migration_on_db(db)


if __name__ == "__main__":
    main()


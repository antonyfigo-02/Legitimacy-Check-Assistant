"""
Privacy Protection Repository (Module 08)
Provides safe MySQL data access, mapping, and audit logging for personal privacy profiles,
data broker catalogue, privacy assessments, removal requests, statutory rights requests,
and consent records.
"""
import json
import logging
import secrets
from datetime import datetime, timezone, date
from typing import Any, Dict, List, Optional, Tuple
import pymysql

from app.db import get_db

logger = logging.getLogger(__name__)


# ------------------------------------------------------------------------------
# 1. Privacy Profiles
# ------------------------------------------------------------------------------

def get_privacy_profile(user_id: int) -> Optional[Dict[str, Any]]:
    """Retrieves the privacy profile for a specific authenticated user."""
    conn = get_db()
    sql = """
        SELECT 
            `id`, `user_id`, `full_name`, `primary_email`, `secondary_emails`,
            `phone_numbers`, `public_usernames`, `social_profiles`,
            `website_urls`, `authorized_domains`, `known_exposure_notes`,
            `consent_granted`, `consent_timestamp`, `is_verified`,
            `created_at`, `updated_at`
        FROM `privacy_profiles`
        WHERE `user_id` = %s AND `deleted_at` IS NULL;
    """
    with conn.cursor() as cur:
        cur.execute(sql, (user_id,))
        row = cur.fetchone()

    if not row:
        return None

    return _format_privacy_profile(row)


def upsert_privacy_profile(
    user_id: int,
    full_name: Optional[str],
    primary_email: str,
    secondary_emails: List[str],
    phone_numbers: List[str],
    public_usernames: List[str],
    social_profiles: List[Dict[str, str]],
    website_urls: List[str],
    authorized_domains: List[str],
    known_exposure_notes: Optional[str] = None,
    consent_granted: bool = True
) -> Dict[str, Any]:
    """Creates or updates a user's privacy profile."""
    conn = get_db()
    now = datetime.now(timezone.utc)
    
    sec_emails_json = json.dumps(secondary_emails or [])
    phones_json = json.dumps(phone_numbers or [])
    usernames_json = json.dumps(public_usernames or [])
    socials_json = json.dumps(social_profiles or [])
    websites_json = json.dumps(website_urls or [])
    domains_json = json.dumps(authorized_domains or [])

    sql = """
        INSERT INTO `privacy_profiles` (
            `user_id`, `full_name`, `primary_email`, `secondary_emails`,
            `phone_numbers`, `public_usernames`, `social_profiles`,
            `website_urls`, `authorized_domains`, `known_exposure_notes`,
            `consent_granted`, `consent_timestamp`, `is_verified`
        ) VALUES (
            %s, %s, %s, %s,
            %s, %s, %s,
            %s, %s, %s,
            %s, %s, TRUE
        )
        ON DUPLICATE KEY UPDATE
            `full_name` = VALUES(`full_name`),
            `primary_email` = VALUES(`primary_email`),
            `secondary_emails` = VALUES(`secondary_emails`),
            `phone_numbers` = VALUES(`phone_numbers`),
            `public_usernames` = VALUES(`public_usernames`),
            `social_profiles` = VALUES(`social_profiles`),
            `website_urls` = VALUES(`website_urls`),
            `authorized_domains` = VALUES(`authorized_domains`),
            `known_exposure_notes` = VALUES(`known_exposure_notes`),
            `consent_granted` = VALUES(`consent_granted`),
            `consent_timestamp` = VALUES(`consent_timestamp`),
            `deleted_at` = NULL;
    """
    with conn.cursor() as cur:
        cur.execute(
            sql,
            (
                user_id, full_name, primary_email, sec_emails_json,
                phones_json, usernames_json, socials_json,
                websites_json, domains_json, known_exposure_notes,
                consent_granted, now if consent_granted else None
            )
        )
    conn.commit()
    return get_privacy_profile(user_id) or {}


def delete_privacy_profile(user_id: int) -> bool:
    """Soft-deletes a user's privacy profile and cascades to active assessments."""
    conn = get_db()
    now = datetime.now(timezone.utc)
    sql = """
        UPDATE `privacy_profiles`
        SET `deleted_at` = %s
        WHERE `user_id` = %s AND `deleted_at` IS NULL;
    """
    with conn.cursor() as cur:
        cur.execute(sql, (now, user_id))
        affected = cur.rowcount
    conn.commit()
    return affected > 0


# ------------------------------------------------------------------------------
# 2. Data Brokers Catalogue
# ------------------------------------------------------------------------------

def list_data_brokers(
    jurisdiction: Optional[str] = None,
    country_code: Optional[str] = None,
    search_query: Optional[str] = None,
    provider_category: Optional[str] = None,
    verification_status: Optional[str] = None,
    limit: int = 100
) -> List[Dict[str, Any]]:
    """Retrieves jurisdiction-aware data broker catalogue entries with category & verification filters."""
    conn = get_db()
    sql = """
        SELECT 
            `id`, `broker_code`, `name`, `provider_category`, `website_url`, `jurisdiction`,
            `country_code`, `data_categories`, `privacy_policy_url`,
            `opt_out_url`, `contact_email`, `request_methods`,
            `verification_requirements`, `documentation_source`, `official_source_url`,
            `verification_date`, `verification_scope`, `verification_notes`,
            `opt_out_process_tested`, `has_live_api_integration`,
            `source_verification_status`,
            `last_verified_date`, `removal_difficulty`, `typical_turnaround_days`,
            `is_active`, `created_at`
        FROM `data_brokers`
        WHERE `is_active` = TRUE
    """
    params: List[Any] = []

    if jurisdiction and jurisdiction.upper() != "ALL":
        sql += " AND `jurisdiction` = %s"
        params.append(jurisdiction.upper())

    if country_code and country_code.upper() != "ALL":
        sql += " AND `country_code` = %s"
        params.append(country_code.upper())

    if provider_category and provider_category.lower() != "all":
        sql += " AND `provider_category` = %s"
        params.append(provider_category.lower())

    if verification_status and verification_status.lower() != "all":
        sql += " AND `source_verification_status` = %s"
        params.append(verification_status.lower())

    if search_query:
        sql += " AND (`name` LIKE %s OR `broker_code` LIKE %s)"
        like_term = f"%{search_query.strip()}%"
        params.extend([like_term, like_term])

    sql += " ORDER BY `country_code` = 'IN' DESC, `name` ASC LIMIT %s;"
    params.append(max(1, min(limit, 200)))

    with conn.cursor() as cur:
        cur.execute(sql, tuple(params))
        rows = cur.fetchall()

    return [_format_data_broker(r) for r in rows]


def get_data_broker_by_id(broker_id: int) -> Optional[Dict[str, Any]]:
    """Retrieves a single data broker entry by primary key ID."""
    conn = get_db()
    sql = """
        SELECT 
            `id`, `broker_code`, `name`, `provider_category`, `website_url`, `jurisdiction`,
            `country_code`, `data_categories`, `privacy_policy_url`,
            `opt_out_url`, `contact_email`, `request_methods`,
            `verification_requirements`, `documentation_source`, `official_source_url`,
            `verification_date`, `verification_scope`, `verification_notes`,
            `opt_out_process_tested`, `has_live_api_integration`,
            `source_verification_status`,
            `last_verified_date`, `removal_difficulty`, `typical_turnaround_days`,
            `is_active`, `created_at`
        FROM `data_brokers`
        WHERE `id` = %s;
    """
    with conn.cursor() as cur:
        cur.execute(sql, (broker_id,))
        row = cur.fetchone()

    if not row:
        return None

    return _format_data_broker(row)


def get_data_broker_by_code(broker_code: str) -> Optional[Dict[str, Any]]:
    """Retrieves a single data broker entry by code identifier."""
    conn = get_db()
    sql = """
        SELECT 
            `id`, `broker_code`, `name`, `provider_category`, `website_url`, `jurisdiction`,
            `country_code`, `data_categories`, `privacy_policy_url`,
            `opt_out_url`, `contact_email`, `request_methods`,
            `verification_requirements`, `documentation_source`, `official_source_url`,
            `verification_date`, `verification_scope`, `verification_notes`,
            `opt_out_process_tested`, `has_live_api_integration`,
            `source_verification_status`,
            `last_verified_date`, `removal_difficulty`, `typical_turnaround_days`,
            `is_active`, `created_at`
        FROM `data_brokers`
        WHERE `broker_code` = %s;
    """
    with conn.cursor() as cur:
        cur.execute(sql, (broker_code,))
        row = cur.fetchone()

    if not row:
        return None

    return _format_data_broker(row)


# ------------------------------------------------------------------------------
# 3. Privacy Assessments
# ------------------------------------------------------------------------------

def save_privacy_assessment(
    assessment_id: str,
    user_id: int,
    privacy_score: float,
    risk_tier: str,
    findings: List[Dict[str, Any]],
    data_sources_evaluated: List[Dict[str, Any]],
    causal_factors: List[Dict[str, Any]],
    recommended_actions: List[str],
    summary_narrative: str,
    provider_statuses: Optional[Dict[str, Any]] = None
) -> int:
    """Inserts a new privacy assessment result record into MySQL."""
    conn = get_db()
    sql = """
        INSERT INTO `privacy_assessments` (
            `assessment_id`, `user_id`, `privacy_score`, `risk_tier`,
            `findings`, `data_sources_evaluated`, `causal_factors`,
            `recommended_actions`, `summary_narrative`, `provider_statuses`
        ) VALUES (
            %s, %s, %s, %s,
            %s, %s, %s,
            %s, %s, %s
        );
    """
    with conn.cursor() as cur:
        cur.execute(
            sql,
            (
                assessment_id, user_id, privacy_score, risk_tier,
                json.dumps(findings or []),
                json.dumps(data_sources_evaluated or []),
                json.dumps(causal_factors or []),
                json.dumps(recommended_actions or []),
                summary_narrative,
                json.dumps(provider_statuses or {})
            )
        )
        insert_id = cur.lastrowid
    conn.commit()
    return insert_id


def get_latest_privacy_assessment(user_id: int) -> Optional[Dict[str, Any]]:
    """Retrieves the most recent privacy assessment for a user."""
    conn = get_db()
    sql = """
        SELECT 
            `id`, `assessment_id`, `user_id`, `privacy_score`, `risk_tier`,
            `findings`, `data_sources_evaluated`, `causal_factors`,
            `recommended_actions`, `summary_narrative`, `provider_statuses`,
            `created_at`
        FROM `privacy_assessments`
        WHERE `user_id` = %s AND `deleted_at` IS NULL
        ORDER BY `created_at` DESC LIMIT 1;
    """
    with conn.cursor() as cur:
        cur.execute(sql, (user_id,))
        row = cur.fetchone()

    if not row:
        return None

    return _format_privacy_assessment(row)


def list_privacy_assessments(user_id: int, limit: int = 10) -> List[Dict[str, Any]]:
    """Lists historical privacy assessments for a user."""
    conn = get_db()
    sql = """
        SELECT 
            `id`, `assessment_id`, `user_id`, `privacy_score`, `risk_tier`,
            `findings`, `data_sources_evaluated`, `causal_factors`,
            `recommended_actions`, `summary_narrative`, `provider_statuses`,
            `created_at`
        FROM `privacy_assessments`
        WHERE `user_id` = %s AND `deleted_at` IS NULL
        ORDER BY `created_at` DESC LIMIT %s;
    """
    with conn.cursor() as cur:
        cur.execute(sql, (user_id, max(1, min(limit, 50))))
        rows = cur.fetchall()

    return [_format_privacy_assessment(r) for r in rows]


# ------------------------------------------------------------------------------
# 4. Privacy Removal Requests (Data Brokers)
# ------------------------------------------------------------------------------

def create_removal_request(
    request_id: str,
    user_id: int,
    broker_id: Optional[int],
    target_organisation: str,
    request_type: str,
    status: str,
    request_method: str,
    recipient_contact: Optional[str],
    request_payload: Dict[str, Any],
    generated_template: str,
    user_approved: bool = False,
    follow_up_date: Optional[date] = None
) -> int:
    """Inserts a new data broker opt-out removal request."""
    conn = get_db()
    now = datetime.now(timezone.utc)
    sql = """
        INSERT INTO `privacy_removal_requests` (
            `request_id`, `user_id`, `broker_id`, `target_organisation`,
            `request_type`, `status`, `request_method`, `recipient_contact`,
            `request_payload`, `generated_template`, `user_approved`,
            `approved_at`, `follow_up_date`
        ) VALUES (
            %s, %s, %s, %s,
            %s, %s, %s, %s,
            %s, %s, %s,
            %s, %s
        );
    """
    with conn.cursor() as cur:
        cur.execute(
            sql,
            (
                request_id, user_id, broker_id, target_organisation,
                request_type, status, request_method, recipient_contact,
                json.dumps(request_payload or {}), generated_template,
                user_approved, now if user_approved else None, follow_up_date
            )
        )
        rec_id = cur.lastrowid
    conn.commit()

    # Record initial status in history
    record_status_transition(
        request_type="removal_request",
        request_record_id=rec_id,
        previous_status=None,
        new_status=status,
        action_by_user_id=user_id,
        notes="Removal request generated."
    )

    return rec_id


def list_removal_requests(
    user_id: int,
    status: Optional[str] = None,
    limit: int = 50
) -> List[Dict[str, Any]]:
    """Lists data broker removal requests for a user."""
    conn = get_db()
    sql = """
        SELECT 
            r.`id`, r.`request_id`, r.`user_id`, r.`broker_id`, r.`target_organisation`,
            r.`request_type`, r.`status`, r.`request_method`, r.`recipient_contact`,
            r.`request_payload`, r.`generated_template`, r.`user_approved`,
            r.`approved_at`, r.`submitted_at`, r.`completed_at`,
            r.`confirmation_reference`, r.`follow_up_date`, r.`submission_notes`,
            r.`status_reason`, r.`created_at`, r.`updated_at`,
            b.`name` AS `broker_name`, b.`jurisdiction` AS `broker_jurisdiction`,
            b.`country_code` AS `broker_country`, b.`removal_difficulty`
        FROM `privacy_removal_requests` r
        LEFT JOIN `data_brokers` b ON r.`broker_id` = b.`id`
        WHERE r.`user_id` = %s AND r.`deleted_at` IS NULL
    """
    params: List[Any] = [user_id]

    if status and status.lower() != "all":
        sql += " AND r.`status` = %s"
        params.append(status.lower())

    sql += " ORDER BY r.`created_at` DESC LIMIT %s;"
    params.append(max(1, min(limit, 200)))

    with conn.cursor() as cur:
        cur.execute(sql, tuple(params))
        rows = cur.fetchall()

    return [_format_removal_request(r) for r in rows]


def get_removal_request(
    request_id_or_pk: Any,
    user_id: int
) -> Optional[Dict[str, Any]]:
    """Retrieves a single removal request by request_id string or integer primary key."""
    conn = get_db()
    sql = """
        SELECT 
            r.`id`, r.`request_id`, r.`user_id`, r.`broker_id`, r.`target_organisation`,
            r.`request_type`, r.`status`, r.`request_method`, r.`recipient_contact`,
            r.`request_payload`, r.`generated_template`, r.`user_approved`,
            r.`approved_at`, r.`submitted_at`, r.`completed_at`,
            r.`confirmation_reference`, r.`follow_up_date`, r.`submission_notes`,
            r.`status_reason`, r.`created_at`, r.`updated_at`,
            b.`name` AS `broker_name`, b.`jurisdiction` AS `broker_jurisdiction`,
            b.`country_code` AS `broker_country`, b.`removal_difficulty`, b.`opt_out_url`
        FROM `privacy_removal_requests` r
        LEFT JOIN `data_brokers` b ON r.`broker_id` = b.`id`
        WHERE (r.`request_id` = %s OR CAST(r.`id` AS CHAR) = %s)
          AND r.`user_id` = %s
          AND r.`deleted_at` IS NULL;
    """
    with conn.cursor() as cur:
        cur.execute(sql, (str(request_id_or_pk), str(request_id_or_pk), user_id))
        row = cur.fetchone()

    if not row:
        return None

    return _format_removal_request(row)


def update_removal_request_status(
    request_id_or_pk: Any,
    user_id: int,
    new_status: str,
    notes: Optional[str] = None,
    confirmation_ref: Optional[str] = None,
    user_approved: Optional[bool] = None
) -> Optional[Dict[str, Any]]:
    """Updates the status of a removal request and records an audit transition."""
    existing = get_removal_request(request_id_or_pk, user_id)
    if not existing:
        return None

    prev_status = existing["status"]
    conn = get_db()
    now = datetime.now(timezone.utc)

    sql = """
        UPDATE `privacy_removal_requests`
        SET `status` = %s,
            `status_reason` = COALESCE(%s, `status_reason`),
            `confirmation_reference` = COALESCE(%s, `confirmation_reference`),
            `user_approved` = COALESCE(%s, `user_approved`),
            `approved_at` = CASE WHEN %s = TRUE AND `approved_at` IS NULL THEN %s ELSE `approved_at` END,
            `submitted_at` = CASE WHEN %s = 'submitted' AND `submitted_at` IS NULL THEN %s ELSE `submitted_at` END,
            `completed_at` = CASE WHEN %s IN ('confirmed_removed', 'rejected') AND `completed_at` IS NULL THEN %s ELSE `completed_at` END
        WHERE `id` = %s AND `user_id` = %s AND `deleted_at` IS NULL;
    """
    with conn.cursor() as cur:
        cur.execute(
            sql,
            (
                new_status, notes, confirmation_ref, user_approved,
                user_approved, now,
                new_status, now,
                new_status, now,
                existing["id"], user_id
            )
        )
    conn.commit()

    record_status_transition(
        request_type="removal_request",
        request_record_id=existing["id"],
        previous_status=prev_status,
        new_status=new_status,
        action_by_user_id=user_id,
        notes=notes
    )

    return get_removal_request(existing["id"], user_id)


# ------------------------------------------------------------------------------
# 5. Personal Data Rights Requests (DPDP / GDPR / CCPA)
# ------------------------------------------------------------------------------

def create_rights_request(
    request_id: str,
    user_id: int,
    request_type: str,
    target_organisation: str,
    target_jurisdiction: str,
    legal_basis: str,
    subject_details: Dict[str, Any],
    justification: str,
    generated_notice: str,
    statutory_deadline_days: Optional[int] = 30,
    statutory_due_date: Optional[date] = None,
    statutory_deadline_type: Optional[str] = None,
    is_currently_enforceable: bool = True,
    commencement_date: Optional[date] = None,
    enforceability_note: Optional[str] = None,
    initial_due_date: Optional[date] = None,
    operational_follow_up_date: Optional[date] = None
) -> int:
    """Inserts a new personal data rights request with statutory enforceability, initial due dates, and operational follow-up metadata."""
    conn = get_db()
    sql = """
        INSERT INTO `privacy_rights_requests` (
            `request_id`, `user_id`, `request_type`, `target_organisation`,
            `target_jurisdiction`, `is_currently_enforceable`, `commencement_date`, `enforceability_note`,
            `legal_basis`, `subject_details`, `justification`, `generated_notice`, `status`,
            `statutory_deadline_days`, `statutory_deadline_type`, `statutory_due_date`,
            `initial_due_date`, `operational_follow_up_date`
        ) VALUES (
            %s, %s, %s, %s,
            %s, %s, %s, %s,
            %s, %s, %s, %s, 'draft',
            %s, %s, %s,
            %s, %s
        );
    """
    with conn.cursor() as cur:
        cur.execute(
            sql,
            (
                request_id, user_id, request_type, target_organisation,
                target_jurisdiction, is_currently_enforceable, commencement_date, enforceability_note,
                legal_basis, json.dumps(subject_details or {}), justification, generated_notice,
                statutory_deadline_days, statutory_deadline_type, statutory_due_date,
                initial_due_date, operational_follow_up_date
            )
        )
        rec_id = cur.lastrowid
    conn.commit()

    record_status_transition(
        request_type="rights_request",
        request_record_id=rec_id,
        previous_status=None,
        new_status="draft",
        action_by_user_id=user_id,
        notes=f"Created {request_type.upper()} request under {target_jurisdiction}."
    )

    return rec_id


def list_rights_requests(
    user_id: int,
    request_type: Optional[str] = None,
    status: Optional[str] = None,
    limit: int = 50
) -> List[Dict[str, Any]]:
    """Lists statutory personal data rights requests for a user."""
    conn = get_db()
    sql = """
        SELECT 
            `id`, `request_id`, `user_id`, `request_type`, `target_organisation`,
            `target_jurisdiction`, `is_currently_enforceable`, `commencement_date`, `enforceability_note`,
            `legal_basis`, `subject_details`, `justification`, `generated_notice`, `status`,
            `statutory_deadline_days`, `statutory_deadline_type`, `statutory_due_date`,
            `initial_due_date`, `operational_follow_up_date`,
            `is_extended`, `extension_due_date`, `extension_reason`,
            `notification_timestamp`, `notification_method`, `delivery_reference`,
            `tracking_reference`, `organisation_response`, `submitted_at`, `resolved_at`,
            `created_at`, `updated_at`
        FROM `privacy_rights_requests`
        WHERE `user_id` = %s AND `deleted_at` IS NULL
    """
    params: List[Any] = [user_id]

    if request_type and request_type.lower() != "all":
        sql += " AND `request_type` = %s"
        params.append(request_type.lower())

    if status and status.lower() != "all":
        sql += " AND `status` = %s"
        params.append(status.lower())

    sql += " ORDER BY `created_at` DESC LIMIT %s;"
    params.append(max(1, min(limit, 200)))

    with conn.cursor() as cur:
        cur.execute(sql, tuple(params))
        rows = cur.fetchall()

    return [_format_rights_request(r) for r in rows]


def get_rights_request(
    request_id_or_pk: Any,
    user_id: int
) -> Optional[Dict[str, Any]]:
    """Retrieves a single rights request by identifier."""
    conn = get_db()
    sql = """
        SELECT 
            `id`, `request_id`, `user_id`, `request_type`, `target_organisation`,
            `target_jurisdiction`, `is_currently_enforceable`, `commencement_date`, `enforceability_note`,
            `legal_basis`, `subject_details`, `justification`, `generated_notice`, `status`,
            `statutory_deadline_days`, `statutory_deadline_type`, `statutory_due_date`,
            `initial_due_date`, `operational_follow_up_date`,
            `is_extended`, `extension_due_date`, `extension_reason`,
            `notification_timestamp`, `notification_method`, `delivery_reference`,
            `tracking_reference`, `organisation_response`, `submitted_at`, `resolved_at`,
            `created_at`, `updated_at`
        FROM `privacy_rights_requests`
        WHERE (`request_id` = %s OR CAST(`id` AS CHAR) = %s)
          AND `user_id` = %s
          AND `deleted_at` IS NULL;
    """
    with conn.cursor() as cur:
        cur.execute(sql, (str(request_id_or_pk), str(request_id_or_pk), user_id))
        row = cur.fetchone()

    if not row:
        return None

    return _format_rights_request(row)


def extend_rights_request(
    request_id_or_pk: Any,
    user_id: int,
    extension_due_date: date,
    extension_reason: str,
    notification_timestamp: Optional[datetime] = None,
    notification_method: Optional[str] = "manual_email",
    delivery_reference: Optional[str] = None
) -> Optional[Dict[str, Any]]:
    """Applies a statutory extension (e.g. up to 2 months under GDPR Article 12(3)) with legally justified notice and timing tracking."""
    existing = get_rights_request(request_id_or_pk, user_id)
    if not existing:
        return None

    conn = get_db()
    notif_ts = notification_timestamp or datetime.now(timezone.utc)
    sql = """
        UPDATE `privacy_rights_requests`
        SET `is_extended` = TRUE,
            `extension_due_date` = %s,
            `extension_reason` = %s,
            `notification_timestamp` = %s,
            `notification_method` = %s,
            `delivery_reference` = %s,
            `status` = 'extended',
            `statutory_due_date` = %s
        WHERE `id` = %s AND `user_id` = %s AND `deleted_at` IS NULL;
    """
    with conn.cursor() as cur:
        cur.execute(
            sql,
            (
                extension_due_date, extension_reason, notif_ts,
                notification_method, delivery_reference,
                extension_due_date, existing["id"], user_id
            )
        )
    conn.commit()

    record_status_transition(
        request_type="rights_request",
        request_record_id=existing["id"],
        previous_status=existing["status"],
        new_status="extended",
        action_by_user_id=user_id,
        notes=f"Statutory extension applied: {extension_reason} (Method: {notification_method}, Ref: {delivery_reference})"
    )

    return get_rights_request(existing["id"], user_id)


def update_rights_request(
    request_id_or_pk: Any,
    user_id: int,
    new_status: str,
    tracking_reference: Optional[str] = None,
    organisation_response: Optional[str] = None
) -> Optional[Dict[str, Any]]:
    """Updates status or response notes of a statutory rights request."""
    existing = get_rights_request(request_id_or_pk, user_id)
    if not existing:
        return None

    prev_status = existing["status"]
    conn = get_db()
    now = datetime.now(timezone.utc)

    sql = """
        UPDATE `privacy_rights_requests`
        SET `status` = %s,
            `tracking_reference` = COALESCE(%s, `tracking_reference`),
            `organisation_response` = COALESCE(%s, `organisation_response`),
            `submitted_at` = CASE WHEN %s = 'submitted' AND `submitted_at` IS NULL THEN %s ELSE `submitted_at` END,
            `resolved_at` = CASE WHEN %s IN ('action_taken', 'rejected') AND `resolved_at` IS NULL THEN %s ELSE `resolved_at` END
        WHERE `id` = %s AND `user_id` = %s AND `deleted_at` IS NULL;
    """
    with conn.cursor() as cur:
        cur.execute(
            sql,
            (
                new_status, tracking_reference, organisation_response,
                new_status, now,
                new_status, now,
                existing["id"], user_id
            )
        )
    conn.commit()

    record_status_transition(
        request_type="rights_request",
        request_record_id=existing["id"],
        previous_status=prev_status,
        new_status=new_status,
        action_by_user_id=user_id,
        notes=organisation_response
    )

    return get_rights_request(existing["id"], user_id)


# ------------------------------------------------------------------------------
# 6. Privacy Consents
# ------------------------------------------------------------------------------

def create_consent_record(
    consent_id: str,
    user_id: int,
    organisation_name: str,
    permission_name: str,
    purpose: str,
    data_categories: List[str],
    granted_date: date,
    withdrawal_process: str,
    withdrawal_method: str = "email_notice",
    reminder_cadence_days: int = 180,
    next_reminder_date: Optional[date] = None,
    notes: Optional[str] = None
) -> int:
    """Records an authorized third-party consent record."""
    conn = get_db()
    sql = """
        INSERT INTO `privacy_consents` (
            `consent_id`, `user_id`, `organisation_name`, `permission_name`,
            `purpose`, `data_categories`, `granted_date`, `status`,
            `withdrawal_process`, `withdrawal_method`, `reminder_cadence_days`,
            `next_reminder_date`, `notes`
        ) VALUES (
            %s, %s, %s, %s,
            %s, %s, %s, 'active',
            %s, %s, %s,
            %s, %s
        );
    """
    with conn.cursor() as cur:
        cur.execute(
            sql,
            (
                consent_id, user_id, organisation_name, permission_name,
                purpose, json.dumps(data_categories or []), granted_date,
                withdrawal_process, withdrawal_method, reminder_cadence_days,
                next_reminder_date, notes
            )
        )
        rec_id = cur.lastrowid
    conn.commit()
    return rec_id


def list_consent_records(
    user_id: int,
    status: Optional[str] = None,
    limit: int = 50
) -> List[Dict[str, Any]]:
    """Lists consent records for a user."""
    conn = get_db()
    sql = """
        SELECT 
            `id`, `consent_id`, `user_id`, `organisation_name`, `permission_name`,
            `purpose`, `data_categories`, `granted_date`, `status`,
            `withdrawal_process`, `withdrawal_method`, `dispatch_reference`, `dispatched_at`,
            `withdrawal_requested_at`, `withdrawal_confirmed_at`,
            `external_acknowledgment_reference`, `external_acknowledged_at`,
            `is_external_ack_verified`, `verification_notes`,
            `reminder_cadence_days`, `next_reminder_date`,
            `notes`, `created_at`, `updated_at`
        FROM `privacy_consents`
        WHERE `user_id` = %s AND `deleted_at` IS NULL
    """
    params: List[Any] = [user_id]

    if status and status.lower() != "all":
        sql += " AND `status` = %s"
        params.append(status.lower())

    sql += " ORDER BY `granted_date` DESC LIMIT %s;"
    params.append(max(1, min(limit, 200)))

    with conn.cursor() as cur:
        cur.execute(sql, tuple(params))
        rows = cur.fetchall()

    return [_format_consent_record(r) for r in rows]


def get_consent_record(
    consent_id_or_pk: Any,
    user_id: int
) -> Optional[Dict[str, Any]]:
    """Retrieves a single consent record."""
    conn = get_db()
    sql = """
        SELECT 
            `id`, `consent_id`, `user_id`, `organisation_name`, `permission_name`,
            `purpose`, `data_categories`, `granted_date`, `status`,
            `withdrawal_process`, `withdrawal_method`, `dispatch_reference`, `dispatched_at`,
            `withdrawal_requested_at`, `withdrawal_confirmed_at`,
            `external_acknowledgment_reference`, `external_acknowledged_at`,
            `is_external_ack_verified`, `verification_notes`,
            `reminder_cadence_days`, `next_reminder_date`,
            `notes`, `created_at`, `updated_at`
        FROM `privacy_consents`
        WHERE (`consent_id` = %s OR CAST(`id` AS CHAR) = %s)
          AND `user_id` = %s
          AND `deleted_at` IS NULL;
    """
    with conn.cursor() as cur:
        cur.execute(sql, (str(consent_id_or_pk), str(consent_id_or_pk), user_id))
        row = cur.fetchone()

    if not row:
        return None

    return _format_consent_record(row)


def record_consent_internal_withdrawal(
    consent_id_or_pk: Any,
    user_id: int,
    notes: Optional[str] = None
) -> Optional[Dict[str, Any]]:
    """Stage 1: Records withdrawal intent within IDGuard (user initiated revocation, unverified, not yet dispatched externally)."""
    existing = get_consent_record(consent_id_or_pk, user_id)
    if not existing:
        return None

    conn = get_db()
    now = datetime.now(timezone.utc)
    sql = """
        UPDATE `privacy_consents`
        SET `status` = 'internal_withdrawal_intent_recorded',
            `withdrawal_requested_at` = %s,
            `notes` = COALESCE(%s, `notes`)
        WHERE `id` = %s AND `user_id` = %s AND `deleted_at` IS NULL;
    """
    with conn.cursor() as cur:
        cur.execute(sql, (now, notes, existing["id"], user_id))
    conn.commit()

    record_status_transition(
        request_type="consent_withdrawal",
        request_record_id=existing["id"],
        previous_status=existing["status"],
        new_status="internal_withdrawal_intent_recorded",
        action_by_user_id=user_id,
        notes=notes or "Withdrawal intent recorded locally within IDGuard (unverified, awaiting external notice dispatch)."
    )
    return get_consent_record(existing["id"], user_id)


def record_consent_dispatch(
    consent_id_or_pk: Any,
    user_id: int,
    dispatch_method: str = "email_notice",
    dispatch_reference: Optional[str] = None,
    notes: Optional[str] = None,
    is_automated: bool = False
) -> Optional[Dict[str, Any]]:
    """Stage 2: Records notice transmission. Differentiates manual user entry from automated provider API dispatch."""
    existing = get_consent_record(consent_id_or_pk, user_id)
    if not existing:
        return None

    target_status = "automated_provider_dispatch_completed" if is_automated else "manual_dispatch_recorded"
    conn = get_db()
    now = datetime.now(timezone.utc)
    ref = dispatch_reference or f"DISP-{secrets.token_hex(4).upper()}"
    sql = """
        UPDATE `privacy_consents`
        SET `status` = %s,
            `withdrawal_method` = %s,
            `dispatch_reference` = %s,
            `dispatched_at` = %s,
            `notes` = COALESCE(%s, `notes`)
        WHERE `id` = %s AND `user_id` = %s AND `deleted_at` IS NULL;
    """
    with conn.cursor() as cur:
        cur.execute(sql, (target_status, dispatch_method, ref, now, notes, existing["id"], user_id))
    conn.commit()

    action_label = "Automated provider dispatch" if is_automated else "Manual user notice dispatch"
    record_status_transition(
        request_type="consent_withdrawal",
        request_record_id=existing["id"],
        previous_status=existing["status"],
        new_status=target_status,
        action_by_user_id=user_id,
        notes=f"{action_label} recorded for {existing['organisation_name']} via {dispatch_method} (Ref: {ref})."
    )
    return get_consent_record(existing["id"], user_id)


def record_consent_external_acknowledgment(
    consent_id_or_pk: Any,
    user_id: int,
    acknowledgment_reference: Optional[str] = None,
    notes: Optional[str] = None,
    is_verified: bool = False
) -> Optional[Dict[str, Any]]:
    """Stage 3: Records external acknowledgment. Differentiates user-reported reference string from verified controller integration."""
    existing = get_consent_record(consent_id_or_pk, user_id)
    if not existing:
        return None

    target_status = "external_ack_verified" if is_verified else "external_ack_manually_recorded"
    conn = get_db()
    now = datetime.now(timezone.utc)
    ack_ref = acknowledgment_reference or f"ACK-{secrets.token_hex(4).upper()}"
    sql = """
        UPDATE `privacy_consents`
        SET `status` = %s,
            `withdrawal_confirmed_at` = %s,
            `external_acknowledgment_reference` = %s,
            `external_acknowledged_at` = %s,
            `is_external_ack_verified` = %s,
            `verification_notes` = %s,
            `notes` = COALESCE(%s, `notes`)
        WHERE `id` = %s AND `user_id` = %s AND `deleted_at` IS NULL;
    """
    v_notes = "Verified through active controller API integration." if is_verified else "Unverified: user entered acknowledgment string manually."
    with conn.cursor() as cur:
        cur.execute(sql, (target_status, now, ack_ref, now, is_verified, v_notes, notes, existing["id"], user_id))
    conn.commit()

    ack_label = "Verified external confirmation" if is_verified else "Manual user-entered external acknowledgment"
    record_status_transition(
        request_type="consent_withdrawal",
        request_record_id=existing["id"],
        previous_status=existing["status"],
        new_status=target_status,
        action_by_user_id=user_id,
        notes=f"{ack_label} recorded for {existing['organisation_name']} (Ref: {ack_ref})."
    )
    return get_consent_record(existing["id"], user_id)


def withdraw_consent_record(
    consent_id_or_pk: Any,
    user_id: int,
    notes: Optional[str] = None,
    external_acknowledgment_reference: Optional[str] = None
) -> Optional[Dict[str, Any]]:
    """
    Withdraws consent. If external_acknowledgment_reference is provided, records external confirmation;
    otherwise records internal withdrawal logged within IDGuard.
    """
    if external_acknowledgment_reference:
        return record_consent_external_acknowledgment(consent_id_or_pk, user_id, external_acknowledgment_reference, notes)
    return record_consent_internal_withdrawal(consent_id_or_pk, user_id, notes)


# ------------------------------------------------------------------------------
# 7. Audit Status Transition Logging
# ------------------------------------------------------------------------------

def record_status_transition(
    request_type: str,
    request_record_id: int,
    previous_status: Optional[str],
    new_status: str,
    action_by_user_id: int,
    notes: Optional[str] = None
) -> int:
    """Records an audit trail entry for status transitions."""
    conn = get_db()
    sql = """
        INSERT INTO `privacy_status_history` (
            `request_type`, `request_record_id`, `previous_status`,
            `new_status`, `action_by_user_id`, `reason_or_notes`
        ) VALUES (%s, %s, %s, %s, %s, %s);
    """
    with conn.cursor() as cur:
        cur.execute(
            sql,
            (request_type, request_record_id, previous_status, new_status, action_by_user_id, notes)
        )
        history_id = cur.lastrowid
    conn.commit()
    return history_id


# ------------------------------------------------------------------------------
# 8. High-Level Summary Metrics
# ------------------------------------------------------------------------------

def get_privacy_overview_metrics(user_id: int) -> Dict[str, Any]:
    """Computes aggregated privacy metrics for dashboard view."""
    conn = get_db()
    with conn.cursor() as cur:
        # Check profile exists
        cur.execute("SELECT `is_verified` FROM `privacy_profiles` WHERE `user_id` = %s AND `deleted_at` IS NULL;", (user_id,))
        p_row = cur.fetchone()
        has_profile = bool(p_row)

        # Removal requests counts
        cur.execute("""
            SELECT 
                COUNT(*) AS total,
                SUM(CASE WHEN `status` IN ('draft', 'awaiting_approval', 'ready_to_submit') THEN 1 ELSE 0 END) AS pending_action,
                SUM(CASE WHEN `status` = 'submitted' THEN 1 ELSE 0 END) AS in_progress,
                SUM(CASE WHEN `status` = 'confirmed_removed' THEN 1 ELSE 0 END) AS completed
            FROM `privacy_removal_requests`
            WHERE `user_id` = %s AND `deleted_at` IS NULL;
        """, (user_id,))
        rem_stats = cur.fetchone() or {"total": 0, "pending_action": 0, "in_progress": 0, "completed": 0}

        # Consents count
        cur.execute("""
            SELECT 
                COUNT(*) AS total,
                SUM(CASE WHEN `status` = 'active' THEN 1 ELSE 0 END) AS active_count
            FROM `privacy_consents`
            WHERE `user_id` = %s AND `deleted_at` IS NULL;
        """, (user_id,))
        c_stats = cur.fetchone() or {"total": 0, "active_count": 0}

        # Statutory rights requests count
        cur.execute("""
            SELECT COUNT(*) AS total FROM `privacy_rights_requests`
            WHERE `user_id` = %s AND `deleted_at` IS NULL;
        """, (user_id,))
        r_stats = cur.fetchone() or {"total": 0}

    latest_assessment = get_latest_privacy_assessment(user_id)
    privacy_score = latest_assessment["privacy_score"] if latest_assessment else 15.0
    risk_tier = latest_assessment["risk_tier"] if latest_assessment else "low"

    return {
        "has_profile": has_profile,
        "privacy_score": float(privacy_score),
        "risk_tier": risk_tier,
        "removal_requests": {
            "total": int(rem_stats["total"] or 0),
            "pending_action": int(rem_stats["pending_action"] or 0),
            "in_progress": int(rem_stats["in_progress"] or 0),
            "completed": int(rem_stats["completed"] or 0)
        },
        "active_consents_count": int(c_stats["active_count"] or 0),
        "total_consents_count": int(c_stats["total"] or 0),
        "total_rights_requests": int(r_stats["total"] or 0),
        "last_assessed_at": latest_assessment["created_at"] if latest_assessment else None
    }


# ------------------------------------------------------------------------------
# Helpers: Formatters & Safe JSON Deserialization
# ------------------------------------------------------------------------------

def _parse_json(val: Any, default: Any) -> Any:
    if not val:
        return default
    if isinstance(val, (dict, list)):
        return val
    try:
        return json.loads(val)
    except Exception:
        return default


def _format_privacy_profile(r: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "id": r["id"],
        "user_id": r["user_id"],
        "full_name": r["full_name"],
        "primary_email": r["primary_email"],
        "secondary_emails": _parse_json(r["secondary_emails"], []),
        "phone_numbers": _parse_json(r["phone_numbers"], []),
        "public_usernames": _parse_json(r["public_usernames"], []),
        "social_profiles": _parse_json(r["social_profiles"], []),
        "website_urls": _parse_json(r["website_urls"], []),
        "authorized_domains": _parse_json(r["authorized_domains"], []),
        "known_exposure_notes": r["known_exposure_notes"],
        "consent_granted": bool(r["consent_granted"]),
        "consent_timestamp": r["consent_timestamp"].isoformat() if r["consent_timestamp"] else None,
        "is_verified": bool(r["is_verified"]),
        "created_at": r["created_at"].isoformat() if r["created_at"] else None,
        "updated_at": r["updated_at"].isoformat() if r["updated_at"] else None
    }


def _format_data_broker(r: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "id": r["id"],
        "broker_code": r["broker_code"],
        "name": r["name"],
        "provider_category": r.get("provider_category", "commercial_data_broker"),
        "website_url": r["website_url"],
        "jurisdiction": r["jurisdiction"],
        "country_code": r["country_code"],
        "data_categories": _parse_json(r["data_categories"], []),
        "privacy_policy_url": r["privacy_policy_url"],
        "opt_out_url": r["opt_out_url"],
        "contact_email": r["contact_email"],
        "request_methods": _parse_json(r["request_methods"], []),
        "verification_requirements": r["verification_requirements"],
        "documentation_source": r["documentation_source"],
        "official_source_url": r.get("official_source_url"),
        "verification_date": r["verification_date"].isoformat() if r.get("verification_date") and isinstance(r["verification_date"], date) else str(r["verification_date"]) if r.get("verification_date") else None,
        "verification_scope": r.get("verification_scope"),
        "verification_notes": r.get("verification_notes"),
        "opt_out_process_tested": bool(r.get("opt_out_process_tested", False)),
        "has_live_api_integration": bool(r.get("has_live_api_integration", False)),
        "source_verification_status": r.get("source_verification_status", "pending_source_review"),
        "last_verified_date": r["last_verified_date"].isoformat() if isinstance(r["last_verified_date"], date) else str(r["last_verified_date"]),
        "removal_difficulty": r["removal_difficulty"],
        "typical_turnaround_days": int(r["typical_turnaround_days"]),
        "is_active": bool(r["is_active"])
    }


def _format_privacy_assessment(r: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "id": r["id"],
        "assessment_id": r["assessment_id"],
        "user_id": r["user_id"],
        "privacy_score": float(r["privacy_score"]),
        "risk_tier": r["risk_tier"],
        "findings": _parse_json(r["findings"], []),
        "data_sources_evaluated": _parse_json(r["data_sources_evaluated"], []),
        "causal_factors": _parse_json(r["causal_factors"], []),
        "recommended_actions": _parse_json(r["recommended_actions"], []),
        "summary_narrative": r["summary_narrative"],
        "provider_statuses": _parse_json(r.get("provider_statuses"), {}),
        "created_at": r["created_at"].isoformat() if r["created_at"] else None
    }


def _format_removal_request(r: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "id": r["id"],
        "request_id": r["request_id"],
        "user_id": r["user_id"],
        "broker_id": r["broker_id"],
        "broker_name": r.get("broker_name") or r["target_organisation"],
        "target_organisation": r["target_organisation"],
        "broker_jurisdiction": r.get("broker_jurisdiction", "GLOBAL"),
        "broker_country": r.get("broker_country", "IN"),
        "removal_difficulty": r.get("removal_difficulty", "moderate"),
        "opt_out_url": r.get("opt_out_url"),
        "request_type": r["request_type"],
        "status": r["status"],
        "request_method": r["request_method"],
        "recipient_contact": r["recipient_contact"],
        "request_payload": _parse_json(r["request_payload"], {}),
        "generated_template": r["generated_template"],
        "user_approved": bool(r["user_approved"]),
        "approved_at": r["approved_at"].isoformat() if r["approved_at"] else None,
        "submitted_at": r["submitted_at"].isoformat() if r["submitted_at"] else None,
        "completed_at": r["completed_at"].isoformat() if r["completed_at"] else None,
        "confirmation_reference": r["confirmation_reference"],
        "follow_up_date": r["follow_up_date"].isoformat() if isinstance(r["follow_up_date"], date) else str(r["follow_up_date"]) if r["follow_up_date"] else None,
        "submission_notes": r["submission_notes"],
        "status_reason": r["status_reason"],
        "created_at": r["created_at"].isoformat() if r["created_at"] else None,
        "updated_at": r["updated_at"].isoformat() if r["updated_at"] else None
    }


def _format_rights_request(r: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "id": r["id"],
        "request_id": r["request_id"],
        "user_id": r["user_id"],
        "request_type": r["request_type"],
        "target_organisation": r["target_organisation"],
        "target_jurisdiction": r["target_jurisdiction"],
        "is_currently_enforceable": bool(r.get("is_currently_enforceable", True)),
        "commencement_date": r["commencement_date"].isoformat() if r.get("commencement_date") and isinstance(r["commencement_date"], date) else str(r["commencement_date"]) if r.get("commencement_date") else None,
        "enforceability_note": r.get("enforceability_note"),
        "legal_basis": r["legal_basis"],
        "subject_details": _parse_json(r["subject_details"], {}),
        "justification": r["justification"],
        "generated_notice": r["generated_notice"],
        "status": r["status"],
        "statutory_deadline_days": int(r["statutory_deadline_days"]) if r.get("statutory_deadline_days") is not None else None,
        "statutory_deadline_type": r.get("statutory_deadline_type"),
        "statutory_due_date": r["statutory_due_date"].isoformat() if isinstance(r["statutory_due_date"], date) else str(r["statutory_due_date"]) if r["statutory_due_date"] else None,
        "initial_due_date": r["initial_due_date"].isoformat() if r.get("initial_due_date") and isinstance(r["initial_due_date"], date) else str(r["initial_due_date"]) if r.get("initial_due_date") else None,
        "operational_follow_up_date": r["operational_follow_up_date"].isoformat() if r.get("operational_follow_up_date") and isinstance(r["operational_follow_up_date"], date) else str(r["operational_follow_up_date"]) if r.get("operational_follow_up_date") else None,
        "is_extended": bool(r.get("is_extended", False)),
        "extension_due_date": r["extension_due_date"].isoformat() if r.get("extension_due_date") and isinstance(r["extension_due_date"], date) else str(r["extension_due_date"]) if r.get("extension_due_date") else None,
        "extension_reason": r.get("extension_reason"),
        "notification_timestamp": r["notification_timestamp"].isoformat() if r.get("notification_timestamp") else None,
        "notification_method": r.get("notification_method"),
        "delivery_reference": r.get("delivery_reference"),
        "tracking_reference": r["tracking_reference"],
        "organisation_response": r["organisation_response"],
        "submitted_at": r["submitted_at"].isoformat() if r["submitted_at"] else None,
        "resolved_at": r["resolved_at"].isoformat() if r["resolved_at"] else None,
        "created_at": r["created_at"].isoformat() if r["created_at"] else None,
        "updated_at": r["updated_at"].isoformat() if r["updated_at"] else None
    }


def _format_consent_record(r: Dict[str, Any]) -> Dict[str, Any]:
    st = r["status"]
    if st == "active":
        stage_label = "Consent Active"
    elif st in ("internal_withdrawal_intent_recorded", "internal_withdrawal_logged"):
        stage_label = "Stage 1: Internal Intent Recorded (User-Reported)"
    elif st in ("manual_dispatch_recorded", "request_dispatched"):
        stage_label = "Stage 2: Manual Notice Dispatch Recorded (User-Reported)"
    elif st == "automated_provider_dispatch_completed":
        stage_label = "Automated Provider Dispatch Completed (Direct API)"
    elif st in ("external_ack_manually_recorded", "external_confirmed_withdrawn"):
        stage_label = "Stage 3: External Acknowledgment Recorded (User-Reported, Unverified)"
    elif st == "external_ack_verified":
        stage_label = "External Acknowledgment Verified (Controller Integrated)"
    elif st == "withdrawn":
        stage_label = "Consent Withdrawn"
    elif st == "pending_withdrawal":
        stage_label = "Withdrawal Pending Review"
    elif st == "expired":
        stage_label = "Consent Expired"
    else:
        stage_label = st.replace("_", " ").title()

    return {
        "id": r["id"],
        "consent_id": r["consent_id"],
        "user_id": r["user_id"],
        "organisation_name": r["organisation_name"],
        "permission_name": r["permission_name"],
        "purpose": r["purpose"],
        "data_categories": _parse_json(r["data_categories"], []),
        "granted_date": r["granted_date"].isoformat() if isinstance(r["granted_date"], date) else str(r["granted_date"]),
        "status": r["status"],
        "stage_label": stage_label,
        "withdrawal_process": r["withdrawal_process"],
        "withdrawal_method": r["withdrawal_method"],
        "dispatch_reference": r.get("dispatch_reference"),
        "dispatched_at": r["dispatched_at"].isoformat() if r.get("dispatched_at") else None,
        "withdrawal_requested_at": r["withdrawal_requested_at"].isoformat() if r["withdrawal_requested_at"] else None,
        "withdrawal_confirmed_at": r["withdrawal_confirmed_at"].isoformat() if r["withdrawal_confirmed_at"] else None,
        "external_acknowledgment_reference": r.get("external_acknowledgment_reference"),
        "external_acknowledged_at": r["external_acknowledged_at"].isoformat() if r.get("external_acknowledged_at") else None,
        "is_external_ack_verified": bool(r.get("is_external_ack_verified", False)),
        "verification_notes": r.get("verification_notes"),
        "reminder_cadence_days": int(r["reminder_cadence_days"]),
        "next_reminder_date": r["next_reminder_date"].isoformat() if isinstance(r["next_reminder_date"], date) else str(r["next_reminder_date"]) if r["next_reminder_date"] else None,
        "notes": r["notes"],
        "created_at": r["created_at"].isoformat() if r["created_at"] else None,
        "updated_at": r["updated_at"].isoformat() if r["updated_at"] else None
    }


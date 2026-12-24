"""
IDGuard Identity Exposure & Breach Repository.
Handles all MySQL persistence for monitored identities, breach exposures,
threat alerts, and impersonation reports with strict user isolation and soft deletion.
"""
import json
import logging
from typing import Dict, Any, List, Optional
from datetime import datetime, timezone

from ..db import get_db

logger = logging.getLogger(__name__)


def create_monitored_identity(
    user_id: int,
    asset_type: str,
    asset_value: str,
    masked_value: str,
    identity_fingerprint: str,
    label: Optional[str],
    verification_token: str,
    monitoring_consent: bool,
    status: str = "monitored",
    verification_status: str = "pending"
) -> int:
    """Inserts a new monitored identity record."""
    conn = get_db()
    with conn.cursor() as cur:
        sql = """
            INSERT INTO `monitored_identities` (
                `user_id`, `asset_type`, `asset_value`, `identity_fingerprint`,
                `masked_value`, `label`, `verification_token`, `verification_status`,
                `monitoring_consent`, `status`, `exposure_count`, `current_exposure_score`
            ) VALUES (
                %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, 0, 0.00
            );
        """
        cur.execute(
            sql,
            (
                user_id, asset_type, asset_value, identity_fingerprint,
                masked_value, label, verification_token, verification_status,
                monitoring_consent, status
            )
        )
        inserted_id = cur.lastrowid
    conn.commit()
    return inserted_id


def get_monitored_identity_by_id(identity_id: int, user_id: int) -> Optional[Dict[str, Any]]:
    """Fetches a monitored identity ensuring user ownership and not deleted."""
    conn = get_db()
    with conn.cursor() as cur:
        sql = """
            SELECT 
                `id`, `user_id`, `asset_type`, `asset_value`, `identity_fingerprint`,
                `masked_value`, `label`, `status`, `verification_status`,
                `verification_token`, `verified_at`, `monitoring_consent`,
                `exposure_count`, `impersonation_alerts_count`, `current_exposure_score`,
                `last_audited_at`, `created_at`
            FROM `monitored_identities`
            WHERE `id` = %s AND `user_id` = %s AND `deleted_at` IS NULL;
        """
        cur.execute(sql, (identity_id, user_id))
        row = cur.fetchone()
    if not row:
        return None

    return {
        "id": row["id"],
        "user_id": row["user_id"],
        "asset_type": row["asset_type"],
        "asset_value": row["asset_value"],
        "identity_fingerprint": row["identity_fingerprint"],
        "masked_value": row["masked_value"],
        "label": row["label"],
        "status": row["status"],
        "verification_status": row["verification_status"],
        "verification_token": row["verification_token"],
        "verified_at": row["verified_at"].isoformat() if row.get("verified_at") else None,
        "monitoring_consent": bool(row["monitoring_consent"]),
        "exposure_count": row["exposure_count"],
        "impersonation_alerts_count": row["impersonation_alerts_count"],
        "current_exposure_score": float(row["current_exposure_score"]),
        "last_audited_at": row["last_audited_at"].isoformat() if row.get("last_audited_at") else None,
        "created_at": row["created_at"].isoformat() if row.get("created_at") else None
    }


def list_user_monitored_identities(user_id: int) -> List[Dict[str, Any]]:
    """Retrieves all active monitored identities for a given user."""
    conn = get_db()
    with conn.cursor() as cur:
        sql = """
            SELECT 
                `id`, `user_id`, `asset_type`, `asset_value`, `identity_fingerprint`,
                `masked_value`, `label`, `status`, `verification_status`,
                `verified_at`, `monitoring_consent`, `exposure_count`,
                `impersonation_alerts_count`, `current_exposure_score`,
                `last_audited_at`, `created_at`
            FROM `monitored_identities`
            WHERE `user_id` = %s AND `deleted_at` IS NULL
            ORDER BY `created_at` DESC;
        """
        cur.execute(sql, (user_id,))
        rows = cur.fetchall()

    results = []
    for r in rows:
        results.append({
            "id": r["id"],
            "user_id": r["user_id"],
            "asset_type": r["asset_type"],
            "asset_value": r["asset_value"],
            "identity_fingerprint": r["identity_fingerprint"],
            "masked_value": r["masked_value"],
            "label": r["label"],
            "status": r["status"],
            "verification_status": r["verification_status"],
            "verified_at": r["verified_at"].isoformat() if r.get("verified_at") else None,
            "monitoring_consent": bool(r["monitoring_consent"]),
            "exposure_count": r["exposure_count"],
            "impersonation_alerts_count": r["impersonation_alerts_count"],
            "current_exposure_score": float(r["current_exposure_score"]),
            "last_audited_at": r["last_audited_at"].isoformat() if r.get("last_audited_at") else None,
            "created_at": r["created_at"].isoformat() if r.get("created_at") else None
        })
    return results


def update_identity_verification(
    identity_id: int,
    user_id: int,
    verification_status: str,
    verified_at: Optional[datetime]
) -> bool:
    """Updates verification status and verified timestamp."""
    conn = get_db()
    with conn.cursor() as cur:
        sql = """
            UPDATE `monitored_identities`
            SET `verification_status` = %s, `verified_at` = %s
            WHERE `id` = %s AND `user_id` = %s AND `deleted_at` IS NULL;
        """
        cur.execute(sql, (verification_status, verified_at, identity_id, user_id))
        affected = cur.rowcount
    conn.commit()
    return affected > 0


def update_identity_score_and_status(
    identity_id: int,
    exposure_count: int,
    exposure_score: float,
    status: str,
    last_audited_at: datetime
) -> bool:
    """Updates exposure score, count, status, and audit timestamp."""
    conn = get_db()
    with conn.cursor() as cur:
        sql = """
            UPDATE `monitored_identities`
            SET `exposure_count` = %s,
                `current_exposure_score` = %s,
                `status` = %s,
                `last_audited_at` = %s
            WHERE `id` = %s;
        """
        cur.execute(sql, (exposure_count, exposure_score, status, last_audited_at, identity_id))
        affected = cur.rowcount
    conn.commit()
    return affected > 0


def soft_delete_monitored_identity(identity_id: int, user_id: int) -> bool:
    """Soft deletes a monitored identity (Right to Erasure) and associated breach records."""
    now = datetime.now(timezone.utc)
    conn = get_db()
    with conn.cursor() as cur:
        cur.execute("""
            UPDATE `monitored_identities`
            SET `deleted_at` = %s
            WHERE `id` = %s AND `user_id` = %s AND `deleted_at` IS NULL;
        """, (now, identity_id, user_id))
        affected = cur.rowcount

        if affected > 0:
            cur.execute("""
                UPDATE `identity_breach_records`
                SET `deleted_at` = %s
                WHERE `monitored_identity_id` = %s AND `deleted_at` IS NULL;
            """, (now, identity_id))
    conn.commit()
    return affected > 0


def save_or_update_breach_record(
    monitored_identity_id: int,
    exposure_id: str,
    breach_name: str,
    breach_date: Optional[str],
    exposed_data_classes: List[str],
    severity: str,
    source_type: str,
    provider_name: str,
    provider_reference: Optional[str],
    raw_details: Optional[Dict[str, Any]] = None
) -> int:
    """Inserts a breach exposure record or updates if already exists for this exposure_id."""
    conn = get_db()
    with conn.cursor() as cur:
        cur.execute("""
            SELECT `id` FROM `identity_breach_records`
            WHERE `exposure_id` = %s AND `deleted_at` IS NULL;
        """, (exposure_id,))
        existing = cur.fetchone()

        classes_json = json.dumps(exposed_data_classes)
        details_json = json.dumps(raw_details or {})

        if existing:
            record_id = existing["id"]
            cur.execute("""
                UPDATE `identity_breach_records`
                SET `breach_source` = %s,
                    `breach_date` = %s,
                    `exposed_data_classes` = %s,
                    `severity` = %s,
                    `source_type` = %s,
                    `provider_name` = %s,
                    `provider_reference` = %s,
                    `raw_details` = %s
                WHERE `id` = %s;
            """, (
                breach_name, breach_date, classes_json, severity,
                source_type, provider_name, provider_reference, details_json, record_id
            ))
        else:
            cur.execute("""
                INSERT INTO `identity_breach_records` (
                    `monitored_identity_id`, `exposure_id`, `breach_source`,
                    `breach_date`, `exposed_data_classes`, `severity`,
                    `source_type`, `provider_name`, `provider_reference`,
                    `is_resolved`, `remediation_status`, `raw_details`
                ) VALUES (
                    %s, %s, %s, %s, %s, %s, %s, %s, %s, FALSE, 'unresolved', %s
                );
            """, (
                monitored_identity_id, exposure_id, breach_name,
                breach_date, classes_json, severity,
                source_type, provider_name, provider_reference, details_json
            ))
            record_id = cur.lastrowid
    conn.commit()
    return record_id


def list_breach_records_for_user(
    user_id: int,
    monitored_identity_id: Optional[int] = None,
    remediation_status: Optional[str] = None
) -> List[Dict[str, Any]]:
    """Retrieves all breach exposures belonging to a user across monitored identities."""
    conn = get_db()
    with conn.cursor() as cur:
        sql = """
            SELECT 
                b.`id`, b.`exposure_id`, b.`monitored_identity_id`,
                b.`breach_source`, b.`breach_date`, b.`exposed_data_classes`,
                b.`severity`, b.`source_type`, b.`provider_name`,
                b.`provider_reference`, b.`is_resolved`, b.`remediation_status`,
                b.`remediation_notes`, b.`resolved_at`, b.`raw_details`,
                b.`created_at`, m.`asset_type`, m.`masked_value`
            FROM `identity_breach_records` b
            INNER JOIN `monitored_identities` m ON b.`monitored_identity_id` = m.`id`
            WHERE m.`user_id` = %s 
              AND b.`deleted_at` IS NULL 
              AND m.`deleted_at` IS NULL
        """
        params: List[Any] = [user_id]

        if monitored_identity_id:
            sql += " AND b.`monitored_identity_id` = %s"
            params.append(monitored_identity_id)

        if remediation_status:
            sql += " AND b.`remediation_status` = %s"
            params.append(remediation_status)

        sql += " ORDER BY b.`breach_date` DESC, b.`created_at` DESC;"

        cur.execute(sql, tuple(params))
        rows = cur.fetchall()

    results = []
    for r in rows:
        exposed_classes = []
        if r["exposed_data_classes"]:
            try:
                exposed_classes = json.loads(r["exposed_data_classes"]) if isinstance(r["exposed_data_classes"], str) else r["exposed_data_classes"]
            except Exception:
                exposed_classes = []

        raw_details = {}
        if r["raw_details"]:
            try:
                raw_details = json.loads(r["raw_details"]) if isinstance(r["raw_details"], str) else r["raw_details"]
            except Exception:
                raw_details = {}

        results.append({
            "id": r["id"],
            "exposure_id": r["exposure_id"],
            "monitored_identity_id": r["monitored_identity_id"],
            "breach_name": r["breach_source"],
            "breach_date": str(r["breach_date"]) if r.get("breach_date") else None,
            "exposed_data_classes": exposed_classes,
            "severity": r["severity"],
            "source_type": r["source_type"],
            "provider_name": r["provider_name"],
            "provider_reference": r["provider_reference"],
            "is_resolved": bool(r["is_resolved"]),
            "remediation_status": r["remediation_status"],
            "remediation_notes": r["remediation_notes"],
            "resolved_at": r["resolved_at"].isoformat() if r.get("resolved_at") else None,
            "raw_details": raw_details,
            "created_at": r["created_at"].isoformat() if r.get("created_at") else None,
            "asset_type": r["asset_type"],
            "masked_value": r["masked_value"]
        })
    return results


def get_breach_record_by_id(exposure_id_or_pk: str, user_id: int) -> Optional[Dict[str, Any]]:
    """Retrieves a single breach exposure ensuring user ownership."""
    conn = get_db()
    with conn.cursor() as cur:
        sql = """
            SELECT 
                b.`id`, b.`exposure_id`, b.`monitored_identity_id`,
                b.`breach_source`, b.`breach_date`, b.`exposed_data_classes`,
                b.`severity`, b.`source_type`, b.`provider_name`,
                b.`provider_reference`, b.`is_resolved`, b.`remediation_status`,
                b.`remediation_notes`, b.`resolved_at`, b.`raw_details`,
                b.`created_at`, m.`asset_type`, m.`masked_value`
            FROM `identity_breach_records` b
            INNER JOIN `monitored_identities` m ON b.`monitored_identity_id` = m.`id`
            WHERE (b.`exposure_id` = %s OR CAST(b.`id` AS CHAR) = %s)
              AND m.`user_id` = %s 
              AND b.`deleted_at` IS NULL 
              AND m.`deleted_at` IS NULL;
        """
        cur.execute(sql, (exposure_id_or_pk, exposure_id_or_pk, user_id))
        r = cur.fetchone()

    if not r:
        return None

    exposed_classes = []
    if r["exposed_data_classes"]:
        try:
            exposed_classes = json.loads(r["exposed_data_classes"]) if isinstance(r["exposed_data_classes"], str) else r["exposed_data_classes"]
        except Exception:
            exposed_classes = []

    raw_details = {}
    if r["raw_details"]:
        try:
            raw_details = json.loads(r["raw_details"]) if isinstance(r["raw_details"], str) else r["raw_details"]
        except Exception:
            raw_details = {}

    return {
        "id": r["id"],
        "exposure_id": r["exposure_id"],
        "monitored_identity_id": r["monitored_identity_id"],
        "breach_name": r["breach_source"],
        "breach_date": str(r["breach_date"]) if r.get("breach_date") else None,
        "exposed_data_classes": exposed_classes,
        "severity": r["severity"],
        "source_type": r["source_type"],
        "provider_name": r["provider_name"],
        "provider_reference": r["provider_reference"],
        "is_resolved": bool(r["is_resolved"]),
        "remediation_status": r["remediation_status"],
        "remediation_notes": r["remediation_notes"],
        "resolved_at": r["resolved_at"].isoformat() if r.get("resolved_at") else None,
        "raw_details": raw_details,
        "created_at": r["created_at"].isoformat() if r.get("created_at") else None,
        "asset_type": r["asset_type"],
        "masked_value": r["masked_value"]
    }


def update_breach_remediation_status(
    exposure_id_or_pk: str,
    user_id: int,
    remediation_status: str,
    remediation_notes: Optional[str] = None
) -> bool:
    """Updates remediation status for a breach record belonging to the user."""
    is_resolved = remediation_status == "resolved"
    resolved_at = datetime.now(timezone.utc) if is_resolved else None

    conn = get_db()
    with conn.cursor() as cur:
        sql = """
            UPDATE `identity_breach_records` b
            INNER JOIN `monitored_identities` m ON b.`monitored_identity_id` = m.`id`
            SET b.`remediation_status` = %s,
                b.`is_resolved` = %s,
                b.`resolved_at` = %s,
                b.`remediation_notes` = COALESCE(%s, b.`remediation_notes`)
            WHERE (b.`exposure_id` = %s OR CAST(b.`id` AS CHAR) = %s)
              AND m.`user_id` = %s
              AND b.`deleted_at` IS NULL;
        """
        cur.execute(
            sql,
            (
                remediation_status, is_resolved, resolved_at,
                remediation_notes, exposure_id_or_pk, exposure_id_or_pk, user_id
            )
        )
        affected = cur.rowcount
    conn.commit()
    return affected > 0


def create_threat_alert_if_not_exists(
    user_id: int,
    title: str,
    summary: str,
    severity: str,
    incident_reference: str,
    recommended_action: str
) -> Optional[int]:
    """Creates an entry in threat_alerts if an alert with same incident_reference does not exist."""
    conn = get_db()
    with conn.cursor() as cur:
        cur.execute("""
            SELECT `id` FROM `threat_alerts`
            WHERE `user_id` = %s AND `incident_reference` = %s;
        """, (user_id, incident_reference))
        existing = cur.fetchone()
        if existing:
            return existing["id"]

        cur.execute("""
            INSERT INTO `threat_alerts` (
                `user_id`, `title`, `summary`, `severity`,
                `module_source`, `is_read`, `incident_reference`,
                `recommended_action`
            ) VALUES (
                %s, %s, %s, %s, 'identity_exposure', FALSE, %s, %s
            );
        """, (user_id, title, summary, severity, incident_reference, recommended_action))
        alert_id = cur.lastrowid
    conn.commit()
    return alert_id


def create_impersonation_report(
    report_id: str,
    user_id: int,
    target_platform: str,
    impersonator_handle_url: str,
    evidence_notes: str,
    monitored_identity_id: Optional[int] = None
) -> int:
    """Inserts an impersonation incident report."""
    conn = get_db()
    with conn.cursor() as cur:
        cur.execute("""
            INSERT INTO `impersonation_reports` (
                `report_id`, `user_id`, `monitored_identity_id`,
                `target_platform`, `impersonator_handle_url`,
                `evidence_notes`, `status`
            ) VALUES (
                %s, %s, %s, %s, %s, %s, 'submitted'
            );
        """, (
            report_id, user_id, monitored_identity_id,
            target_platform, impersonator_handle_url, evidence_notes
        ))
        report_pk = cur.lastrowid

        if monitored_identity_id:
            cur.execute("""
                UPDATE `monitored_identities`
                SET `impersonation_alerts_count` = `impersonation_alerts_count` + 1
                WHERE `id` = %s AND `user_id` = %s;
            """, (monitored_identity_id, user_id))
    conn.commit()
    return report_pk


def list_user_impersonation_reports(user_id: int) -> List[Dict[str, Any]]:
    """Retrieves all impersonation reports submitted by the user."""
    conn = get_db()
    with conn.cursor() as cur:
        cur.execute("""
            SELECT 
                `id`, `report_id`, `monitored_identity_id`,
                `target_platform`, `impersonator_handle_url`,
                `evidence_notes`, `status`, `created_at`
            FROM `impersonation_reports`
            WHERE `user_id` = %s AND `deleted_at` IS NULL
            ORDER BY `created_at` DESC;
        """, (user_id,))
        rows = cur.fetchall()

    results = []
    for r in rows:
        results.append({
            "id": r["id"],
            "report_id": r["report_id"],
            "monitored_identity_id": r["monitored_identity_id"],
            "target_platform": r["target_platform"],
            "impersonator_handle_url": r["impersonator_handle_url"],
            "evidence_notes": r["evidence_notes"],
            "status": r["status"],
            "created_at": r["created_at"].isoformat() if r.get("created_at") else None
        })
    return results

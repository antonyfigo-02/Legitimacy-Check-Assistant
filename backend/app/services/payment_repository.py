"""
IDGuard Payment Fraud & Transaction Velocity Repository (Module 06).
Provides MySQL persistence, history querying, baseline aggregation,
threat alerting, and soft-deletion for payment transaction dossiers.
"""
import json
import logging
from typing import Dict, Any, List, Optional, Tuple
from datetime import datetime, timezone

from ..db import get_db

logger = logging.getLogger(__name__)


def create_payment_transaction(
    user_id: int,
    analysis_id: str,
    transaction_reference: str,
    amount: float,
    currency: str,
    merchant_name: str,
    merchant_category: str,
    channel: str,
    country_code: str,
    is_card_present: bool,
    device_reference: Optional[str],
    payment_method: str,
    fraud_score: float,
    classification: str,
    detection_findings: Dict[str, Any],
    observed_facts: Dict[str, Any],
    recommended_actions: List[str],
    explanation: str,
    transaction_timestamp: datetime,
    status: str = "under_review",
    review_status: str = "unreviewed"
) -> int:
    """Inserts an analyzed payment transaction record into MySQL."""
    conn = get_db()
    sql = """
        INSERT INTO `payment_transactions` (
            `user_id`, `analysis_id`, `transaction_reference`, `amount`,
            `currency`, `merchant`, `merchant_category`, `channel`,
            `country_code`, `is_card_present`, `device_reference`,
            `payment_method`, `fraud_score`, `classification`,
            `risk_flags`, `detection_findings`, `observed_facts`,
            `recommended_actions`, `explanation`, `status`,
            `review_status`, `transaction_timestamp`
        ) VALUES (
            %s, %s, %s, %s,
            %s, %s, %s, %s,
            %s, %s, %s,
            %s, %s, %s,
            %s, %s, %s,
            %s, %s, %s,
            %s, %s
        );
    """
    findings_json = json.dumps(detection_findings)
    facts_json = json.dumps(observed_facts)
    actions_json = json.dumps(recommended_actions)
    flags_json = json.dumps(detection_findings.get("triggered_flags", []))

    with conn.cursor() as cur:
        cur.execute(
            sql,
            (
                user_id, analysis_id, transaction_reference, amount,
                currency, merchant_name, merchant_category, channel,
                country_code, is_card_present, device_reference,
                payment_method, fraud_score, classification,
                flags_json, findings_json, facts_json,
                actions_json, explanation, status,
                review_status, transaction_timestamp
            )
        )
        record_id = cur.lastrowid
    conn.commit()
    return record_id


def get_payment_transaction_by_id(analysis_id_or_pk: str, user_id: int) -> Optional[Dict[str, Any]]:
    """Retrieves a single payment transaction record ensuring user ownership."""
    conn = get_db()
    sql = """
        SELECT 
            `id`, `analysis_id`, `user_id`, `transaction_reference`, `amount`,
            `currency`, `merchant`, `merchant_category`, `channel`,
            `country_code`, `is_card_present`, `device_reference`,
            `payment_method`, `fraud_score`, `classification`,
            `risk_flags`, `detection_findings`, `observed_facts`,
            `recommended_actions`, `explanation`, `status`,
            `review_status`, `reviewer_notes`, `reviewed_at`,
            `transaction_timestamp`, `created_at`
        FROM `payment_transactions`
        WHERE (`analysis_id` = %s OR CAST(`id` AS CHAR) = %s)
          AND `user_id` = %s
          AND `deleted_at` IS NULL;
    """
    with conn.cursor() as cur:
        cur.execute(sql, (analysis_id_or_pk, analysis_id_or_pk, user_id))
        row = cur.fetchone()

    if not row:
        return None

    return _format_transaction_row(row)


def list_user_payment_transactions(
    user_id: int,
    classification: Optional[str] = None,
    channel: Optional[str] = None,
    review_status: Optional[str] = None,
    limit: int = 50,
    offset: int = 0
) -> List[Dict[str, Any]]:
    """Retrieves chronological payment transactions for the authenticated user."""
    conn = get_db()
    sql = """
        SELECT 
            `id`, `analysis_id`, `user_id`, `transaction_reference`, `amount`,
            `currency`, `merchant`, `merchant_category`, `channel`,
            `country_code`, `is_card_present`, `device_reference`,
            `payment_method`, `fraud_score`, `classification`,
            `risk_flags`, `detection_findings`, `observed_facts`,
            `recommended_actions`, `explanation`, `status`,
            `review_status`, `reviewer_notes`, `reviewed_at`,
            `transaction_timestamp`, `created_at`
        FROM `payment_transactions`
        WHERE `user_id` = %s AND `deleted_at` IS NULL
    """
    params: List[Any] = [user_id]

    if classification:
        sql += " AND `classification` = %s"
        params.append(classification)

    if channel:
        sql += " AND `channel` = %s"
        params.append(channel)

    if review_status:
        sql += " AND `review_status` = %s"
        params.append(review_status)

    sql += " ORDER BY `transaction_timestamp` DESC, `created_at` DESC LIMIT %s OFFSET %s;"
    params.extend([max(1, min(limit, 200)), max(0, offset)])

    with conn.cursor() as cur:
        cur.execute(sql, tuple(params))
        rows = cur.fetchall()

    return [_format_transaction_row(r) for r in rows]


def get_user_recent_transactions(
    user_id: int,
    limit: int = 20,
    since_timestamp: Optional[datetime] = None
) -> List[Dict[str, Any]]:
    """Fetches recent transactions for velocity and historical baseline comparisons."""
    conn = get_db()
    sql = """
        SELECT 
            `id`, `analysis_id`, `user_id`, `transaction_reference`, `amount`,
            `currency`, `merchant`, `merchant_category`, `channel`,
            `country_code`, `is_card_present`, `device_reference`,
            `payment_method`, `fraud_score`, `classification`,
            `transaction_timestamp`, `created_at`
        FROM `payment_transactions`
        WHERE `user_id` = %s AND `deleted_at` IS NULL
    """
    params: List[Any] = [user_id]

    if since_timestamp:
        sql += " AND `transaction_timestamp` >= %s"
        params.append(since_timestamp)

    sql += " ORDER BY `transaction_timestamp` DESC LIMIT %s;"
    params.append(max(1, min(limit, 100)))

    with conn.cursor() as cur:
        cur.execute(sql, tuple(params))
        rows = cur.fetchall()

    return [_format_transaction_row(r) for r in rows]


def check_duplicate_reference_exists(transaction_reference: str) -> bool:
    """Checks if a transaction reference has already been processed in the database."""
    conn = get_db()
    sql = """
        SELECT `id` FROM `payment_transactions`
        WHERE `transaction_reference` = %s AND `deleted_at` IS NULL;
    """
    with conn.cursor() as cur:
        cur.execute(sql, (transaction_reference,))
        row = cur.fetchone()
    return bool(row)


def update_transaction_review_status(
    analysis_id_or_pk: str,
    user_id: int,
    review_status: str,
    reviewer_notes: Optional[str] = None
) -> bool:
    """Updates the review status ('flagged', 'cleared', 'escalated', 'unreviewed') of a transaction."""
    conn = get_db()
    now = datetime.now(timezone.utc)
    sql = """
        UPDATE `payment_transactions`
        SET `review_status` = %s,
            `status` = CASE 
                WHEN %s = 'cleared' THEN 'cleared'
                WHEN %s = 'flagged' THEN 'flagged'
                ELSE 'under_review'
            END,
            `reviewer_notes` = COALESCE(%s, `reviewer_notes`),
            `reviewed_at` = %s
        WHERE (`analysis_id` = %s OR CAST(`id` AS CHAR) = %s)
          AND `user_id` = %s
          AND `deleted_at` IS NULL;
    """
    with conn.cursor() as cur:
        cur.execute(
            sql,
            (
                review_status, review_status, review_status,
                reviewer_notes, now, analysis_id_or_pk,
                analysis_id_or_pk, user_id
            )
        )
        affected = cur.rowcount
    conn.commit()
    return affected > 0


def soft_delete_payment_transaction(analysis_id_or_pk: str, user_id: int) -> bool:
    """Soft deletes a payment transaction dossier (Right to Erasure)."""
    conn = get_db()
    now = datetime.now(timezone.utc)
    sql = """
        UPDATE `payment_transactions`
        SET `deleted_at` = %s
        WHERE (`analysis_id` = %s OR CAST(`id` AS CHAR) = %s)
          AND `user_id` = %s
          AND `deleted_at` IS NULL;
    """
    with conn.cursor() as cur:
        cur.execute(sql, (now, analysis_id_or_pk, analysis_id_or_pk, user_id))
        affected = cur.rowcount
    conn.commit()
    return affected > 0


def get_user_transaction_summary(user_id: int) -> Dict[str, Any]:
    """Computes overall financial fraud monitoring statistics for user dashboard."""
    conn = get_db()
    sql = """
        SELECT 
            COUNT(*) AS total_count,
            COALESCE(SUM(CASE WHEN `classification` IN ('high', 'critical') THEN 1 ELSE 0 END), 0) AS high_risk_count,
            COALESCE(SUM(CASE WHEN `review_status` = 'flagged' THEN 1 ELSE 0 END), 0) AS flagged_count,
            COALESCE(SUM(CASE WHEN `review_status` = 'cleared' THEN 1 ELSE 0 END), 0) AS cleared_count,
            COALESCE(SUM(`amount`), 0.0) AS total_amount,
            COALESCE(AVG(`fraud_score`), 0.0) AS avg_fraud_score
        FROM `payment_transactions`
        WHERE `user_id` = %s AND `deleted_at` IS NULL;
    """
    with conn.cursor() as cur:
        cur.execute(sql, (user_id,))
        stats = cur.fetchone() or {}

    return {
        "total_analyzed": stats.get("total_count", 0),
        "high_risk_count": stats.get("high_risk_count", 0),
        "flagged_count": stats.get("flagged_count", 0),
        "cleared_count": stats.get("cleared_count", 0),
        "total_volume": float(stats.get("total_amount", 0.0)),
        "avg_fraud_score": float(stats.get("avg_fraud_score", 0.0))
    }


def create_threat_alert_if_not_exists(
    user_id: int,
    title: str,
    summary: str,
    severity: str,
    incident_reference: str,
    recommended_action: str
) -> Optional[int]:
    """Creates a payment threat alert if an alert with same incident_reference does not exist."""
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
                %s, %s, %s, %s, 'payment_fraud', FALSE, %s, %s
            );
        """, (user_id, title, summary, severity, incident_reference, recommended_action))
        alert_id = cur.lastrowid
    conn.commit()
    return alert_id


def _format_transaction_row(r: Dict[str, Any]) -> Dict[str, Any]:
    """Formats a database row into a standardized API dictionary."""
    def parse_json(val, default):
        if not val:
            return default
        if isinstance(val, (dict, list)):
            return val
        try:
            return json.loads(val)
        except Exception:
            return default

    return {
        "id": r["id"],
        "analysis_id": r.get("analysis_id"),
        "user_id": r["user_id"],
        "transaction_reference": r["transaction_reference"],
        "amount": float(r["amount"]),
        "currency": r["currency"],
        "merchant_name": r["merchant"],
        "merchant_category": r.get("merchant_category", "general_retail"),
        "channel": r["channel"],
        "country_code": r.get("country_code", "US"),
        "is_card_present": bool(r.get("is_card_present", False)),
        "device_reference": r.get("device_reference"),
        "payment_method": r.get("payment_method", "credit_card"),
        "fraud_score": float(r["fraud_score"]),
        "classification": r.get("classification", "low"),
        "risk_flags": parse_json(r.get("risk_flags"), []),
        "detection_findings": parse_json(r.get("detection_findings"), {}),
        "observed_facts": parse_json(r.get("observed_facts"), {}),
        "recommended_actions": parse_json(r.get("recommended_actions"), []),
        "explanation": r.get("explanation", ""),
        "status": r.get("status", "under_review"),
        "review_status": r.get("review_status", "unreviewed"),
        "reviewer_notes": r.get("reviewer_notes"),
        "reviewed_at": r["reviewed_at"].isoformat() if r.get("reviewed_at") else None,
        "transaction_timestamp": r["transaction_timestamp"].isoformat() if r.get("transaction_timestamp") else None,
        "created_at": r["created_at"].isoformat() if r.get("created_at") else None
    }


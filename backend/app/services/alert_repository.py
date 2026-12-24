"""
Alert Repository - Module 10 (Unified Threat Alerts)
MySQL Persistence Layer for normalized threat alerts, status transitions, and deduplication.
"""
from typing import Dict, Any, List, Optional, Tuple
from datetime import datetime, timezone
import json
import pymysql
from app.db import get_db


def map_domain_severity(domain_sev: str, is_experimental: bool = False, is_temporal_only: bool = False) -> Tuple[str, str]:
    """
    Maps fine-grained domain severity into:
    1. normalized_severity: 'critical', 'high', 'medium', 'low', 'informational'
    2. mysql_severity: 'critical', 'warning', 'info', 'safe' (for existing MySQL ENUM)
    Enforces that experimental signals and weak temporal associations NEVER produce Critical alerts.
    """
    s = (domain_sev or "medium").lower()
    if s in ("critical",):
        if is_experimental or is_temporal_only:
            return "high", "warning"
        return "critical", "critical"
    elif s in ("high",):
        return "high", "warning"
    elif s in ("medium", "moderate"):
        return "medium", "warning"
    elif s in ("low",):
        return "low", "info"
    elif s in ("safe",):
        return "informational", "safe"
    else:
        return "informational", "info"


def create_or_update_alert(
    user_id: int,
    alert_id: str,
    title: str,
    summary: str,
    severity: str,
    module_source: str,
    source_alert_reference: Optional[str] = None,
    alert_category: str = "threat_detection",
    recommended_action: str = "Review security telemetry.",
    evidence_references: Optional[Dict[str, Any]] = None,
    deduplication_reference: Optional[str] = None,
    is_experimental: bool = False,
    is_synthetic: bool = False,
    related_incident_id: Optional[int] = None
) -> Tuple[int, str, bool]:
    """
    Inserts a new threat alert or updates an existing alert using deterministic deduplication.
    Returns: (id, alert_id, is_new)
    """
    conn = get_db()
    norm_sev, mysql_sev = map_domain_severity(severity, is_experimental=is_experimental)
    ev_json = json.dumps(evidence_references or {})

    with conn.cursor() as cur:
        # Check if an alert with this deduplication reference already exists for this user
        if deduplication_reference:
            cur.execute("""
                SELECT id, alert_id, status FROM threat_alerts
                WHERE user_id = %s AND deduplication_reference = %s
                LIMIT 1;
            """, (user_id, deduplication_reference))
            existing = cur.fetchone()
            if existing:
                # Update existing alert telemetry without reopening if resolved
                cur.execute("""
                    UPDATE threat_alerts
                    SET title = %s,
                        summary = %s,
                        severity = %s,
                        normalized_severity = %s,
                        recommended_action = %s,
                        evidence_references = %s,
                        is_experimental = %s,
                        is_synthetic = %s,
                        updated_at = CURRENT_TIMESTAMP
                    WHERE id = %s;
                """, (
                    title, summary, mysql_sev, norm_sev, recommended_action,
                    ev_json, is_experimental, is_synthetic, existing["id"]
                ))
                conn.commit()
                return existing["id"], existing["alert_id"] or alert_id, False

        # Insert new alert
        cur.execute("""
            INSERT INTO threat_alerts (
                alert_id, user_id, title, summary, severity, normalized_severity,
                module_source, source_alert_reference, alert_category, is_read,
                status, recommended_action, evidence_references, related_incident_id,
                deduplication_reference, is_experimental, is_synthetic, created_at
            ) VALUES (
                %s, %s, %s, %s, %s, %s,
                %s, %s, %s, 0,
                'new', %s, %s, %s,
                %s, %s, %s, CURRENT_TIMESTAMP
            );
        """, (
            alert_id, user_id, title, summary, mysql_sev, norm_sev,
            module_source, source_alert_reference, alert_category,
            recommended_action, ev_json, related_incident_id,
            deduplication_reference, is_experimental, is_synthetic
        ))
        new_id = cur.lastrowid

        # Insert initial status transition history
        cur.execute("""
            INSERT INTO alert_status_history (
                alert_id, user_id, previous_status, new_status, actor, explanation, created_at
            ) VALUES (
                %s, %s, 'none', 'new', 'system', 'Alert initially detected and dispatched.', CURRENT_TIMESTAMP
            );
        """, (new_id, user_id))
        conn.commit()

    return new_id, alert_id, True


def get_alert_by_id(alert_id_or_pk: Any, user_id: int) -> Optional[Dict[str, Any]]:
    """Fetches a single alert by PK or string alert_id, ensuring user ownership."""
    conn = get_db()
    with conn.cursor() as cur:
        if isinstance(alert_id_or_pk, int) or (isinstance(alert_id_or_pk, str) and alert_id_or_pk.isdigit()):
            cur.execute("""
                SELECT * FROM threat_alerts
                WHERE (id = %s OR alert_id = %s) AND user_id = %s
                LIMIT 1;
            """, (int(alert_id_or_pk), str(alert_id_or_pk), user_id))
        else:
            cur.execute("""
                SELECT * FROM threat_alerts
                WHERE alert_id = %s AND user_id = %s
                LIMIT 1;
            """, (str(alert_id_or_pk), user_id))
        row = cur.fetchone()
    if not row:
        return None
    return _format_alert_row(row)


def list_user_alerts(
    user_id: int,
    severity: Optional[str] = None,
    module_source: Optional[str] = None,
    status: Optional[str] = None,
    is_read: Optional[bool] = None,
    search: Optional[str] = None,
    limit: int = 50,
    offset: int = 0
) -> Tuple[List[Dict[str, Any]], int]:
    """Lists alerts with filtering and pagination."""
    conn = get_db()
    conditions = ["user_id = %s"]
    params: List[Any] = [user_id]

    if severity:
        sev = severity.lower()
        if sev in ("critical", "high", "medium", "low", "informational"):
            conditions.append("normalized_severity = %s")
            params.append(sev)
        elif sev in ("warning", "info", "safe"):
            conditions.append("severity = %s")
            params.append(sev)

    if module_source:
        conditions.append("module_source = %s")
        params.append(module_source)

    if status:
        conditions.append("status = %s")
        params.append(status)

    if is_read is not None:
        conditions.append("is_read = %s")
        params.append(1 if is_read else 0)

    if search:
        search_pattern = f"%{search}%"
        conditions.append("(title LIKE %s OR summary LIKE %s OR recommended_action LIKE %s)")
        params.extend([search_pattern, search_pattern, search_pattern])

    where_clause = " AND ".join(conditions)

    with conn.cursor() as cur:
        # Count total
        cur.execute(f"SELECT COUNT(*) as total FROM threat_alerts WHERE {where_clause};", tuple(params))
        total = cur.fetchone()["total"]

        # Fetch page
        query = f"""
            SELECT * FROM threat_alerts
            WHERE {where_clause}
            ORDER BY created_at DESC, id DESC
            LIMIT %s OFFSET %s;
        """
        page_params = list(params) + [limit, offset]
        cur.execute(query, tuple(page_params))
        rows = cur.fetchall()

    return [_format_alert_row(r) for r in rows], total


def transition_alert_status(
    alert_pk: int,
    user_id: int,
    new_status: str,
    actor: str = "user",
    explanation: Optional[str] = None
) -> Optional[Dict[str, Any]]:
    """
    Applies a valid status transition:
    new -> acknowledged -> investigating -> resolved / false_positive / archived
    """
    conn = get_db()
    with conn.cursor() as cur:
        cur.execute("""
            SELECT id, alert_id, status, is_read FROM threat_alerts
            WHERE id = %s AND user_id = %s
            LIMIT 1;
        """, (alert_pk, user_id))
        alert = cur.fetchone()
        if not alert:
            return None

        prev_status = alert["status"]
        if prev_status == new_status:
            return get_alert_by_id(alert_pk, user_id)

        now = datetime.now(timezone.utc)
        ack_dt = now if new_status in ("acknowledged", "investigating") else None
        res_dt = now if new_status in ("resolved", "false_positive") else None
        is_read_val = 1 if new_status in ("acknowledged", "investigating", "resolved", "false_positive", "archived") else alert["is_read"]

        cur.execute("""
            UPDATE threat_alerts
            SET status = %s,
                is_read = %s,
                acknowledged_at = COALESCE(acknowledged_at, %s),
                resolved_at = %s,
                resolution_notes = COALESCE(%s, resolution_notes),
                updated_at = CURRENT_TIMESTAMP
            WHERE id = %s;
        """, (new_status, is_read_val, ack_dt, res_dt, explanation, alert_pk))

        # Record audit history
        cur.execute("""
            INSERT INTO alert_status_history (
                alert_id, user_id, previous_status, new_status, actor, explanation, created_at
            ) VALUES (
                %s, %s, %s, %s, %s, %s, CURRENT_TIMESTAMP
            );
        """, (alert_pk, user_id, prev_status, new_status, actor, explanation))
        conn.commit()

    return get_alert_by_id(alert_pk, user_id)


def get_alert_status_history(alert_pk: int, user_id: int) -> List[Dict[str, Any]]:
    """Fetches full status transition history for an alert."""
    conn = get_db()
    with conn.cursor() as cur:
        cur.execute("""
            SELECT id, alert_id, previous_status, new_status, actor, explanation, created_at
            FROM alert_status_history
            WHERE alert_id = %s AND user_id = %s
            ORDER BY created_at ASC, id ASC;
        """, (alert_pk, user_id))
        rows = cur.fetchall()

    return [
        {
            "id": r["id"],
            "alert_id": r["alert_id"],
            "previous_status": r["previous_status"],
            "new_status": r["new_status"],
            "actor": r["actor"],
            "explanation": r["explanation"],
            "created_at": r["created_at"].strftime("%Y-%m-%d %H:%M:%S") if isinstance(r["created_at"], datetime) else str(r["created_at"])
        }
        for r in rows
    ]


def _format_alert_row(row: Dict[str, Any]) -> Dict[str, Any]:
    """Normalizes database row into public alert contract."""
    evidence_refs = row.get("evidence_references")
    if isinstance(evidence_refs, str):
        try:
            evidence_refs = json.loads(evidence_refs)
        except Exception:
            evidence_refs = {}

    return {
        "id": row["id"],
        "alert_id": row.get("alert_id") or f"alt_{row['id']}",
        "user_id": row["user_id"],
        "title": row["title"],
        "summary": row["summary"],
        "severity": row["severity"],
        "normalized_severity": row.get("normalized_severity") or "medium",
        "module_source": row["module_source"],
        "source_alert_reference": row.get("source_alert_reference"),
        "alert_category": row.get("alert_category") or "threat_detection",
        "is_read": bool(row["is_read"]),
        "status": row.get("status") or "new",
        "incident_reference": row.get("incident_reference"),
        "related_incident_id": row.get("related_incident_id"),
        "recommended_action": row["recommended_action"],
        "evidence_references": evidence_refs or {},
        "deduplication_reference": row.get("deduplication_reference"),
        "is_experimental": bool(row.get("is_experimental", False)),
        "is_synthetic": bool(row.get("is_synthetic", False)),
        "created_at": row["created_at"].strftime("%Y-%m-%d %H:%M:%S") if isinstance(row["created_at"], datetime) else str(row["created_at"]),
        "acknowledged_at": row["acknowledged_at"].strftime("%Y-%m-%d %H:%M:%S") if isinstance(row.get("acknowledged_at"), datetime) else str(row.get("acknowledged_at")),
        "resolved_at": row["resolved_at"].strftime("%Y-%m-%d %H:%M:%S") if isinstance(row.get("resolved_at"), datetime) else str(row.get("resolved_at")),
        "resolution_notes": row.get("resolution_notes"),
        "updated_at": row["updated_at"].strftime("%Y-%m-%d %H:%M:%S") if isinstance(row.get("updated_at"), datetime) else str(row.get("updated_at"))
    }


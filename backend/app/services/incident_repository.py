"""
Incident Repository - Module 11 (Part A: Incident Management)
MySQL Persistence Layer for security incidents, alert linkages, and timeline events.
"""
from typing import Dict, Any, List, Optional, Tuple
from datetime import datetime, timezone
import json
import hashlib
import uuid
import pymysql
from app.db import get_db


def generate_incident_number() -> str:
    """Generates unique incident tracking number e.g. IDG-INC-20261103-A8F2."""
    now_str = datetime.now(timezone.utc).strftime("%Y%m%d")
    rnd_suffix = uuid.uuid4().hex[:4].upper()
    return f"IDG-INC-{now_str}-{rnd_suffix}"


def compute_incident_digest(incident_number: str, title: str, category: str, timeline_events: List[Dict[str, Any]]) -> str:
    """Computes a master SHA-256 cryptographic integrity digest for the incident dossier."""
    content = f"{incident_number}:{title}:{category}:"
    for e in timeline_events:
        content += f"{e.get('event_type')}:{e.get('event_occurred_at')}:{e.get('event_title')};"
    return hashlib.sha256(content.encode("utf-8")).hexdigest()


def create_incident(
    user_id: int,
    title: str,
    category: str,
    severity: str,
    description: Optional[str] = None,
    lead_analyst: str = "Identity & Access Operations",
    alert_ids: Optional[List[int]] = None,
    contributing_modules: Optional[List[str]] = None,
    evidence_references: Optional[Dict[str, Any]] = None,
    first_observed_at: Optional[datetime] = None
) -> Dict[str, Any]:
    """Creates a new security incident record with initial timeline event."""
    conn = get_db()
    inc_num = generate_incident_number()
    now = datetime.now(timezone.utc)
    obs_at = first_observed_at or now
    alerts_json = json.dumps(alert_ids or [])
    modules_json = json.dumps(contributing_modules or [])
    ev_json = json.dumps(evidence_references or {})

    # Initial empty timeline for digest computation
    initial_digest = hashlib.sha256(f"{inc_num}:{title}:{now.isoformat()}".encode("utf-8")).hexdigest()

    with conn.cursor() as cur:
        cur.execute("""
            INSERT INTO incidents (
                user_id, incident_number, title, category, description,
                status, severity, lead_analyst, sha256_hash, timeline,
                related_alert_ids, contributing_modules, evidence_references,
                first_observed_at, last_activity_at, created_at
            ) VALUES (
                %s, %s, %s, %s, %s,
                'open', %s, %s, %s, '[]',
                %s, %s, %s,
                %s, %s, CURRENT_TIMESTAMP
            );
        """, (
            user_id, inc_num, title, category, description,
            severity, lead_analyst, initial_digest,
            alerts_json, modules_json, ev_json,
            obs_at.strftime("%Y-%m-%d %H:%M:%S"), now.strftime("%Y-%m-%d %H:%M:%S")
        ))
        inc_id = cur.lastrowid

        # Insert initial timeline event
        cur.execute("""
            INSERT INTO incident_timeline_events (
                incident_id, user_id, event_type, event_title, event_description,
                source_module, event_occurred_at, event_ingested_at, actor, metadata, created_at
            ) VALUES (
                %s, %s, 'incident_created', 'Incident Case Dossier Opened', %s,
                'incident_management', %s, CURRENT_TIMESTAMP, %s, %s, CURRENT_TIMESTAMP
            );
        """, (
            inc_id, user_id, f"Case {inc_num} opened under category '{category}'.",
            now.strftime("%Y-%m-%d %H:%M:%S"), lead_analyst,
            json.dumps({"initial_severity": severity, "contributing_modules": contributing_modules or []})
        ))

        # If alert IDs provided, link them
        if alert_ids:
            for aid in alert_ids:
                cur.execute("""
                    INSERT IGNORE INTO incident_alert_links (
                        incident_id, alert_id, user_id, relationship_type, association_notes, created_at
                    ) VALUES (
                        %s, %s, %s, 'directly_linked_association', 'Initial alert association on incident creation.', CURRENT_TIMESTAMP
                    );
                """, (inc_id, aid, user_id))

                # Update alert with related_incident_id and status to investigating
                cur.execute("""
                    UPDATE threat_alerts
                    SET related_incident_id = %s,
                        status = 'investigating',
                        updated_at = CURRENT_TIMESTAMP
                    WHERE id = %s AND user_id = %s;
                """, (inc_id, aid, user_id))

        conn.commit()

    return get_incident_by_id(inc_id, user_id)


def get_incident_by_id(incident_id_or_pk: Any, user_id: int) -> Optional[Dict[str, Any]]:
    """Retrieves an incident record with its active linked alerts and timeline events."""
    conn = get_db()
    with conn.cursor() as cur:
        if isinstance(incident_id_or_pk, int) or (isinstance(incident_id_or_pk, str) and incident_id_or_pk.isdigit()):
            cur.execute("""
                SELECT * FROM incidents
                WHERE (id = %s OR incident_number = %s) AND user_id = %s
                LIMIT 1;
            """, (int(incident_id_or_pk), str(incident_id_or_pk), user_id))
        else:
            cur.execute("""
                SELECT * FROM incidents
                WHERE incident_number = %s AND user_id = %s
                LIMIT 1;
            """, (str(incident_id_or_pk), user_id))
        row = cur.fetchone()

        if not row:
            return None

        inc_id = row["id"]

        # Fetch active linked alerts
        cur.execute("""
            SELECT l.id as link_id, l.alert_id, l.relationship_type, l.association_notes, l.created_at as linked_at,
                   a.title, a.summary, a.severity, a.normalized_severity, a.module_source, a.status as alert_status
            FROM incident_alert_links l
            JOIN threat_alerts a ON l.alert_id = a.id
            WHERE l.incident_id = %s AND l.user_id = %s AND l.is_removed = 0
            ORDER BY l.created_at ASC;
        """, (inc_id, user_id))
        linked_alerts = cur.fetchall()

        # Fetch timeline events
        cur.execute("""
            SELECT id, event_type, event_title, event_description, source_module,
                   event_occurred_at, event_ingested_at, actor, metadata, created_at
            FROM incident_timeline_events
            WHERE incident_id = %s AND user_id = %s
            ORDER BY event_occurred_at ASC, id ASC;
        """, (inc_id, user_id))
        timeline_events = cur.fetchall()

    return _format_incident_record(row, linked_alerts, timeline_events)


def list_user_incidents(
    user_id: int,
    status: Optional[str] = None,
    severity: Optional[str] = None,
    category: Optional[str] = None,
    search: Optional[str] = None,
    limit: int = 50,
    offset: int = 0
) -> Tuple[List[Dict[str, Any]], int]:
    """Lists incidents for user with filtering and pagination."""
    conn = get_db()
    conditions = ["user_id = %s"]
    params: List[Any] = [user_id]

    if status:
        conditions.append("status = %s")
        params.append(status)

    if severity:
        conditions.append("severity = %s")
        params.append(severity)

    if category:
        conditions.append("category = %s")
        params.append(category)

    if search:
        search_pattern = f"%{search}%"
        conditions.append("(incident_number LIKE %s OR title LIKE %s OR description LIKE %s)")
        params.extend([search_pattern, search_pattern, search_pattern])

    where_clause = " AND ".join(conditions)

    with conn.cursor() as cur:
        cur.execute(f"SELECT COUNT(*) as total FROM incidents WHERE {where_clause};", tuple(params))
        total = cur.fetchone()["total"]

        query = f"""
            SELECT * FROM incidents
            WHERE {where_clause}
            ORDER BY created_at DESC, id DESC
            LIMIT %s OFFSET %s;
        """
        page_params = list(params) + [limit, offset]
        cur.execute(query, tuple(page_params))
        rows = cur.fetchall()

    formatted = []
    for r in rows:
        formatted.append(_format_incident_record(r, linked_alerts=[], timeline_events=[]))
    return formatted, total


def update_incident_status(
    incident_pk: int,
    user_id: int,
    new_status: str,
    actor: str = "user",
    notes: Optional[str] = None
) -> Optional[Dict[str, Any]]:
    """Updates incident lifecycle status and records timeline event."""
    conn = get_db()
    with conn.cursor() as cur:
        cur.execute("SELECT id, incident_number, status, title, category FROM incidents WHERE id = %s AND user_id = %s;", (incident_pk, user_id))
        inc = cur.fetchone()
        if not inc:
            return None

        prev_status = inc["status"]
        now = datetime.now(timezone.utc)
        cur.execute("""
            UPDATE incidents
            SET status = %s,
                resolution_notes = COALESCE(%s, resolution_notes),
                last_activity_at = %s,
                updated_at = CURRENT_TIMESTAMP
            WHERE id = %s;
        """, (new_status, notes, now.strftime("%Y-%m-%d %H:%M:%S"), incident_pk))

        # Insert status change into timeline
        event_title = f"Incident Status Changed: {new_status.upper()}"
        event_desc = f"Status updated from '{prev_status}' to '{new_status}' by {actor}."
        if notes:
            event_desc += f" Notes: {notes}"

        cur.execute("""
            INSERT INTO incident_timeline_events (
                incident_id, user_id, event_type, event_title, event_description,
                source_module, event_occurred_at, event_ingested_at, actor, metadata, created_at
            ) VALUES (
                %s, %s, 'status_changed', %s, %s,
                'incident_management', %s, CURRENT_TIMESTAMP, %s, %s, CURRENT_TIMESTAMP
            );
        """, (
            incident_pk, user_id, event_title, event_desc,
            now.strftime("%Y-%m-%d %H:%M:%S"), actor,
            json.dumps({"previous_status": prev_status, "new_status": new_status, "notes": notes})
        ))
        conn.commit()

    return get_incident_by_id(incident_pk, user_id)


def link_alert_to_incident(
    incident_pk: int,
    alert_pk: int,
    user_id: int,
    relationship_type: str = "directly_linked_association",
    notes: Optional[str] = None,
    actor: str = "user"
) -> bool:
    """Links an existing threat alert to an incident."""
    conn = get_db()
    with conn.cursor() as cur:
        cur.execute("SELECT id, incident_number FROM incidents WHERE id = %s AND user_id = %s;", (incident_pk, user_id))
        inc = cur.fetchone()
        if not inc:
            return False

        cur.execute("SELECT id, alert_id, title, module_source, severity FROM threat_alerts WHERE id = %s AND user_id = %s;", (alert_pk, user_id))
        alt = cur.fetchone()
        if not alt:
            return False

        cur.execute("""
            INSERT INTO incident_alert_links (
                incident_id, alert_id, user_id, relationship_type, association_notes, is_removed, created_at
            ) VALUES (
                %s, %s, %s, %s, %s, 0, CURRENT_TIMESTAMP
            )
            ON DUPLICATE KEY UPDATE
                relationship_type = VALUES(relationship_type),
                association_notes = VALUES(association_notes),
                is_removed = 0,
                updated_at = CURRENT_TIMESTAMP;
        """, (incident_pk, alert_pk, user_id, relationship_type, notes or "Alert manually associated."))

        # Update alert with related incident ID and status to investigating
        cur.execute("""
            UPDATE threat_alerts
            SET related_incident_id = %s,
                status = 'investigating',
                updated_at = CURRENT_TIMESTAMP
            WHERE id = %s;
        """, (incident_pk, alert_pk))

        # Add timeline event
        now = datetime.now(timezone.utc)
        cur.execute("""
            INSERT INTO incident_timeline_events (
                incident_id, user_id, event_type, event_title, event_description,
                source_module, event_occurred_at, event_ingested_at, actor, metadata, created_at
            ) VALUES (
                %s, %s, 'alert_linked', %s, %s,
                %s, %s, CURRENT_TIMESTAMP, %s, %s, CURRENT_TIMESTAMP
            );
        """, (
            incident_pk, user_id,
            f"Alert Associated: {alt['title']}",
            f"Associated threat alert #{alt['id']} as '{relationship_type}'. Notes: {notes or 'None'}",
            alt["module_source"], now.strftime("%Y-%m-%d %H:%M:%S"), actor,
            json.dumps({"alert_id": alt["id"], "relationship_type": relationship_type, "severity": alt["severity"]})
        ))
        conn.commit()

    return True


def remove_alert_from_incident(
    incident_pk: int,
    alert_pk: int,
    user_id: int,
    removal_reason: str,
    actor: str = "user"
) -> bool:
    """Removes an alert link from an incident with an audit trail."""
    conn = get_db()
    with conn.cursor() as cur:
        cur.execute("""
            SELECT id FROM incident_alert_links
            WHERE incident_id = %s AND alert_id = %s AND user_id = %s;
        """, (incident_pk, alert_pk, user_id))
        link = cur.fetchone()
        if not link:
            return False

        cur.execute("""
            UPDATE incident_alert_links
            SET is_removed = 1,
                removal_reason = %s,
                updated_at = CURRENT_TIMESTAMP
            WHERE id = %s;
        """, (removal_reason, link["id"]))

        cur.execute("""
            UPDATE threat_alerts
            SET related_incident_id = NULL,
                updated_at = CURRENT_TIMESTAMP
            WHERE id = %s AND user_id = %s;
        """, (alert_pk, user_id))

        now = datetime.now(timezone.utc)
        cur.execute("""
            INSERT INTO incident_timeline_events (
                incident_id, user_id, event_type, event_title, event_description,
                source_module, event_occurred_at, event_ingested_at, actor, metadata, created_at
            ) VALUES (
                %s, %s, 'alert_removed', %s, %s,
                'incident_management', %s, CURRENT_TIMESTAMP, %s, %s, CURRENT_TIMESTAMP
            );
        """, (
            incident_pk, user_id,
            f"Alert Link #{alert_pk} Dissociated",
            f"Alert removed from incident case. Reason: {removal_reason}",
            now.strftime("%Y-%m-%d %H:%M:%S"), actor,
            json.dumps({"alert_id": alert_pk, "reason": removal_reason})
        ))
        conn.commit()

    return True


def add_incident_timeline_note(
    incident_pk: int,
    user_id: int,
    title: str,
    note: str,
    actor: str = "user"
) -> Optional[Dict[str, Any]]:
    """Adds a human investigation note to the incident timeline."""
    conn = get_db()
    with conn.cursor() as cur:
        cur.execute("SELECT id FROM incidents WHERE id = %s AND user_id = %s;", (incident_pk, user_id))
        if not cur.fetchone():
            return None

        now = datetime.now(timezone.utc)
        cur.execute("""
            INSERT INTO incident_timeline_events (
                incident_id, user_id, event_type, event_title, event_description,
                source_module, event_occurred_at, event_ingested_at, actor, metadata, created_at
            ) VALUES (
                %s, %s, 'investigation_note', %s, %s,
                'incident_management', %s, CURRENT_TIMESTAMP, %s, NULL, CURRENT_TIMESTAMP
            );
        """, (incident_pk, user_id, title, note, now.strftime("%Y-%m-%d %H:%M:%S"), actor))

        cur.execute("""
            UPDATE incidents
            SET last_activity_at = %s,
                updated_at = CURRENT_TIMESTAMP
            WHERE id = %s;
        """, (now.strftime("%Y-%m-%d %H:%M:%S"), incident_pk))
        conn.commit()

    return get_incident_by_id(incident_pk, user_id)


def _format_incident_record(
    row: Dict[str, Any],
    linked_alerts: List[Dict[str, Any]],
    timeline_events: List[Dict[str, Any]]
) -> Dict[str, Any]:
    """Formats raw incident and related records into normalized schema."""
    contrib_mods = row.get("contributing_modules")
    if isinstance(contrib_mods, str):
        try:
            contrib_mods = json.loads(contrib_mods)
        except Exception:
            contrib_mods = []

    ev_refs = row.get("evidence_references")
    if isinstance(ev_refs, str):
        try:
            ev_refs = json.loads(ev_refs)
        except Exception:
            ev_refs = {}

    formatted_timeline = []
    for t in timeline_events:
        meta = t.get("metadata")
        if isinstance(meta, str):
            try:
                meta = json.loads(meta)
            except Exception:
                meta = {}
        formatted_timeline.append({
            "id": t["id"],
            "event_type": t["event_type"],
            "title": t["event_title"],
            "description": t["event_description"],
            "source_module": t.get("source_module"),
            "event_occurred_at": t["event_occurred_at"].strftime("%Y-%m-%d %H:%M:%S") if isinstance(t["event_occurred_at"], datetime) else str(t["event_occurred_at"]),
            "event_ingested_at": t["event_ingested_at"].strftime("%Y-%m-%d %H:%M:%S") if isinstance(t["event_ingested_at"], datetime) else str(t["event_ingested_at"]),
            "actor": t.get("actor") or "system",
            "metadata": meta or {}
        })

    formatted_alerts = []
    for a in linked_alerts:
        formatted_alerts.append({
            "link_id": a["link_id"],
            "alert_id": a["alert_id"],
            "title": a["title"],
            "summary": a["summary"],
            "severity": a["severity"],
            "normalized_severity": a.get("normalized_severity") or "medium",
            "module_source": a["module_source"],
            "alert_status": a.get("alert_status") or "investigating",
            "relationship_type": a["relationship_type"],
            "association_notes": a.get("association_notes"),
            "linked_at": a["linked_at"].strftime("%Y-%m-%d %H:%M:%S") if isinstance(a["linked_at"], datetime) else str(a["linked_at"])
        })

    return {
        "id": row["id"],
        "incident_number": row["incident_number"],
        "user_id": row["user_id"],
        "title": row["title"],
        "category": row.get("category") or "multiple_related_security_events",
        "description": row.get("description"),
        "status": row["status"],
        "severity": row["severity"],
        "lead_analyst": row["lead_analyst"],
        "sha256_hash": row["sha256_hash"],
        "contributing_modules": contrib_mods or [],
        "evidence_references": ev_refs or {},
        "linked_alerts": formatted_alerts,
        "linked_alerts_count": len(formatted_alerts),
        "timeline": formatted_timeline,
        "first_observed_at": row["first_observed_at"].strftime("%Y-%m-%d %H:%M:%S") if isinstance(row.get("first_observed_at"), datetime) else str(row.get("first_observed_at")),
        "last_activity_at": row["last_activity_at"].strftime("%Y-%m-%d %H:%M:%S") if isinstance(row.get("last_activity_at"), datetime) else str(row.get("last_activity_at")),
        "resolution_notes": row.get("resolution_notes"),
        "created_at": row["created_at"].strftime("%Y-%m-%d %H:%M:%S") if isinstance(row["created_at"], datetime) else str(row["created_at"]),
        "updated_at": row["updated_at"].strftime("%Y-%m-%d %H:%M:%S") if isinstance(row.get("updated_at"), datetime) else str(row.get("updated_at"))
    }


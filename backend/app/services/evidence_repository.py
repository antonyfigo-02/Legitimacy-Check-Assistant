"""
Evidence Repository - Module 11 (Part B: Secure Evidence Centre)
MySQL Persistence Layer for evidence records, integrity checksums, and access logging.
"""
from typing import Dict, Any, List, Optional, Tuple
from datetime import datetime, timezone
import json
import hashlib
import os
from pathlib import Path
import pymysql
from app.db import get_db
from app.config import Config, get_storage_root

# Evidence Vault Base Directory (isolated from web-accessible directories, configurable via IDGUARD_STORAGE_DIR)
BACKEND_DIR = Path(__file__).resolve().parent.parent.parent
VAULT_BASE_DIR = Config.EVIDENCE_STORAGE_DIR


def get_vault_base_dir() -> Path:
    """Returns active evidence vault directory from Flask app config or Config fallback."""
    from flask import current_app
    try:
        if current_app:
            return Path(current_app.config.get("EVIDENCE_STORAGE_DIR", Config.EVIDENCE_STORAGE_DIR))
    except Exception:
        pass
    return get_storage_root() / "evidence_vault"


def ensure_vault_dir(user_id: int) -> Path:
    """Ensures private per-user evidence vault directory exists."""
    user_vault = get_vault_base_dir() / str(user_id)
    os.makedirs(user_vault, exist_ok=True)
    return user_vault


def compute_file_sha256(filepath: Path) -> str:
    """Computes SHA-256 checksum for a physical file."""
    h = hashlib.sha256()
    with open(filepath, "rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest()


def compute_bytes_sha256(data: bytes) -> str:
    """Computes SHA-256 checksum for raw bytes."""
    return hashlib.sha256(data).hexdigest()


def create_evidence_record(
    user_id: int,
    evidence_id: str,
    source_module: str,
    source_record_type: str,
    source_record_id: str,
    evidence_type: str,
    title: str,
    description: str,
    payload_dict: Dict[str, Any],
    evidence_origin: str = "system_generated",
    incident_id: Optional[int] = None,
    original_filename: Optional[str] = None,
    mime_type: str = "application/json",
    capture_timestamp: Optional[datetime] = None,
    created_by: str = "system"
) -> Dict[str, Any]:
    """
    Persists an evidence payload to the private vault and creates an immutable evidence record.
    Zero Raw Secrets: caller must sanitize passwords, PANs, and raw biometric embeddings.
    """
    user_vault = ensure_vault_dir(user_id)
    safe_filename = f"{evidence_id}.json"
    file_path = user_vault / safe_filename
    relative_storage_ref = f"evidence_vault/{user_id}/{safe_filename}"

    # Serialize payload to deterministic indented JSON
    json_bytes = json.dumps(payload_dict, indent=2, sort_keys=True, default=str).encode("utf-8")
    file_size = len(json_bytes)
    sha256_hash = compute_bytes_sha256(json_bytes)

    # Write file securely
    with open(file_path, "wb") as f:
        f.write(json_bytes)

    now = datetime.now(timezone.utc)
    cap_dt = capture_timestamp or now

    conn = get_db()
    with conn.cursor() as cur:
        # Check if record already exists
        cur.execute("SELECT id FROM evidence_records WHERE evidence_id = %s;", (evidence_id,))
        existing = cur.fetchone()
        if existing:
            # Update record
            cur.execute("""
                UPDATE evidence_records
                SET title = %s,
                    description = %s,
                    file_size = %s,
                    sha256_checksum = %s,
                    evidence_payload = %s,
                    storage_reference = %s,
                    incident_id = COALESCE(%s, incident_id),
                    last_integrity_check_at = %s,
                    last_integrity_outcome = 'intact',
                    updated_at = CURRENT_TIMESTAMP
                WHERE id = %s;
            """, (
                title, description, file_size, sha256_hash,
                json.dumps(payload_dict, default=str), relative_storage_ref,
                incident_id, now.strftime("%Y-%m-%d %H:%M:%S"), existing["id"]
            ))
            rec_id = existing["id"]
        else:
            cur.execute("""
                INSERT INTO evidence_records (
                    evidence_id, user_id, incident_id, source_module, source_record_type,
                    source_record_id, evidence_type, title, description, original_filename,
                    mime_type, file_size, sha256_checksum, evidence_origin, capture_timestamp,
                    ingestion_timestamp, created_by, verification_status, last_integrity_check_at,
                    last_integrity_outcome, retention_status, storage_reference, evidence_payload,
                    is_deleted, created_at
                ) VALUES (
                    %s, %s, %s, %s, %s,
                    %s, %s, %s, %s, %s,
                    %s, %s, %s, %s, %s,
                    CURRENT_TIMESTAMP, %s, 'verified', %s,
                    'intact', 'active', %s, %s,
                    0, CURRENT_TIMESTAMP
                );
            """, (
                evidence_id, user_id, incident_id, source_module, source_record_type,
                source_record_id, evidence_type, title, description, original_filename or safe_filename,
                mime_type, file_size, sha256_hash, evidence_origin, cap_dt.strftime("%Y-%m-%d %H:%M:%S"),
                created_by, now.strftime("%Y-%m-%d %H:%M:%S"), relative_storage_ref,
                json.dumps(payload_dict, default=str)
            ))
            rec_id = cur.lastrowid

        conn.commit()

    return get_evidence_record_by_id(rec_id, user_id)


def get_evidence_record_by_id(evidence_id_or_pk: Any, user_id: int) -> Optional[Dict[str, Any]]:
    """Retrieves an evidence record ensuring user ownership."""
    conn = get_db()
    with conn.cursor() as cur:
        if isinstance(evidence_id_or_pk, int) or (isinstance(evidence_id_or_pk, str) and evidence_id_or_pk.isdigit()):
            cur.execute("""
                SELECT * FROM evidence_records
                WHERE (id = %s OR evidence_id = %s) AND user_id = %s AND is_deleted = 0
                LIMIT 1;
            """, (int(evidence_id_or_pk), str(evidence_id_or_pk), user_id))
        else:
            cur.execute("""
                SELECT * FROM evidence_records
                WHERE evidence_id = %s AND user_id = %s AND is_deleted = 0
                LIMIT 1;
            """, (str(evidence_id_or_pk), user_id))
        row = cur.fetchone()

    if not row:
        return None
    return _format_evidence_record(row)


def list_user_evidence(
    user_id: int,
    source_module: Optional[str] = None,
    evidence_origin: Optional[str] = None,
    incident_id: Optional[int] = None,
    search: Optional[str] = None,
    limit: int = 50,
    offset: int = 0
) -> Tuple[List[Dict[str, Any]], int]:
    """Lists evidence records with filtering and pagination."""
    conn = get_db()
    conditions = ["user_id = %s", "is_deleted = 0"]
    params: List[Any] = [user_id]

    if source_module:
        conditions.append("source_module = %s")
        params.append(source_module)

    if evidence_origin:
        conditions.append("evidence_origin = %s")
        params.append(evidence_origin)

    if incident_id is not None:
        conditions.append("incident_id = %s")
        params.append(incident_id)

    if search:
        search_pattern = f"%{search}%"
        conditions.append("(evidence_id LIKE %s OR title LIKE %s OR description LIKE %s)")
        params.extend([search_pattern, search_pattern, search_pattern])

    where_clause = " AND ".join(conditions)

    with conn.cursor() as cur:
        cur.execute(f"SELECT COUNT(*) as total FROM evidence_records WHERE {where_clause};", tuple(params))
        total = cur.fetchone()["total"]

        query = f"""
            SELECT * FROM evidence_records
            WHERE {where_clause}
            ORDER BY capture_timestamp DESC, id DESC
            LIMIT %s OFFSET %s;
        """
        page_params = list(params) + [limit, offset]
        cur.execute(query, tuple(page_params))
        rows = cur.fetchall()

    return [_format_evidence_record(r) for r in rows], total


def verify_evidence_file_integrity(evidence_pk: int, user_id: int) -> Tuple[bool, str, Optional[Dict[str, Any]]]:
    """
    Verifies that the stored physical evidence file matches its registered SHA-256 checksum.
    Returns: (is_valid, outcome_string, record)
    """
    conn = get_db()
    with conn.cursor() as cur:
        cur.execute("""
            SELECT id, evidence_id, sha256_checksum, storage_reference
            FROM evidence_records
            WHERE id = %s AND user_id = %s AND is_deleted = 0;
        """, (evidence_pk, user_id))
        rec = cur.fetchone()

    if not rec:
        return False, "missing", None

    storage_ref = rec["storage_reference"]
    full_path = get_storage_root() / storage_ref
    if not full_path.exists():
        legacy_path = BACKEND_DIR / "storage" / storage_ref
        if legacy_path.exists():
            full_path = legacy_path
        else:
            _update_integrity_outcome(evidence_pk, user_id, "missing", False)
            return False, "missing", get_evidence_record_by_id(evidence_pk, user_id)

    current_hash = compute_file_sha256(full_path)
    stored_hash = rec["sha256_checksum"]

    is_intact = (current_hash == stored_hash)
    outcome = "intact" if is_intact else "checksum_mismatch"
    _update_integrity_outcome(evidence_pk, user_id, outcome, is_intact)

    return is_intact, outcome, get_evidence_record_by_id(evidence_pk, user_id)


def _update_integrity_outcome(evidence_pk: int, user_id: int, outcome: str, check_passed: bool):
    """Updates integrity audit outcome in database."""
    conn = get_db()
    now = datetime.now(timezone.utc)
    with conn.cursor() as cur:
        cur.execute("""
            UPDATE evidence_records
            SET last_integrity_check_at = %s,
                last_integrity_outcome = %s,
                updated_at = CURRENT_TIMESTAMP
            WHERE id = %s AND user_id = %s;
        """, (now.strftime("%Y-%m-%d %H:%M:%S"), outcome, evidence_pk, user_id))
        conn.commit()


def log_evidence_access(
    evidence_pk: int,
    user_id: int,
    action: str,
    ip_address: Optional[str] = None,
    user_agent: Optional[str] = None,
    integrity_check_passed: Optional[bool] = None,
    details: Optional[str] = None
):
    """Logs sensitive evidence access, view, verification, or download."""
    conn = get_db()
    with conn.cursor() as cur:
        cur.execute("""
            INSERT INTO evidence_access_logs (
                evidence_id, user_id, action, ip_address, user_agent,
                integrity_check_passed, details, accessed_at
            ) VALUES (
                %s, %s, %s, %s, %s,
                %s, %s, CURRENT_TIMESTAMP
            );
        """, (evidence_pk, user_id, action, ip_address, user_agent, integrity_check_passed, details))
        conn.commit()


def get_evidence_access_logs(evidence_pk: int, user_id: int) -> List[Dict[str, Any]]:
    """Retrieves access history for an evidence item."""
    conn = get_db()
    with conn.cursor() as cur:
        cur.execute("""
            SELECT id, evidence_id, user_id, action, ip_address, user_agent,
                   integrity_check_passed, details, accessed_at
            FROM evidence_access_logs
            WHERE evidence_id = %s AND user_id = %s
            ORDER BY accessed_at DESC, id DESC;
        """, (evidence_pk, user_id))
        return cur.fetchall()


def soft_delete_evidence(evidence_pk: int, user_id: int) -> Tuple[bool, str]:
    """
    Soft-deletes an evidence item.
    Guards: cannot delete evidence linked to an active (open/triaged/investigating/contained) incident!
    """
    conn = get_db()
    with conn.cursor() as cur:
        cur.execute("""
            SELECT e.id, e.incident_id, i.status as incident_status, i.incident_number
            FROM evidence_records e
            LEFT JOIN incidents i ON e.incident_id = i.id
            WHERE e.id = %s AND e.user_id = %s AND e.is_deleted = 0;
        """, (evidence_pk, user_id))
        rec = cur.fetchone()

        if not rec:
            return False, "Evidence record not found."

        if rec["incident_id"] and rec.get("incident_status") in ("open", "triaged", "investigating", "contained"):
            return False, f"Cannot delete evidence actively linked to open investigation #{rec['incident_number']}. Resolve incident first."

        cur.execute("""
            UPDATE evidence_records
            SET is_deleted = 1,
                retention_status = 'purged',
                updated_at = CURRENT_TIMESTAMP
            WHERE id = %s AND user_id = %s;
        """, (evidence_pk, user_id))
        conn.commit()

    return True, "Evidence deleted successfully."


def _format_evidence_record(row: Dict[str, Any]) -> Dict[str, Any]:
    """Formats raw database row into normalized evidence object."""
    payload = row.get("evidence_payload")
    if isinstance(payload, str):
        try:
            payload = json.loads(payload)
        except Exception:
            payload = {}

    return {
        "id": row["id"],
        "evidence_id": row["evidence_id"],
        "user_id": row["user_id"],
        "incident_id": row.get("incident_id"),
        "source_module": row["source_module"],
        "source_record_type": row["source_record_type"],
        "source_record_id": row["source_record_id"],
        "evidence_type": row["evidence_type"],
        "title": row["title"],
        "description": row.get("description"),
        "original_filename": row.get("original_filename"),
        "mime_type": row.get("mime_type") or "application/json",
        "file_size": row.get("file_size") or 0,
        "sha256_checksum": row["sha256_checksum"],
        "evidence_origin": row.get("evidence_origin") or "system_generated",
        "capture_timestamp": row["capture_timestamp"].strftime("%Y-%m-%d %H:%M:%S") if isinstance(row["capture_timestamp"], datetime) else str(row["capture_timestamp"]),
        "ingestion_timestamp": row["ingestion_timestamp"].strftime("%Y-%m-%d %H:%M:%S") if isinstance(row["ingestion_timestamp"], datetime) else str(row["ingestion_timestamp"]),
        "created_by": row.get("created_by") or "system",
        "verification_status": row.get("verification_status") or "verified",
        "last_integrity_check_at": row["last_integrity_check_at"].strftime("%Y-%m-%d %H:%M:%S") if isinstance(row.get("last_integrity_check_at"), datetime) else str(row.get("last_integrity_check_at")),
        "last_integrity_outcome": row.get("last_integrity_outcome") or "unchecked",
        "retention_status": row.get("retention_status") or "active",
        "storage_reference": row.get("storage_reference"),
        "evidence_payload": payload or {},
        "created_at": row["created_at"].strftime("%Y-%m-%d %H:%M:%S") if isinstance(row["created_at"], datetime) else str(row["created_at"])
    }

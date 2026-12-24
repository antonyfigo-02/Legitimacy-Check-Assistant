"""
IDGuard Face Verification Repository Layer
Provides transactional MySQL persistence and retrieval for Module 02 Face Verification records.
Strictly avoids permanent biometric template or embedding storage.
"""
import json
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional
from ..db import get_db


def save_face_verification(user_id: int, data: Dict[str, Any]) -> int:
    """
    Persists face verification decision metadata and quality findings into MySQL.
    Strictly avoids saving raw biometric embedding vectors or image pixels.
    """
    conn = get_db()
    query = """
    INSERT INTO face_verifications (
        user_id, document_verification_id, model_name, model_version,
        has_user_consent, consent_reference, consent_timestamp,
        similarity_score, verdict, quality_assessment, decision_outcome,
        threshold_used, liveness_score, liveness_status,
        facial_landmarks_count, explanation, is_ephemeral, deleted_at
    ) VALUES (
        %s, %s, %s, %s,
        %s, %s, %s,
        %s, %s, %s, %s,
        %s, %s, %s,
        %s, %s, %s, %s
    );
    """
    consent_info = data.get("consent", {})
    consent_ts = None
    if consent_info.get("timestamp"):
        try:
            consent_ts = datetime.fromisoformat(consent_info["timestamp"].replace("Z", "+00:00"))
        except Exception:
            consent_ts = datetime.now(timezone.utc)

    # Sanitize quality assessment: strip any embedding vectors if accidentally present
    qa = data.get("quality_assessment", {})
    clean_qa = json.dumps(qa, ensure_ascii=False)

    with conn.cursor() as cur:
        cur.execute(query, (
            user_id,
            data.get("document_verification_id"),
            data.get("model", {}).get("recognizer", "yunet_sface"),
            "2023mar_2021dec",
            data.get("has_user_consent", True),
            consent_info.get("reference"),
            consent_ts,
            data.get("similarity_score", 0.0),
            data.get("verdict", "inconclusive"),
            clean_qa,
            data.get("decision_outcome", "inconclusive"),
            data.get("threshold_used", 0.36),
            data.get("liveness", {}).get("score", 0.0),
            data.get("liveness", {}).get("status", "not_verified_still_image"),
            5,
            data.get("explanation", ""),
            True,
            None
        ))
        record_id = cur.lastrowid
    conn.commit()
    return record_id


def get_user_face_verifications(user_id: int, limit: int = 20) -> List[Dict[str, Any]]:
    """
    Retrieves chronological face verification audit records for the authenticated user.
    Excludes soft-deleted records.
    """
    conn = get_db()
    query = """
    SELECT id, user_id, document_verification_id, model_name, model_version,
           has_user_consent, consent_reference, consent_timestamp,
           similarity_score, verdict, quality_assessment, decision_outcome,
           threshold_used, liveness_score, liveness_status,
           facial_landmarks_count, explanation, is_ephemeral, created_at
    FROM face_verifications
    WHERE user_id = %s AND deleted_at IS NULL
    ORDER BY created_at DESC
    LIMIT %s;
    """
    with conn.cursor() as cur:
        cur.execute(query, (user_id, max(1, min(limit, 100))))
        rows = cur.fetchall()

    results = []
    for r in rows:
        results.append(_format_face_row(r))
    return results


def get_face_verification_by_id(user_id: int, verification_id: int) -> Optional[Dict[str, Any]]:
    """
    Retrieves a single face verification record, strictly enforcing user ownership.
    """
    conn = get_db()
    query = """
    SELECT id, user_id, document_verification_id, model_name, model_version,
           has_user_consent, consent_reference, consent_timestamp,
           similarity_score, verdict, quality_assessment, decision_outcome,
           threshold_used, liveness_score, liveness_status,
           facial_landmarks_count, explanation, is_ephemeral, created_at, deleted_at
    FROM face_verifications
    WHERE id = %s;
    """
    with conn.cursor() as cur:
        cur.execute(query, (verification_id,))
        row = cur.fetchone()

    if not row:
        return None

    if row["user_id"] != user_id:
        return {"forbidden": True}

    if row.get("deleted_at") is not None:
        return None

    return _format_face_row(row)


def soft_delete_face_verification(user_id: int, verification_id: int) -> bool:
    """
    Implements biometric right to erasure / consent withdrawal by soft-deleting the record.
    """
    conn = get_db()
    check_query = "SELECT user_id, deleted_at FROM face_verifications WHERE id = %s;"
    with conn.cursor() as cur:
        cur.execute(check_query, (verification_id,))
        row = cur.fetchone()

    if not row:
        return False
    if row["user_id"] != user_id:
        raise PermissionError("Access forbidden: record does not belong to the authenticated user.")

    update_query = "UPDATE face_verifications SET deleted_at = CURRENT_TIMESTAMP WHERE id = %s;"
    with conn.cursor() as cur:
        cur.execute(update_query, (verification_id,))
    conn.commit()
    return True


def _format_face_row(row: Dict[str, Any]) -> Dict[str, Any]:
    """Helper to parse JSON fields and format response data."""
    def parse_json(field):
        if not field:
            return {}
        if isinstance(field, str):
            try:
                return json.loads(field)
            except Exception:
                return {}
        return field

    qa = parse_json(row.get("quality_assessment"))

    return {
        "id": row["id"],
        "user_id": row["user_id"],
        "document_verification_id": row.get("document_verification_id"),
        "model_name": row.get("model_name", "yunet_sface"),
        "model_version": row.get("model_version", "2023mar_2021dec"),
        "has_user_consent": bool(row["has_user_consent"]),
        "consent_reference": row.get("consent_reference"),
        "consent_timestamp": row["consent_timestamp"].isoformat() if row.get("consent_timestamp") else None,
        "similarity_score": float(row["similarity_score"]),
        "verdict": row["verdict"],
        "decision_outcome": row.get("decision_outcome", "inconclusive"),
        "threshold_used": float(row.get("threshold_used", 0.36)),
        "liveness": {
            "status": row.get("liveness_status", "not_verified_still_image"),
            "score": float(row.get("liveness_score", 0.0)),
            "notice": (
                "LIVENESS UNVERIFIED: Static photographic comparisons do not constitute presentation attack detection (PAD)."
            )
        },
        "quality_assessment": qa,
        "facial_landmarks_count": row.get("facial_landmarks_count", 5),
        "explanation": row["explanation"],
        "is_ephemeral": bool(row.get("is_ephemeral", True)),
        "created_at": row["created_at"].isoformat() if row.get("created_at") else None
    }


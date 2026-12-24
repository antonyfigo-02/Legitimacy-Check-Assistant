"""
IDGuard Deepfake Analyses Repository
Provides MySQL database persistence, retrieval, and soft-deletion for Module 03 (Deepfake Detection).
Enforces authenticated user ownership and strict data isolation.
"""
import json
from typing import Dict, Any, List, Optional
from ..db import get_db


def save_deepfake_analysis(user_id: int, data: Dict[str, Any]) -> int:
    """
    Persists deepfake analysis result into the deepfake_analyses MySQL table.
    Returns the integer primary key record id.
    """
    conn = get_db()
    query = """
    INSERT INTO deepfake_analyses (
        analysis_id, user_id, media_type, file_name, file_sha256,
        model_name, model_version, manipulation_score, verdict,
        risk_classification, model_score, confidence_score,
        spectral_indicators, findings, processing_metadata,
        explanation
    ) VALUES (
        %s, %s, %s, %s, %s,
        %s, %s, %s, %s,
        %s, %s, %s,
        %s, %s, %s,
        %s
    );
    """
    spectral_json = json.dumps(data.get("findings", {}).get("forensic_observations", {}).get("spectral_frequency", {}))
    findings_json = json.dumps(data.get("findings", {}))
    proc_json = json.dumps(data.get("processing_metadata", {}))

    with conn.cursor() as cur:
        cur.execute(query, (
            data.get("analysis_id"),
            user_id,
            data.get("media_type", "image"),
            data.get("file_name", "unknown"),
            data.get("file_sha256", ""),
            data.get("model_name", "vit_base_patch16_224_deepfake"),
            data.get("model_version", "v2"),
            data.get("manipulation_score", 0.0),
            data.get("verdict", "uncertain"),
            data.get("risk_classification", "inconclusive"),
            data.get("model_score", 0.0),
            data.get("confidence_score", 0.0),
            spectral_json,
            findings_json,
            proc_json,
            data.get("explanation", "")
        ))
        record_id = cur.lastrowid
    conn.commit()
    return record_id


def get_user_deepfake_analyses(user_id: int, limit: int = 20) -> List[Dict[str, Any]]:
    """
    Retrieves chronological deepfake analyses for the authenticated user.
    Excludes soft-deleted records.
    """
    conn = get_db()
    query = """
    SELECT id, analysis_id, user_id, media_type, file_name, file_sha256,
           model_name, model_version, manipulation_score, verdict,
           risk_classification, model_score, confidence_score,
           spectral_indicators, findings, processing_metadata,
           explanation, created_at
    FROM deepfake_analyses
    WHERE user_id = %s AND deleted_at IS NULL
    ORDER BY created_at DESC
    LIMIT %s;
    """
    with conn.cursor() as cur:
        cur.execute(query, (user_id, max(1, min(limit, 100))))
        rows = cur.fetchall()

    return [_format_deepfake_row(r) for r in rows]


def get_deepfake_analysis_by_id(user_id: int, target_id: Any) -> Optional[Dict[str, Any]]:
    """
    Retrieves a single deepfake analysis record by primary key `id` or string `analysis_id`.
    Returns dict if found, None if not found, or {"forbidden": True} if owned by another user.
    """
    conn = get_db()
    is_numeric = isinstance(target_id, int) or (isinstance(target_id, str) and target_id.isdigit())

    if is_numeric:
        query = "SELECT * FROM deepfake_analyses WHERE id = %s;"
        param = int(target_id)
    else:
        query = "SELECT * FROM deepfake_analyses WHERE analysis_id = %s;"
        param = str(target_id)

    with conn.cursor() as cur:
        cur.execute(query, (param,))
        row = cur.fetchone()

    if not row:
        return None

    if row["user_id"] != user_id:
        return {"forbidden": True}

    if row.get("deleted_at") is not None:
        return None

    return _format_deepfake_row(row)


def soft_delete_deepfake_analysis(user_id: int, target_id: Any) -> bool:
    """
    Soft-deletes a deepfake analysis record (Right to Erasure), strictly enforcing ownership.
    """
    record = get_deepfake_analysis_by_id(user_id, target_id)
    if not record:
        return False
    if record.get("forbidden"):
        raise PermissionError("Access denied: record does not belong to your account.")

    record_id = record["id"]
    conn = get_db()
    query = "UPDATE deepfake_analyses SET deleted_at = CURRENT_TIMESTAMP WHERE id = %s;"
    with conn.cursor() as cur:
        cur.execute(query, (record_id,))
    conn.commit()
    return True


def _format_deepfake_row(row: Dict[str, Any]) -> Dict[str, Any]:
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

    findings = parse_json(row.get("findings"))
    proc = parse_json(row.get("processing_metadata"))
    spectral = parse_json(row.get("spectral_indicators"))

    manipulation_pct = float(row.get("manipulation_score", 0.0))
    model_score = float(row.get("model_score", manipulation_pct / 100.0))

    # Reconstruct recommended actions
    risk_class = row.get("risk_classification", "inconclusive")
    if risk_class == "high_suspicion":
        actions = [
            "Quarantine media asset and flag as synthetic candidate",
            "Corroborate with original cryptographic source or secondary media capture",
            "Preserve chain of custody report for forensic review"
        ]
    elif risk_class == "medium_suspicion":
        actions = [
            "Perform manual frame-level review of facial boundary edges",
            "Verify camera original RAW or uncompressed source if available"
        ]
    else:
        actions = [
            "No immediate deepfake remediation required",
            "Standard credential verification workflow may proceed"
        ]

    return {
        "id": row["id"],
        "analysis_id": row.get("analysis_id", f"df_{row['id']}"),
        "user_id": row["user_id"],
        "media_type": row.get("media_type", "image"),
        "file_name": row.get("file_name", "unknown"),
        "file_sha256": row.get("file_sha256", ""),
        "model_name": row.get("model_name", "vit_base_patch16_224_deepfake"),
        "model_version": row.get("model_version", "v2"),
        "manipulation_score": manipulation_pct,
        "model_score": model_score,
        "confidence_score": float(row.get("confidence_score", 0.0)),
        "risk_classification": risk_class,
        "verdict": row.get("verdict", "uncertain"),
        "spectral_indicators": spectral,
        "findings": findings,
        "processing_metadata": proc,
        "explanation": row.get("explanation", ""),
        "recommended_actions": actions,
        "disclaimer": (
            "FORENSIC DISCLAIMER: Deepfake detection scores represent empirical manipulation suspicion bounds "
            "and do NOT constitute absolute legal proof of authenticity. Model predictions must be evaluated "
            "alongside forensic observations."
        ),
        "created_at": row["created_at"].isoformat() if row.get("created_at") else None
    }


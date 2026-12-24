"""
IDGuard Document Verification Repository Layer
Provides transactional MySQL persistence and retrieval for Module 01 document verification records.
"""
import json
from typing import Dict, Any, List, Optional
from ..db import get_db


def save_document_verification(user_id: int, data: Dict[str, Any]) -> int:
    """
    Persists document verification results to MySQL.
    Encodes JSON metadata and avoids logging raw sensitive personal information.
    """
    conn = get_db()
    query = """
    INSERT INTO document_verifications (
        user_id, document_type, verification_profile, document_file_name,
        file_format, file_size_bytes, file_sha256, ocr_extracted_fields,
        authenticity_status, risk_level, confidence_score, ocr_quality_score,
        tamper_artifact_score, consistency_checks, alteration_indicators,
        recommendations, explanation
    ) VALUES (
        %s, %s, %s, %s,
        %s, %s, %s, %s,
        %s, %s, %s, %s,
        %s, %s, %s,
        %s, %s
    );
    """
    fields_to_save = dict(data.get("ocr_extracted_fields", {}))
    fields_to_save["_ocr_confidence"] = data.get("ocr_confidence", 0.0)
    fields_to_save["_ocr_engine"] = data.get("ocr_engine", "none")
    fields_to_save["_ocr_notice"] = data.get("ocr_notice", "")

    with conn.cursor() as cur:
        cur.execute(query, (
            user_id,
            data.get("document_type", "unknown"),
            data.get("verification_profile", "identity"),
            data.get("document_file_name", "unnamed_document"),
            data.get("file_format", "unknown"),
            data.get("file_size_bytes", 0),
            data.get("file_sha256", ""),
            json.dumps(fields_to_save, ensure_ascii=False),
            data.get("authenticity_status", "inconclusive"),
            data.get("risk_level", "inconclusive"),
            data.get("confidence_score", 0.0),
            data.get("ocr_quality_score", 0.0),
            data.get("tamper_artifact_score", 0.0),
            json.dumps(data.get("consistency_checks", []), ensure_ascii=False),
            json.dumps(data.get("alteration_indicators", []), ensure_ascii=False),
            json.dumps(data.get("recommendations", []), ensure_ascii=False),
            data.get("explanation", "")
        ))
        record_id = cur.lastrowid
    conn.commit()
    return record_id


def get_user_document_verifications(user_id: int, limit: int = 20) -> List[Dict[str, Any]]:
    """
    Retrieves chronological verification records for the authenticated user.
    """
    conn = get_db()
    query = """
    SELECT id, document_type, verification_profile, document_file_name,
           file_format, file_size_bytes, file_sha256, ocr_extracted_fields,
           authenticity_status, risk_level, confidence_score, ocr_quality_score,
           tamper_artifact_score, consistency_checks, alteration_indicators,
           recommendations, explanation, created_at
    FROM document_verifications
    WHERE user_id = %s
    ORDER BY created_at DESC
    LIMIT %s;
    """
    with conn.cursor() as cur:
        cur.execute(query, (user_id, max(1, min(limit, 100))))
        rows = cur.fetchall()

    results = []
    for r in rows:
        results.append(_format_row(r))
    return results


def get_document_verification_by_id(user_id: int, verification_id: int) -> Optional[Dict[str, Any]]:
    """
    Retrieves a single verification record, validating that it belongs to the authenticated user.
    """
    conn = get_db()
    query = """
    SELECT id, user_id, document_type, verification_profile, document_file_name,
           file_format, file_size_bytes, file_sha256, ocr_extracted_fields,
           authenticity_status, risk_level, confidence_score, ocr_quality_score,
           tamper_artifact_score, consistency_checks, alteration_indicators,
           recommendations, explanation, created_at
    FROM document_verifications
    WHERE id = %s;
    """
    with conn.cursor() as cur:
        cur.execute(query, (verification_id,))
        row = cur.fetchone()

    if not row:
        return None

    # Check ownership
    if row["user_id"] != user_id:
        return {"forbidden": True}

    return _format_row(row)


def _format_row(row: Dict[str, Any]) -> Dict[str, Any]:
    """Helper to parse JSON fields and format datetimes safely."""
    def parse_json(field):
        if not field:
            return {}
        if isinstance(field, str):
            try:
                return json.loads(field)
            except Exception:
                return {}
        return field

    raw_ocr = parse_json(row["ocr_extracted_fields"])
    ocr_conf = float(raw_ocr.pop("_ocr_confidence", 0.0))
    ocr_engine = str(raw_ocr.pop("_ocr_engine", "none"))
    ocr_notice = str(raw_ocr.pop("_ocr_notice", ""))

    return {
        "id": row["id"],
        "document_type": row["document_type"],
        "verification_profile": row["verification_profile"],
        "document_file_name": row["document_file_name"],
        "file_format": row["file_format"],
        "file_size_bytes": row.get("file_size_bytes", 0),
        "file_sha256": row["file_sha256"],
        "ocr_extracted_fields": raw_ocr,
        "ocr_confidence": ocr_conf,
        "ocr_engine": ocr_engine,
        "ocr_notice": ocr_notice,
        "authenticity_status": row["authenticity_status"],
        "risk_level": row.get("risk_level", "inconclusive"),
        "confidence_score": float(row["confidence_score"]),
        "ocr_quality_score": float(row.get("ocr_quality_score", 0.0)),
        "tamper_artifact_score": float(row["tamper_artifact_score"]),
        "consistency_checks": parse_json(row["consistency_checks"]),
        "alteration_indicators": parse_json(row.get("alteration_indicators")),
        "recommendations": parse_json(row.get("recommendations")),
        "explanation": row["explanation"],
        "created_at": row["created_at"].isoformat() if hasattr(row["created_at"], "isoformat") else str(row["created_at"])
    }


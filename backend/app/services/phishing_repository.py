"""
IDGuard Phishing Scan Repository
Manages database persistence, retrieval, and retention controls for phishing detection scans.
"""
import json
import uuid
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional
from ..db import get_db
from .phishing_service import PhishingAnalysisResult


def generate_scan_id() -> str:
    """Generates a human-readable, unique scan identifier."""
    date_part = datetime.now(timezone.utc).strftime("%Y%m%d")
    short_uuid = uuid.uuid4().hex[:8].upper()
    return f"SCAN-PHISH-{date_part}-{short_uuid}"


def save_phishing_scan(result: PhishingAnalysisResult, user_id: Optional[int] = None) -> Dict[str, Any]:
    """
    Persists a completed phishing analysis to the database.
    
    :param result: Analyzed PhishingAnalysisResult instance.
    :param user_id: Optional authenticated user ID.
    :return: Full persisted scan record dictionary including scan_id and created_at.
    """
    scan_id = generate_scan_id()
    conn = get_db()
    
    indicators_json = json.dumps(result.indicators, ensure_ascii=False)
    actions_json = json.dumps(result.recommended_actions, ensure_ascii=False)
    
    query = """
    INSERT INTO phishing_scans (
        user_id,
        scan_id,
        input_type,
        target_hash,
        sanitized_input,
        threat_category,
        risk_score,
        classification,
        severity,
        indicators,
        recommended_actions,
        explanation
    ) VALUES (
        %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s
    );
    """
    
    with conn.cursor() as cur:
        cur.execute(query, (
            user_id,
            scan_id,
            result.input_type,
            result.target_hash,
            result.sanitized_input,
            result.threat_category,
            result.risk_score,
            result.classification,
            result.severity,
            indicators_json,
            actions_json,
            result.explanation
        ))
        inserted_id = cur.lastrowid
        
    conn.commit()
    
    # Return formatted response dict
    res_dict = result.to_dict()
    res_dict["scan_id"] = scan_id
    res_dict["id"] = inserted_id
    res_dict["user_id"] = user_id
    res_dict["created_at"] = datetime.now(timezone.utc).isoformat()
    return res_dict


def get_recent_scans(limit: int = 15, user_id: Optional[int] = None, anonymous_only: bool = False) -> List[Dict[str, Any]]:
    """
    Retrieves chronological scan history from MySQL.
    """
    conn = get_db()
    limit_val = max(1, min(limit, 100))
    
    if user_id is not None:
        query = """
        SELECT id, scan_id, user_id, input_type, target_hash, sanitized_input,
               threat_category, risk_score, classification, severity,
               indicators, recommended_actions, explanation, created_at
        FROM phishing_scans
        WHERE user_id = %s
        ORDER BY created_at DESC
        LIMIT %s;
        """
        params = (user_id, limit_val)
    elif anonymous_only:
        query = """
        SELECT id, scan_id, user_id, input_type, target_hash, sanitized_input,
               threat_category, risk_score, classification, severity,
               indicators, recommended_actions, explanation, created_at
        FROM phishing_scans
        WHERE user_id IS NULL
        ORDER BY created_at DESC
        LIMIT %s;
        """
        params = (limit_val,)
    else:
        query = """
        SELECT id, scan_id, user_id, input_type, target_hash, sanitized_input,
               threat_category, risk_score, classification, severity,
               indicators, recommended_actions, explanation, created_at
        FROM phishing_scans
        ORDER BY created_at DESC
        LIMIT %s;
        """
        params = (limit_val,)
        
    with conn.cursor() as cur:
        cur.execute(query, params)
        rows = cur.fetchall()
        
    scans = []
    for r in rows:
        # Parse JSON fields safely
        ind = json.loads(r["indicators"]) if isinstance(r["indicators"], str) else (r["indicators"] or [])
        acts = json.loads(r["recommended_actions"]) if isinstance(r["recommended_actions"], str) else (r["recommended_actions"] or [])
        
        scans.append({
            "id": r["id"],
            "scan_id": r["scan_id"],
            "user_id": r["user_id"],
            "input_type": r["input_type"],
            "target_hash": r["target_hash"],
            "sanitized_input": r["sanitized_input"],
            "threat_category": r["threat_category"],
            "risk_score": float(r["risk_score"]),
            "classification": r["classification"],
            "severity": r["severity"],
            "indicators": ind,
            "recommended_actions": acts,
            "explanation": r["explanation"],
            "created_at": r["created_at"].isoformat() if hasattr(r["created_at"], "isoformat") else str(r["created_at"])
        })
        
    return scans


def get_scan_by_id(scan_id: str) -> Optional[Dict[str, Any]]:
    """
    Fetches a specific scan record by its public scan_id.
    """
    conn = get_db()
    query = """
    SELECT id, scan_id, user_id, input_type, target_hash, sanitized_input,
           threat_category, risk_score, classification, severity,
           indicators, recommended_actions, explanation, created_at
    FROM phishing_scans
    WHERE scan_id = %s;
    """
    with conn.cursor() as cur:
        cur.execute(query, (scan_id,))
        r = cur.fetchone()
        
    if not r:
        return None
        
    ind = json.loads(r["indicators"]) if isinstance(r["indicators"], str) else (r["indicators"] or [])
    acts = json.loads(r["recommended_actions"]) if isinstance(r["recommended_actions"], str) else (r["recommended_actions"] or [])
    
    return {
        "id": r["id"],
        "scan_id": r["scan_id"],
        "user_id": r["user_id"],
        "input_type": r["input_type"],
        "target_hash": r["target_hash"],
        "sanitized_input": r["sanitized_input"],
        "threat_category": r["threat_category"],
        "risk_score": float(r["risk_score"]),
        "classification": r["classification"],
        "severity": r["severity"],
        "indicators": ind,
        "recommended_actions": acts,
        "explanation": r["explanation"],
        "created_at": r["created_at"].isoformat() if hasattr(r["created_at"], "isoformat") else str(r["created_at"])
    }


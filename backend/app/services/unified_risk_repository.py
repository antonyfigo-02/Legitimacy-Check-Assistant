"""
IDGuard Unified Explainable AI Risk Assessment Repository (Module 09)
Provides MySQL persistence and retrieval for:
- Versioned Risk Policies (weights, freshness rules, correlation definitions)
- Unified Risk Assessment records (scores, status, domain breakdowns, narratives)
- Normalized Cross-Module Risk Signals (evidence references, measurement directions)
- Correlated Cross-Module Evidence Chains (boosts, causal explanations)
- Unified Threat Alerts with Duplicate Suppression
"""
import json
import uuid
from datetime import datetime, timezone
from typing import Dict, Any, Optional, List, Tuple

from ..db import get_db


def _format_datetime(dt: Optional[datetime]) -> Optional[str]:
    """Helper to convert datetime objects to ISO-8601 strings."""
    if not dt:
        return None
    if hasattr(dt, "isoformat"):
        return dt.isoformat()
    return str(dt)


def _safe_json_loads(val: Any) -> Any:
    """Helper to safely parse JSON columns that may already be parsed or strings."""
    if val is None:
        return None
    if isinstance(val, (dict, list)):
        return val
    try:
        return json.loads(val)
    except Exception:
        return val


# -----------------------------------------------------------------------------
# 1. Policy Versions
# -----------------------------------------------------------------------------

def get_active_risk_policy() -> Dict[str, Any]:
    """Retrieves the currently active risk policy configuration."""
    conn = get_db()
    with conn.cursor() as cur:
        cur.execute("""
            SELECT id, version_tag, policy_name, domain_weights, freshness_policy,
                   correlation_rules, is_active, created_at
            FROM risk_policy_versions
            WHERE is_active = TRUE
            ORDER BY id DESC
            LIMIT 1;
        """)
        row = cur.fetchone()

    if not row:
        # Fallback default configuration if table was emptied
        return {
            "version_tag": "v1.0.0",
            "policy_name": "Unified Explainable Risk Assessment — Evidence-Based Fusion v1",
            "domain_weights": {
                "account_security": 0.20,
                "payment_fraud": 0.18,
                "identity_exposure": 0.18,
                "phishing_detection": 0.14,
                "document_verification": 0.10,
                "face_verification": 0.08,
                "deepfake_detection": 0.06,
                "privacy_protection": 0.06
            },
            "freshness_policy": {
                "fresh_days": 30,
                "stale_days": 90,
                "stale_degradation_factor": 0.40,
                "max_historical_days": 180
            },
            "correlation_rules": [],
            "is_active": True
        }

    return {
        "id": row["id"],
        "version_tag": row["version_tag"],
        "policy_name": row["policy_name"],
        "domain_weights": _safe_json_loads(row["domain_weights"]),
        "freshness_policy": _safe_json_loads(row["freshness_policy"]),
        "correlation_rules": _safe_json_loads(row["correlation_rules"]),
        "is_active": bool(row["is_active"]),
        "created_at": _format_datetime(row["created_at"])
    }


def get_risk_policy_by_version(version_tag: str) -> Optional[Dict[str, Any]]:
    """Retrieves a specific policy version by its tag."""
    conn = get_db()
    with conn.cursor() as cur:
        cur.execute("""
            SELECT id, version_tag, policy_name, domain_weights, freshness_policy,
                   correlation_rules, is_active, created_at
            FROM risk_policy_versions
            WHERE version_tag = %s
            LIMIT 1;
        """, (version_tag,))
        row = cur.fetchone()

    if not row:
        return None

    return {
        "id": row["id"],
        "version_tag": row["version_tag"],
        "policy_name": row["policy_name"],
        "domain_weights": _safe_json_loads(row["domain_weights"]),
        "freshness_policy": _safe_json_loads(row["freshness_policy"]),
        "correlation_rules": _safe_json_loads(row["correlation_rules"]),
        "is_active": bool(row["is_active"]),
        "created_at": _format_datetime(row["created_at"])
    }


# -----------------------------------------------------------------------------
# 2. Risk Assessments (Snapshots & Persistence)
# -----------------------------------------------------------------------------

def save_risk_assessment(
    user_id: int,
    assessment_id: str,
    status: str,
    risk_score: Optional[float],
    risk_tier: str,
    policy_version: str,
    coverage_summary: Dict[str, Any],
    domain_breakdown: Dict[str, Any],
    key_findings: List[Dict[str, Any]],
    correlations: List[Dict[str, Any]],
    recommendations: List[Dict[str, Any]],
    summary_narrative: str,
    total_signals_analyzed: int,
    total_active_threats: int,
    evaluated_at: datetime,
    signals: List[Dict[str, Any]],
    evidence_correlations: List[Dict[str, Any]]
) -> str:
    """
    Persists a complete assessment snapshot along with normalized signals
    and cross-module correlation chains in an atomic transaction.
    """
    conn = get_db()
    with conn.cursor() as cur:
        # 1. Insert assessment record
        cur.execute("""
            INSERT INTO risk_assessments (
                assessment_id, user_id, status, risk_score, risk_tier,
                policy_version, coverage_summary, domain_breakdown,
                key_findings, correlations, recommendations, summary_narrative,
                total_signals_analyzed, total_active_threats, evaluated_at
            ) VALUES (
                %s, %s, %s, %s, %s,
                %s, %s, %s,
                %s, %s, %s, %s,
                %s, %s, %s
            );
        """, (
            assessment_id,
            user_id,
            status,
            risk_score,
            risk_tier,
            policy_version,
            json.dumps(coverage_summary),
            json.dumps(domain_breakdown),
            json.dumps(key_findings),
            json.dumps(correlations),
            json.dumps(recommendations),
            summary_narrative,
            total_signals_analyzed,
            total_active_threats,
            evaluated_at.strftime("%Y-%m-%d %H:%M:%S")
        ))

        # 2. Insert normalized signals
        for sig in signals:
            cur.execute("""
                INSERT INTO unified_risk_signals (
                    signal_id, assessment_id, user_id, source_module,
                    source_service, source_record_type, source_record_id,
                    signal_category, signal_name, severity, signal_status,
                    raw_score, measurement_type, measurement_direction,
                    score_contribution, is_synthetic, is_experimental,
                    evidence_references, explanation, observed_at
                ) VALUES (
                    %s, %s, %s, %s,
                    %s, %s, %s,
                    %s, %s, %s, %s,
                    %s, %s, %s,
                    %s, %s, %s,
                    %s, %s, %s
                );
            """, (
                sig["signal_id"],
                assessment_id,
                user_id,
                sig["source_module"],
                sig.get("source_service", ""),
                sig.get("source_record_type", ""),
                str(sig["source_record_id"]),
                sig.get("signal_category", "general"),
                sig["signal_name"],
                sig["severity"],
                sig["signal_status"],
                sig.get("raw_score"),
                sig.get("measurement_type", "metric"),
                sig.get("measurement_direction", "higher_is_risk"),
                sig.get("score_contribution", 0.0),
                bool(sig.get("is_synthetic", False)),
                bool(sig.get("is_experimental", False)),
                json.dumps(sig.get("evidence_references", {})),
                sig.get("explanation", ""),
                sig.get("observed_at", evaluated_at.strftime("%Y-%m-%d %H:%M:%S"))
            ))

        # 3. Insert cross-module correlation evidence
        for corr in evidence_correlations:
            cur.execute("""
                INSERT INTO risk_assessment_evidence (
                    correlation_id, assessment_id, user_id,
                    correlation_rule_id, rule_title, severity,
                    risk_boost, contributing_modules, contributing_signal_ids,
                    evidence_references, explanation
                ) VALUES (
                    %s, %s, %s,
                    %s, %s, %s,
                    %s, %s, %s,
                    %s, %s
                );
            """, (
                corr["correlation_id"],
                assessment_id,
                user_id,
                corr["correlation_rule_id"],
                corr["rule_title"],
                corr["severity"],
                corr.get("risk_boost", 0.0),
                json.dumps(corr.get("contributing_modules", [])),
                json.dumps(corr.get("contributing_signal_ids", [])),
                json.dumps(corr.get("evidence_references", {})),
                corr.get("explanation", "")
            ))

        conn.commit()

    return assessment_id


def get_latest_risk_assessment(user_id: int) -> Optional[Dict[str, Any]]:
    """Retrieves the most recent risk assessment for a user."""
    conn = get_db()
    with conn.cursor() as cur:
        cur.execute("""
            SELECT id, assessment_id, user_id, status, risk_score, risk_tier,
                   policy_version, coverage_summary, domain_breakdown,
                   key_findings, correlations, recommendations, summary_narrative,
                   total_signals_analyzed, total_active_threats, evaluated_at, created_at
            FROM risk_assessments
            WHERE user_id = %s
            ORDER BY evaluated_at DESC, id DESC
            LIMIT 1;
        """, (user_id,))
        row = cur.fetchone()

    if not row:
        return None

    return {
        "id": row["id"],
        "assessment_id": row["assessment_id"],
        "user_id": row["user_id"],
        "status": row["status"],
        "risk_score": float(row["risk_score"]) if row["risk_score"] is not None else None,
        "risk_tier": row["risk_tier"],
        "policy_version": row["policy_version"],
        "coverage_summary": _safe_json_loads(row["coverage_summary"]),
        "domain_breakdown": _safe_json_loads(row["domain_breakdown"]),
        "key_findings": _safe_json_loads(row["key_findings"]),
        "correlations": _safe_json_loads(row["correlations"]),
        "recommendations": _safe_json_loads(row["recommendations"]),
        "summary_narrative": row["summary_narrative"],
        "total_signals_analyzed": row["total_signals_analyzed"],
        "total_active_threats": row["total_active_threats"],
        "evaluated_at": _format_datetime(row["evaluated_at"]),
        "created_at": _format_datetime(row["created_at"])
    }


def get_risk_assessment_by_id(user_id: int, assessment_id: str) -> Optional[Dict[str, Any]]:
    """Retrieves a specific assessment by its assessment_id ensuring user ownership."""
    conn = get_db()
    with conn.cursor() as cur:
        cur.execute("""
            SELECT id, assessment_id, user_id, status, risk_score, risk_tier,
                   policy_version, coverage_summary, domain_breakdown,
                   key_findings, correlations, recommendations, summary_narrative,
                   total_signals_analyzed, total_active_threats, evaluated_at, created_at
            FROM risk_assessments
            WHERE user_id = %s AND assessment_id = %s
            LIMIT 1;
        """, (user_id, assessment_id))
        row = cur.fetchone()

    if not row:
        return None

    return {
        "id": row["id"],
        "assessment_id": row["assessment_id"],
        "user_id": row["user_id"],
        "status": row["status"],
        "risk_score": float(row["risk_score"]) if row["risk_score"] is not None else None,
        "risk_tier": row["risk_tier"],
        "policy_version": row["policy_version"],
        "coverage_summary": _safe_json_loads(row["coverage_summary"]),
        "domain_breakdown": _safe_json_loads(row["domain_breakdown"]),
        "key_findings": _safe_json_loads(row["key_findings"]),
        "correlations": _safe_json_loads(row["correlations"]),
        "recommendations": _safe_json_loads(row["recommendations"]),
        "summary_narrative": row["summary_narrative"],
        "total_signals_analyzed": row["total_signals_analyzed"],
        "total_active_threats": row["total_active_threats"],
        "evaluated_at": _format_datetime(row["evaluated_at"]),
        "created_at": _format_datetime(row["created_at"])
    }


def list_user_risk_assessments(user_id: int, limit: int = 20) -> List[Dict[str, Any]]:
    """Retrieves chronological assessment history for a user."""
    conn = get_db()
    with conn.cursor() as cur:
        cur.execute("""
            SELECT id, assessment_id, user_id, status, risk_score, risk_tier,
                   policy_version, coverage_summary, total_signals_analyzed,
                   total_active_threats, evaluated_at, created_at
            FROM risk_assessments
            WHERE user_id = %s
            ORDER BY evaluated_at DESC, id DESC
            LIMIT %s;
        """, (user_id, limit))
        rows = cur.fetchall()

    result = []
    for row in rows:
        result.append({
            "id": row["id"],
            "assessment_id": row["assessment_id"],
            "user_id": row["user_id"],
            "status": row["status"],
            "risk_score": float(row["risk_score"]) if row["risk_score"] is not None else None,
            "risk_tier": row["risk_tier"],
            "policy_version": row["policy_version"],
            "coverage_summary": _safe_json_loads(row["coverage_summary"]),
            "total_signals_analyzed": row["total_signals_analyzed"],
            "total_active_threats": row["total_active_threats"],
            "evaluated_at": _format_datetime(row["evaluated_at"]),
            "created_at": _format_datetime(row["created_at"])
        })
    return result


def get_assessment_signals(user_id: int, assessment_id: str) -> List[Dict[str, Any]]:
    """Retrieves all normalized signals associated with an assessment."""
    conn = get_db()
    with conn.cursor() as cur:
        cur.execute("""
            SELECT id, signal_id, assessment_id, user_id, source_module,
                   source_service, source_record_type, source_record_id,
                   signal_category, signal_name, severity, signal_status,
                   raw_score, measurement_type, measurement_direction,
                   score_contribution, is_synthetic, is_experimental,
                   evidence_references, explanation, observed_at, created_at
            FROM unified_risk_signals
            WHERE user_id = %s AND assessment_id = %s
            ORDER BY score_contribution DESC, id ASC;
        """, (user_id, assessment_id))
        rows = cur.fetchall()

    result = []
    for row in rows:
        ev_refs = _safe_json_loads(row["evidence_references"]) or {}
        fresh_class = ev_refs.get("freshness_classification", "fresh") if isinstance(ev_refs, dict) else "fresh"
        deg_factor = float(ev_refs.get("degradation_factor", 1.0)) if isinstance(ev_refs, dict) else 1.0
        result.append({
            "id": row["id"],
            "signal_id": row["signal_id"],
            "assessment_id": row["assessment_id"],
            "user_id": row["user_id"],
            "source_module": row["source_module"],
            "source_service": row["source_service"],
            "source_record_type": row["source_record_type"],
            "source_record_id": row["source_record_id"],
            "signal_category": row["signal_category"],
            "signal_name": row["signal_name"],
            "severity": row["severity"],
            "signal_status": row["signal_status"],
            "freshness_classification": fresh_class,
            "degradation_factor": deg_factor,
            "raw_score": float(row["raw_score"]) if row["raw_score"] is not None else None,
            "measurement_type": row["measurement_type"],
            "measurement_direction": row["measurement_direction"],
            "score_contribution": float(row["score_contribution"]),
            "is_synthetic": bool(row["is_synthetic"]),
            "is_experimental": bool(row["is_experimental"]),
            "evidence_references": ev_refs,
            "explanation": row["explanation"],
            "observed_at": _format_datetime(row["observed_at"]),
            "created_at": _format_datetime(row["created_at"])
        })
    return result


def get_assessment_correlations(user_id: int, assessment_id: str) -> List[Dict[str, Any]]:
    """Retrieves cross-module correlation evidence records for an assessment."""
    conn = get_db()
    with conn.cursor() as cur:
        cur.execute("""
            SELECT id, correlation_id, assessment_id, user_id,
                   correlation_rule_id, rule_title, severity, risk_boost,
                   contributing_modules, contributing_signal_ids,
                   evidence_references, explanation, created_at
            FROM risk_assessment_evidence
            WHERE user_id = %s AND assessment_id = %s
            ORDER BY risk_boost DESC, id ASC;
        """, (user_id, assessment_id))
        rows = cur.fetchall()

    result = []
    for row in rows:
        ev_refs = _safe_json_loads(row["evidence_references"]) or {}
        meta = ev_refs.get("metadata", {}) if isinstance(ev_refs, dict) else {}
        result.append({
            "id": row["id"],
            "correlation_id": row["correlation_id"],
            "assessment_id": row["assessment_id"],
            "user_id": row["user_id"],
            "correlation_rule_id": row["correlation_rule_id"],
            "rule_title": row["rule_title"],
            "severity": row["severity"],
            "risk_boost": float(row["risk_boost"]),
            "relationship_type": meta.get("relationship_type", "temporal_association"),
            "relationship_confidence_category": meta.get("relationship_confidence_category", "circumstantial"),
            "relationship_evidence": meta.get("relationship_evidence", ""),
            "correlation_explanation": meta.get("correlation_explanation", row["explanation"]),
            "contributing_modules": _safe_json_loads(row["contributing_modules"]),
            "contributing_signal_ids": _safe_json_loads(row["contributing_signal_ids"]),
            "contributing_event_ids": meta.get("contributing_event_ids", []),
            "evidence_references": ev_refs,
            "explanation": row["explanation"],
            "created_at": _format_datetime(row["created_at"])
        })
    return result


# -----------------------------------------------------------------------------
# 3. Threat Alerts (Unified Risk Source)
# -----------------------------------------------------------------------------

def create_unified_threat_alert(
    user_id: int,
    title: str,
    summary: str,
    severity: str,
    incident_reference: str,
    recommended_action: str
) -> Optional[int]:
    """
    Creates a unified threat alert with strict duplicate suppression.
    Checks if an alert with the same incident_reference already exists for the user.
    """
    conn = get_db()
    with conn.cursor() as cur:
        cur.execute("""
            SELECT id FROM threat_alerts
            WHERE user_id = %s AND incident_reference = %s;
        """, (user_id, incident_reference))
        existing = cur.fetchone()
        if existing:
            return existing["id"]

        alt_str_id = f"alt_ura_{uuid.uuid4().hex[:10]}"
        norm_sev = "critical" if severity == "critical" else ("high" if severity == "warning" else "medium")
        cur.execute("""
            INSERT INTO threat_alerts (
                alert_id, user_id, title, summary, severity, normalized_severity,
                module_source, is_read, status, incident_reference, deduplication_reference,
                recommended_action, created_at
            ) VALUES (
                %s, %s, %s, %s, %s, %s, 'unified_risk', FALSE, 'new', %s, %s, %s, CURRENT_TIMESTAMP
            );
        """, (alt_str_id, user_id, title, summary, severity, norm_sev, incident_reference, incident_reference, recommended_action))
        alert_id = cur.lastrowid
        conn.commit()

    return alert_id


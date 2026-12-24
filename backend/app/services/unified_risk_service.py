"""
IDGuard Unified Explainable AI Risk Assessment Service (Module 09)
Aggregates findings from all eight detection and protection modules:
1. Authentication & Account Security (Module 07)
2. Payment Fraud Detection (Module 06)
3. Identity Exposure & Theft Monitoring (Module 05)
4. Phishing Threat Detection (Module 02)
5. Document Authenticity Verification (Module 03)
6. Biometric Face Verification (Module 04)
7. Experimental Deepfake Screening (Module 03b)
8. Privacy Protection & Footprint (Module 08)

Engine Release: Unified Explainable Risk Assessment — Evidence-Based Fusion v1
Policy Version: v1.0.0
"""
import uuid
import hashlib
from datetime import datetime, timezone, timedelta
from typing import Dict, Any, Optional, List, Tuple

from ..db import get_db
from . import unified_risk_repository as risk_repo


ENGINE_NAME = "Unified Explainable Risk Assessment — Evidence-Based Fusion v1"
DEFAULT_POLICY_VERSION = "v1.1.0"


def _map_alert_severity(sev: str, is_experimental_only: bool = False) -> str:
    """Maps domain severity strings to threat_alerts enum('critical', 'warning', 'info', 'safe')."""
    s = (sev or "").lower()
    if is_experimental_only and s == "critical":
        return "warning"
    if s == "critical":
        return "critical"
    if s in ("high", "warning", "medium"):
        return "warning"
    if s in ("low", "informational", "info", "safe"):
        return "info"
    return "warning"


def _parse_db_datetime(dt_val: Any) -> Optional[datetime]:
    """Helper to safely parse datetime from DB or string to UTC datetime."""
    if not dt_val:
        return None
    if isinstance(dt_val, datetime):
        if dt_val.tzinfo is None:
            return dt_val.replace(tzinfo=timezone.utc)
        return dt_val.astimezone(timezone.utc)
    if isinstance(dt_val, str):
        try:
            clean_str = dt_val.replace("Z", "+00:00")
            dt = datetime.fromisoformat(clean_str)
            if dt.tzinfo is None:
                return dt.replace(tzinfo=timezone.utc)
            return dt.astimezone(timezone.utc)
        except Exception:
            return None
    return None


class UnifiedRiskService:
    """Core domain service for cross-module risk intelligence and synthesis."""

    # -------------------------------------------------------------------------
    # 1. Main Assessment Pipeline
    # -------------------------------------------------------------------------

    def assess_user_risk(
        self,
        user_id: int,
        trigger_source: str = "manual",
        policy_override: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        """
        Runs the full unified risk assessment pipeline for a specific user:
        1. Loads active policy, weights, and freshness tiers.
        2. Ingests normalized signals from all 8 contributing modules.
        3. Filters, degrades stale/aging evidence, and preserves signal provenance.
        4. Evaluates cross-module correlation rules (causal vs temporal association).
        5. Computes multi-state risk score and coverage status.
        6. Generates prescriptive, evidence-linked recommendations.
        7. Persists snapshot and dispatches deduplicated threat alerts if necessary.
        """
        evaluated_at = datetime.now(timezone.utc)
        policy = policy_override or risk_repo.get_active_risk_policy()
        freshness_policy = policy.get("freshness_policy", {
            "fresh_days": 30,
            "aging_days": 90,
            "aging_degradation_factor": 0.70,
            "stale_days": 180,
            "stale_degradation_factor": 0.20,
            "max_historical_days": 180,
            "by_module": {
                "account_security": {"aging_days": 14, "stale_days": 45, "stale_degradation_factor": 0.15},
                "payment_fraud": {"aging_days": 30, "stale_days": 90, "stale_degradation_factor": 0.20},
                "document_verification": {"aging_days": 60, "stale_days": 180, "stale_degradation_factor": 0.50}
            }
        })

        # Step A: Ingest normalized signals from all 8 adapters
        signals: List[Dict[str, Any]] = []
        coverage_map: Dict[str, Dict[str, Any]] = {}

        # 1. Account Security
        sec_signals, sec_coverage = self._collect_account_security_signals(user_id, evaluated_at, freshness_policy)
        signals.extend(sec_signals)
        coverage_map["account_security"] = sec_coverage

        # 2. Payment Fraud
        pay_signals, pay_coverage = self._collect_payment_fraud_signals(user_id, evaluated_at, freshness_policy)
        signals.extend(pay_signals)
        coverage_map["payment_fraud"] = pay_coverage

        # 3. Identity Exposure
        id_signals, id_coverage = self._collect_identity_exposure_signals(user_id, evaluated_at, freshness_policy)
        signals.extend(id_signals)
        coverage_map["identity_exposure"] = id_coverage

        # 4. Phishing Detection
        phish_signals, phish_coverage = self._collect_phishing_signals(user_id, evaluated_at, freshness_policy)
        signals.extend(phish_signals)
        coverage_map["phishing_detection"] = phish_coverage

        # 5. Document Verification
        doc_signals, doc_coverage = self._collect_document_signals(user_id, evaluated_at, freshness_policy)
        signals.extend(doc_signals)
        coverage_map["document_verification"] = doc_coverage

        # 6. Face Verification
        face_signals, face_coverage = self._collect_face_signals(user_id, evaluated_at, freshness_policy)
        signals.extend(face_signals)
        coverage_map["face_verification"] = face_coverage

        # 7. Deepfake Screening
        df_signals, df_coverage = self._collect_deepfake_signals(user_id, evaluated_at, freshness_policy)
        signals.extend(df_signals)
        coverage_map["deepfake_detection"] = df_coverage

        # 8. Privacy Protection
        priv_signals, priv_coverage = self._collect_privacy_signals(user_id, evaluated_at, freshness_policy)
        signals.extend(priv_signals)
        coverage_map["privacy_protection"] = priv_coverage

        # Step B: Evaluate cross-module correlations
        correlation_rules = policy.get("correlation_rules", [])
        correlations = self._evaluate_correlations(user_id, signals, correlation_rules, evaluated_at)

        # Step C: Synthesize scores and assessment state
        assessment_data = self._synthesize_assessment(
            user_id=user_id,
            signals=signals,
            correlations=correlations,
            coverage_map=coverage_map,
            policy=policy,
            evaluated_at=evaluated_at
        )

        assessment_id = f"ura_{uuid.uuid4().hex[:16]}"
        assessment_data["assessment_id"] = assessment_id

        # Step D: Persist assessment snapshot & signals
        risk_repo.save_risk_assessment(
            user_id=user_id,
            assessment_id=assessment_id,
            status=assessment_data["status"],
            risk_score=assessment_data["risk_score"],
            risk_tier=assessment_data["risk_tier"],
            policy_version=policy.get("version_tag", DEFAULT_POLICY_VERSION),
            coverage_summary=assessment_data["coverage_summary"],
            domain_breakdown=assessment_data["domain_breakdown"],
            key_findings=assessment_data["key_findings"],
            correlations=correlations,
            recommendations=assessment_data["recommendations"],
            summary_narrative=assessment_data["summary_narrative"],
            total_signals_analyzed=len(signals),
            total_active_threats=assessment_data["total_active_threats"],
            evaluated_at=evaluated_at,
            signals=signals,
            evidence_correlations=correlations
        )

        # Step E: Trigger threat alerts for high/critical security states with safeguards
        self._dispatch_threat_alerts_if_needed(user_id, assessment_data, correlations, signals)

        return assessment_data

    # -------------------------------------------------------------------------
    # Freshness Evaluation Helper (4 Tiers with Module-Level Overrides)
    # -------------------------------------------------------------------------

    def _evaluate_signal_freshness(
        self,
        observed_dt: Optional[datetime],
        evaluated_at: datetime,
        freshness_policy: Dict[str, Any],
        module_name: Optional[str] = None
    ) -> Tuple[str, float]:
        """
        Evaluates 4-tier freshness classification and degradation factor for an observation.
        Tiers:
        - fresh: age <= fresh_days (factor 1.0)
        - aging: fresh_days < age <= aging_days (factor ~0.70)
        - decayed: aging_days < age <= stale_days / max_historical_days (factor ~0.20)
        - expired: age > max_historical_days (factor 0.0)
        Supports module-level overrides via freshness_policy['by_module'][module_name].
        """
        if not observed_dt:
            return "fresh", 1.0

        age_days = (evaluated_at - observed_dt).total_seconds() / 86400.0
        if age_days < 0:
            age_days = 0.0

        mod_override = {}
        if module_name and isinstance(freshness_policy.get("by_module"), dict):
            mod_override = freshness_policy["by_module"].get(module_name, {})

        fresh_days = mod_override.get("fresh_days", freshness_policy.get("fresh_days", 30))
        aging_days = mod_override.get("aging_days", freshness_policy.get("aging_days", freshness_policy.get("stale_days", 90)))
        max_days = mod_override.get("max_historical_days", mod_override.get("stale_days", freshness_policy.get("max_historical_days", 180)))

        aging_factor = mod_override.get("aging_degradation_factor", freshness_policy.get("aging_degradation_factor", 0.70))
        stale_factor = mod_override.get("stale_degradation_factor", freshness_policy.get("stale_degradation_factor", 0.20))

        if age_days <= fresh_days:
            return "fresh", 1.0
        elif age_days <= aging_days:
            return "aging", round(float(aging_factor), 2)
        elif age_days <= max_days:
            return "decayed", round(float(stale_factor), 2)
        else:
            return "expired", 0.0

    # -------------------------------------------------------------------------
    # 2. Source Adapters (All 8 Modules)
    # -------------------------------------------------------------------------

    def _collect_account_security_signals(
        self, user_id: int, evaluated_at: datetime, freshness: Dict[str, Any]
    ) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
        """
        Adapter for Module 07 (Account Security Monitoring).
        Extracts findings from account_security_evaluations and recent events.
        """
        signals = []
        conn = get_db()
        with conn.cursor() as cur:
            cur.execute("""
                SELECT id, evaluation_id, risk_score, risk_tier, is_inconclusive,
                       status, active_indicators, evaluated_at
                FROM account_security_evaluations
                WHERE user_id = %s
                ORDER BY evaluated_at DESC, id DESC
                LIMIT 1;
            """, (user_id,))
            eval_row = cur.fetchone()

            cur.execute("""
                SELECT COUNT(*) as event_cnt,
                       SUM(CASE WHEN event_type IN ('repeated_login_failures', 'credential_stuffing_burst', 'brute_force_lockout', 'suspicious_session_activity') THEN 1 ELSE 0 END) as high_risk_events,
                       MAX(created_at) as last_event_at
                FROM account_security_events
                WHERE user_id = %s;
            """, (user_id,))
            event_stats = cur.fetchone()

            # Retrieve recent device fingerprints and attempted emails for correlation linkage
            cur.execute("""
                SELECT id, event_type, attempted_email, ip_address, device_fingerprint_hash, created_at
                FROM account_security_events
                WHERE user_id = %s
                ORDER BY created_at DESC
                LIMIT 20;
            """, (user_id,))
            recent_events = cur.fetchall()

        event_cnt = event_stats["event_cnt"] if event_stats else 0
        total_records = event_cnt + (1 if eval_row else 0)

        coverage = {
            "status": "never_assessed",
            "record_count": total_records,
            "actionable_count": 0,
            "last_activity_at": None,
            "coverage_notes": "No account security telemetry recorded yet."
        }

        if total_records == 0:
            return signals, coverage

        last_event_dt = _parse_db_datetime(event_stats["last_event_at"] if event_stats else None)
        coverage["last_activity_at"] = last_event_dt.isoformat() if last_event_dt else None

        device_hashes = [e["device_fingerprint_hash"] for e in recent_events if e.get("device_fingerprint_hash")]
        attempted_emails = [e["attempted_email"] for e in recent_events if e.get("attempted_email")]
        event_ids = [e["id"] for e in recent_events]

        if eval_row:
            eval_dt = _parse_db_datetime(eval_row["evaluated_at"])
            fresh_class, deg_factor = self._evaluate_signal_freshness(eval_dt, evaluated_at, freshness, "account_security")

            if eval_row["is_inconclusive"] or eval_row["status"] == "insufficient_data":
                coverage["status"] = "inconclusive"
                coverage["coverage_notes"] = "Account security baseline is currently inconclusive (insufficient login history)."
                sig = {
                    "signal_id": f"sig_sec_inc_{uuid.uuid4().hex[:12]}",
                    "source_module": "account_security",
                    "source_service": "account_security_service",
                    "source_record_type": "security_evaluation",
                    "source_record_id": str(eval_row["evaluation_id"]),
                    "signal_category": "baseline_status",
                    "signal_name": "Inconclusive Account Security Baseline",
                    "severity": "informational",
                    "signal_status": "inconclusive",
                    "freshness_classification": fresh_class,
                    "degradation_factor": deg_factor,
                    "raw_score": None,
                    "measurement_type": "heuristic_baseline",
                    "measurement_direction": "higher_is_risk",
                    "score_contribution": 0.0,
                    "is_synthetic": False,
                    "is_experimental": False,
                    "evidence_references": {
                        "evaluation_id": eval_row["evaluation_id"],
                        "device_fingerprint_hashes": device_hashes,
                        "attempted_emails": attempted_emails,
                        "event_ids": event_ids
                    },
                    "explanation": "Account has fewer than 3 historical logins; security baseline cannot confirm anomalous departure.",
                    "observed_at": eval_dt.strftime("%Y-%m-%d %H:%M:%S") if eval_dt else evaluated_at.strftime("%Y-%m-%d %H:%M:%S")
                }
                signals.append(sig)
            else:
                if fresh_class == "expired":
                    coverage["status"] = "stale"
                    coverage["coverage_notes"] = "Account security evaluation is expired (> historical threshold)."
                elif fresh_class == "decayed":
                    coverage["status"] = "stale"
                    coverage["coverage_notes"] = "Account security evaluation is older than 90 days."
                else:
                    coverage["status"] = "evaluated_clean"
                    coverage["coverage_notes"] = "Account security screening evaluated."

                active_indicators = risk_repo._safe_json_loads(eval_row["active_indicators"]) or []
                for ind in active_indicators:
                    base_pts = float(ind.get("points", 0.0))
                    pts = round(base_pts * deg_factor, 2)
                    
                    if fresh_class == "expired":
                        sig_status = "historical"
                    elif fresh_class == "decayed":
                        sig_status = "stale"
                    else:
                        sig_status = "actionable"

                    severity = "critical" if pts >= 30 else ("high" if pts >= 15 else "medium")
                    
                    sig = {
                        "signal_id": f"sig_sec_ind_{uuid.uuid4().hex[:12]}",
                        "source_module": "account_security",
                        "source_service": "account_security_service",
                        "source_record_type": "security_indicator",
                        "source_record_id": str(eval_row["evaluation_id"]),
                        "signal_category": ind.get("code", "account_indicator"),
                        "signal_name": ind.get("title", "Account Security Threat Indicator"),
                        "severity": severity,
                        "signal_status": sig_status,
                        "freshness_classification": fresh_class,
                        "degradation_factor": deg_factor,
                        "raw_score": base_pts,
                        "measurement_type": "point_deduction",
                        "measurement_direction": "higher_is_risk",
                        "score_contribution": pts,
                        "is_synthetic": False,
                        "is_experimental": False,
                        "evidence_references": {
                            "evaluation_id": eval_row["evaluation_id"],
                            "evidence_event_ids": ind.get("evidence_event_ids", []) or event_ids,
                            "device_fingerprint_hashes": device_hashes,
                            "attempted_emails": attempted_emails
                        },
                        "explanation": ind.get("explanation", ""),
                        "observed_at": eval_dt.strftime("%Y-%m-%d %H:%M:%S") if eval_dt else evaluated_at.strftime("%Y-%m-%d %H:%M:%S")
                    }
                    signals.append(sig)
                    if sig_status == "actionable":
                        coverage["actionable_count"] += 1

                if coverage["actionable_count"] > 0:
                    coverage["status"] = "evaluated_actionable"
                    coverage["coverage_notes"] = f"Account security evaluated with {coverage['actionable_count']} active threat indicator(s)."
                elif coverage["status"] != "stale":
                    coverage["status"] = "evaluated_clean"
                    coverage["coverage_notes"] = "Account security screening evaluated with zero active risk indicators."
        elif event_cnt > 0:
            age_days = (evaluated_at - last_event_dt).total_seconds() / 86400.0 if last_event_dt else 0
            if age_days > 90:
                coverage["status"] = "stale"
                coverage["coverage_notes"] = f"Account security events logged ({event_cnt} events), but older than 90 days."
            else:
                coverage["status"] = "evaluated_clean"
                coverage["coverage_notes"] = f"Account security events logged ({event_cnt} events); no active evaluation."

        return signals, coverage

    def _collect_payment_fraud_signals(
        self, user_id: int, evaluated_at: datetime, freshness: Dict[str, Any]
    ) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
        """
        Adapter for Module 06 (Payment Fraud Detection).
        Queries non-deleted transactions for anomalous scoring.
        """
        signals = []
        conn = get_db()
        with conn.cursor() as cur:
            cur.execute("""
                SELECT id, analysis_id, transaction_reference, amount, currency,
                       transaction_timestamp, fraud_score, classification,
                       detection_findings, observed_facts, review_status, device_reference
                FROM payment_transactions
                WHERE user_id = %s AND deleted_at IS NULL
                ORDER BY transaction_timestamp DESC
                LIMIT 50;
            """, (user_id,))
            rows = cur.fetchall()

        coverage = {
            "status": "never_assessed",
            "record_count": len(rows),
            "actionable_count": 0,
            "last_activity_at": None,
            "coverage_notes": "No payment transactions analyzed."
        }

        if not rows:
            return signals, coverage

        last_tx_dt = _parse_db_datetime(rows[0]["transaction_timestamp"])
        coverage["last_activity_at"] = last_tx_dt.isoformat() if last_tx_dt else None

        all_older_than_90 = True
        for r in rows:
            score = float(r["fraud_score"])
            tx_dt = _parse_db_datetime(r["transaction_timestamp"])
            fresh_class, deg_factor = self._evaluate_signal_freshness(tx_dt, evaluated_at, freshness, "payment_fraud")

            if fresh_class != "expired" and fresh_class != "decayed":
                all_older_than_90 = False
            elif fresh_class == "decayed":
                all_older_than_90 = False  # Still within eligible 180d window, but decayed

            if fresh_class == "expired":
                continue

            findings = risk_repo._safe_json_loads(r["detection_findings"]) or []

            # Only flag elevated transactions as actionable signals
            if score >= 35.0:
                base_pts = (score / 100.0) * 35.0
                pts = round(base_pts * deg_factor, 2)
                severity = "critical" if score >= 75.0 else ("high" if score >= 50.0 else "medium")
                sig_status = "stale" if fresh_class == "decayed" else "actionable"

                sig = {
                    "signal_id": f"sig_pay_{uuid.uuid4().hex[:12]}",
                    "source_module": "payment_fraud",
                    "source_service": "fraud_detection_engine",
                    "source_record_type": "payment_transaction",
                    "source_record_id": str(r["analysis_id"]),
                    "signal_category": "transaction_fraud",
                    "signal_name": f"Suspicious Transaction: {r['currency']} {r['amount']} ({r['classification']})",
                    "severity": severity,
                    "signal_status": sig_status,
                    "freshness_classification": fresh_class,
                    "degradation_factor": deg_factor,
                    "raw_score": score,
                    "measurement_type": "isolation_forest_and_rules",
                    "measurement_direction": "higher_is_risk",
                    "score_contribution": pts,
                    "is_synthetic": False,
                    "is_experimental": False,
                    "evidence_references": {
                        "analysis_id": r["analysis_id"],
                        "transaction_reference": r["transaction_reference"],
                        "amount": float(r["amount"]),
                        "currency": r["currency"],
                        "device_reference": r.get("device_reference")
                    },
                    "explanation": f"Fraud screening score {score}/100. Findings: {', '.join([str(f) for f in findings[:3]])}",
                    "observed_at": tx_dt.strftime("%Y-%m-%d %H:%M:%S") if tx_dt else evaluated_at.strftime("%Y-%m-%d %H:%M:%S")
                }
                signals.append(sig)
                if sig_status == "actionable":
                    coverage["actionable_count"] += 1

        if all_older_than_90:
            coverage["status"] = "stale"
            coverage["coverage_notes"] = f"All {len(rows)} payment transactions are older than 90 days."
        elif coverage["actionable_count"] > 0:
            coverage["status"] = "evaluated_actionable"
            coverage["coverage_notes"] = f"{len(rows)} payment transactions evaluated; {coverage['actionable_count']} suspicious transaction(s) flagged."
        else:
            coverage["status"] = "evaluated_clean"
            coverage["coverage_notes"] = f"{len(rows)} payment transactions evaluated with clean fraud profile."

        return signals, coverage

    def _collect_identity_exposure_signals(
        self, user_id: int, evaluated_at: datetime, freshness: Dict[str, Any]
    ) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
        """
        Adapter for Module 05 (Identity Theft & Exposure Monitoring).
        CRITICAL: Strictly excludes source_type == 'synthetic_demo' from actionable scores.
        """
        signals = []
        conn = get_db()
        with conn.cursor() as cur:
            cur.execute("""
                SELECT COUNT(*) as id_cnt, MAX(created_at) as last_monitored_at
                FROM monitored_identities
                WHERE user_id = %s;
            """, (user_id,))
            mon_stat = cur.fetchone()

            cur.execute("""
                SELECT b.id, b.exposure_id, b.breach_source, b.breach_date,
                       b.exposed_data_classes, b.severity, b.source_type,
                       b.remediation_status, b.is_resolved, b.created_at,
                       m.asset_value, m.asset_type
                FROM identity_breach_records b
                JOIN monitored_identities m ON b.monitored_identity_id = m.id
                WHERE m.user_id = %s AND b.deleted_at IS NULL;
            """, (user_id,))
            breaches = cur.fetchall()

            cur.execute("""
                SELECT id, report_id, impersonator_handle_url, target_platform,
                       status, created_at
                FROM impersonation_reports
                WHERE user_id = %s AND deleted_at IS NULL;
            """, (user_id,))
            impersonations = cur.fetchall()

        id_cnt = mon_stat["id_cnt"] if mon_stat else 0
        total_records = id_cnt + len(breaches) + len(impersonations)

        coverage = {
            "status": "never_assessed",
            "record_count": total_records,
            "actionable_count": 0,
            "last_activity_at": None,
            "coverage_notes": "No monitored identity items registered."
        }

        if total_records == 0:
            return signals, coverage

        # Check if records are ONLY synthetic demo records
        non_synthetic_breaches = [b for b in breaches if b.get("source_type") != "synthetic_demo"]
        is_synthetic_only = (len(breaches) > 0 and len(non_synthetic_breaches) == 0 and len(impersonations) == 0)

        last_dt = None

        # Process Breaches
        for b in breaches:
            b_dt = _parse_db_datetime(b["created_at"])
            if b_dt and (last_dt is None or b_dt > last_dt):
                last_dt = b_dt

            is_synthetic = (b.get("source_type") == "synthetic_demo")
            is_resolved = (b.get("remediation_status") == "resolved")
            fresh_class, deg_factor = self._evaluate_signal_freshness(b_dt, evaluated_at, freshness, "identity_exposure")

            raw_sev = b.get("severity", "medium").lower()
            base_pts = 25.0 if raw_sev == "critical" else (15.0 if raw_sev == "high" else 8.0)

            if is_synthetic:
                sig_status = "synthetic"
                score_pts = 0.0  # ZERO score contribution for synthetic demo records
            elif is_resolved:
                sig_status = "historical"
                score_pts = 0.0  # Resolved breaches do not penalize active risk
            elif fresh_class == "expired":
                sig_status = "historical"
                score_pts = 0.0
            elif fresh_class == "decayed":
                sig_status = "stale"
                score_pts = round(base_pts * deg_factor, 2)
            else:
                sig_status = "actionable"
                score_pts = round(base_pts * deg_factor, 2)

            sig = {
                "signal_id": f"sig_id_br_{uuid.uuid4().hex[:12]}",
                "source_module": "identity_exposure",
                "source_service": "exposure_monitoring_service",
                "source_record_type": "identity_breach_record",
                "source_record_id": str(b["exposure_id"]),
                "signal_category": "credential_breach",
                "signal_name": f"Breach Exposure: {b.get('breach_source', 'Unknown Source')}",
                "severity": raw_sev if raw_sev in ("critical", "high", "medium", "low") else "medium",
                "signal_status": sig_status,
                "freshness_classification": fresh_class,
                "degradation_factor": deg_factor,
                "raw_score": base_pts,
                "measurement_type": "incident_exposure_severity",
                "measurement_direction": "higher_is_risk",
                "score_contribution": score_pts,
                "is_synthetic": is_synthetic,
                "is_experimental": False,
                "evidence_references": {
                    "exposure_id": b["exposure_id"],
                    "breach_source": b.get("breach_source"),
                    "asset_value": b.get("asset_value"),
                    "asset_type": b.get("asset_type"),
                    "data_classes": risk_repo._safe_json_loads(b.get("exposed_data_classes")) or [],
                    "remediation_status": b["remediation_status"]
                },
                "explanation": f"Exposure in '{b.get('breach_source', 'Unknown')}' ({b.get('source_type')}). Remediation: {b['remediation_status']}.",
                "observed_at": b_dt.strftime("%Y-%m-%d %H:%M:%S") if b_dt else evaluated_at.strftime("%Y-%m-%d %H:%M:%S")
            }
            signals.append(sig)
            if sig_status == "actionable":
                coverage["actionable_count"] += 1

        # Process Impersonation Reports
        for imp in impersonations:
            i_dt = _parse_db_datetime(imp["created_at"])
            if i_dt and (last_dt is None or i_dt > last_dt):
                last_dt = i_dt

            fresh_class, deg_factor = self._evaluate_signal_freshness(i_dt, evaluated_at, freshness, "identity_exposure")

            if imp.get("status") == "resolved" or fresh_class == "expired":
                sig_status = "historical"
                score_pts = 0.0
            elif fresh_class == "decayed":
                sig_status = "stale"
                score_pts = round(20.0 * deg_factor, 2)
            else:
                sig_status = "actionable"
                score_pts = round(20.0 * deg_factor, 2)

            sig = {
                "signal_id": f"sig_id_imp_{uuid.uuid4().hex[:12]}",
                "source_module": "identity_exposure",
                "source_service": "identity_theft_service",
                "source_record_type": "impersonation_report",
                "source_record_id": str(imp["report_id"]),
                "signal_category": "active_impersonation",
                "signal_name": f"Impersonation Incident on {imp.get('target_platform', 'Social Media')}",
                "severity": "high",
                "signal_status": sig_status,
                "freshness_classification": fresh_class,
                "degradation_factor": deg_factor,
                "raw_score": 20.0,
                "measurement_type": "reported_threat",
                "measurement_direction": "higher_is_risk",
                "score_contribution": score_pts,
                "is_synthetic": False,
                "is_experimental": False,
                "evidence_references": {
                    "report_id": imp["report_id"],
                    "target_platform": imp.get("target_platform"),
                    "impersonator_handle_url": imp.get("impersonator_handle_url")
                },
                "explanation": f"Unresolved impersonation account identified on {imp.get('target_platform')} pretending to be user.",
                "observed_at": i_dt.strftime("%Y-%m-%d %H:%M:%S") if i_dt else evaluated_at.strftime("%Y-%m-%d %H:%M:%S")
            }
            signals.append(sig)
            if sig_status == "actionable":
                coverage["actionable_count"] += 1

        if last_dt:
            coverage["last_activity_at"] = last_dt.isoformat()

        if is_synthetic_only:
            coverage["status"] = "synthetic_only"
            coverage["coverage_notes"] = "Only synthetic demonstration breach records present; does not constitute genuine monitored coverage."
        elif last_dt and (evaluated_at - last_dt).total_seconds() / 86400.0 > 90 and coverage["actionable_count"] == 0:
            coverage["status"] = "stale"
            coverage["coverage_notes"] = "Monitored identity exposures are older than 90 days."
        elif coverage["actionable_count"] > 0:
            coverage["status"] = "evaluated_actionable"
            coverage["coverage_notes"] = f"{id_cnt} monitored identities; {coverage['actionable_count']} active exposure(s) or impersonation(s)."
        else:
            coverage["status"] = "evaluated_clean"
            coverage["coverage_notes"] = f"{id_cnt} monitored digital identities active with zero unaddressed exposures."

        return signals, coverage

    def _collect_phishing_signals(
        self, user_id: int, evaluated_at: datetime, freshness: Dict[str, Any]
    ) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
        """
        Adapter for Module 02 (Phishing Threat Detection).
        Flags detected threats without fetching raw external URLs.
        """
        signals = []
        conn = get_db()
        with conn.cursor() as cur:
            cur.execute("""
                SELECT id, scan_id, classification, severity, risk_score,
                       indicators, threat_category, sanitized_input, created_at
                FROM phishing_scans
                WHERE user_id = %s
                ORDER BY created_at DESC
                LIMIT 50;
            """, (user_id,))
            rows = cur.fetchall()

        coverage = {
            "status": "never_assessed",
            "record_count": len(rows),
            "actionable_count": 0,
            "last_activity_at": None,
            "coverage_notes": "No suspicious URLs or communications submitted for scanning."
        }

        if not rows:
            return signals, coverage

        last_dt = _parse_db_datetime(rows[0]["created_at"])
        coverage["last_activity_at"] = last_dt.isoformat() if last_dt else None

        all_older_than_90 = True
        for r in rows:
            score = float(r["risk_score"])
            r_dt = _parse_db_datetime(r["created_at"])
            fresh_class, deg_factor = self._evaluate_signal_freshness(r_dt, evaluated_at, freshness, "phishing_detection")

            if fresh_class != "expired":
                all_older_than_90 = False
            else:
                continue

            r_class = str(r["classification"]).lower()
            if score >= 40.0 or r_class in ("critical", "high", "medium", "phishing", "suspicious"):
                base_pts = (score / 100.0) * 25.0
                pts = round(base_pts * deg_factor, 2)
                severity = "critical" if score >= 75.0 else ("high" if score >= 50.0 else "medium")
                sig_status = "stale" if fresh_class == "decayed" else "actionable"

                sig = {
                    "signal_id": f"sig_phish_{uuid.uuid4().hex[:12]}",
                    "source_module": "phishing_detection",
                    "source_service": "phishing_detection_service",
                    "source_record_type": "phishing_scan",
                    "source_record_id": str(r["scan_id"]),
                    "signal_category": r.get("threat_category", "phishing_lure"),
                    "signal_name": f"Phishing Threat: {r['classification'].title()}",
                    "severity": severity,
                    "signal_status": sig_status,
                    "freshness_classification": fresh_class,
                    "degradation_factor": deg_factor,
                    "raw_score": score,
                    "measurement_type": "heuristic_phishing_rules",
                    "measurement_direction": "higher_is_risk",
                    "score_contribution": pts,
                    "is_synthetic": False,
                    "is_experimental": False,
                    "evidence_references": {
                        "scan_id": r["scan_id"],
                        "sanitized_target": r["sanitized_input"][:100] if r["sanitized_input"] else "sanitized",
                        "indicators": risk_repo._safe_json_loads(r["indicators"]) or []
                    },
                    "explanation": f"Phishing scan scored {score}/100. Threat category: {r.get('threat_category', 'general')}.",
                    "observed_at": r_dt.strftime("%Y-%m-%d %H:%M:%S") if r_dt else evaluated_at.strftime("%Y-%m-%d %H:%M:%S")
                }
                signals.append(sig)
                if sig_status == "actionable":
                    coverage["actionable_count"] += 1

        if all_older_than_90:
            coverage["status"] = "stale"
            coverage["coverage_notes"] = f"All {len(rows)} phishing scan submissions are older than 90 days."
        elif coverage["actionable_count"] > 0:
            coverage["status"] = "evaluated_actionable"
            coverage["coverage_notes"] = f"{len(rows)} phishing scans analyzed; {coverage['actionable_count']} active threat(s) detected."
        else:
            coverage["status"] = "evaluated_clean"
            coverage["coverage_notes"] = f"{len(rows)} phishing scan submissions evaluated clean."

        return signals, coverage

    def _collect_document_signals(
        self, user_id: int, evaluated_at: datetime, freshness: Dict[str, Any]
    ) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
        """
        Adapter for Module 03 (Document Verification).
        Safeguard: Low OCR score is extraction noise, NOT proof of forgery!
        Only flags tamper/alteration indicators or explicitly rejected/suspicious authenticity.
        """
        signals = []
        conn = get_db()
        with conn.cursor() as cur:
            cur.execute("""
                SELECT id, document_type, authenticity_status,
                       risk_level, confidence_score, ocr_quality_score,
                       tamper_artifact_score, alteration_indicators,
                       file_sha256, created_at
                FROM document_verifications
                WHERE user_id = %s
                ORDER BY created_at DESC
                LIMIT 50;
            """, (user_id,))
            rows = cur.fetchall()

        coverage = {
            "status": "never_assessed",
            "record_count": len(rows),
            "actionable_count": 0,
            "last_activity_at": None,
            "coverage_notes": "No identity or supporting documents verified."
        }

        if not rows:
            return signals, coverage

        last_dt = _parse_db_datetime(rows[0]["created_at"])
        coverage["last_activity_at"] = last_dt.isoformat() if last_dt else None

        all_older_than_90 = True
        has_inconclusive_only = True

        for r in rows:
            doc_dt = _parse_db_datetime(r["created_at"])
            fresh_class, deg_factor = self._evaluate_signal_freshness(doc_dt, evaluated_at, freshness, "document_verification")

            if fresh_class != "expired":
                all_older_than_90 = False
            else:
                continue

            ocr_score = float(r["ocr_quality_score"] or 0.0)
            tamper_score = float(r["tamper_artifact_score"] or 0.0)
            alt_inds = risk_repo._safe_json_loads(r["alteration_indicators"]) or []
            auth_status = str(r["authenticity_status"]).lower()
            risk_level = str(r["risk_level"]).lower()

            # SAFEGUARD: Poor OCR quality alone without tamper is extraction noise, NOT proof of forgery!
            if auth_status in ("suspicious", "altered", "rejected") or risk_level in ("high", "critical") or tamper_score >= 50.0:
                has_inconclusive_only = False
                base_pts = 25.0 if (risk_level == "critical" or tamper_score >= 70.0) else 15.0
                pts = round(base_pts * deg_factor, 2)
                sig_status = "stale" if fresh_class == "decayed" else "actionable"
                severity = "critical" if pts >= 20.0 else "high"

                sig = {
                    "signal_id": f"sig_doc_{uuid.uuid4().hex[:12]}",
                    "source_module": "document_verification",
                    "source_service": "document_verification_service",
                    "source_record_type": "document_verification",
                    "source_record_id": str(r["id"]),
                    "signal_category": "document_authenticity",
                    "signal_name": f"Document Integrity Concern: {r['document_type'].title()}",
                    "severity": severity,
                    "signal_status": sig_status,
                    "freshness_classification": fresh_class,
                    "degradation_factor": deg_factor,
                    "raw_score": tamper_score,
                    "measurement_type": "pixel_and_font_tamper_heuristics",
                    "measurement_direction": "higher_is_risk",
                    "score_contribution": pts,
                    "is_synthetic": False,
                    "is_experimental": False,
                    "evidence_references": {
                        "verification_id": r["id"],
                        "file_sha256": r["file_sha256"],
                        "authenticity_status": r["authenticity_status"],
                        "tamper_score": tamper_score
                    },
                    "explanation": f"Document flagged with {len(alt_inds)} alteration indicators. Tamper score: {tamper_score}.",
                    "observed_at": doc_dt.strftime("%Y-%m-%d %H:%M:%S") if doc_dt else evaluated_at.strftime("%Y-%m-%d %H:%M:%S")
                }
                signals.append(sig)
                if sig_status == "actionable":
                    coverage["actionable_count"] += 1
            elif ocr_score < 40.0 or auth_status == "inconclusive":
                # Inconclusive scan noise: informational, zero score penalty
                sig = {
                    "signal_id": f"sig_doc_ocr_{uuid.uuid4().hex[:12]}",
                    "source_module": "document_verification",
                    "source_service": "document_verification_service",
                    "source_record_type": "document_verification",
                    "source_record_id": str(r["id"]),
                    "signal_category": "scan_quality",
                    "signal_name": f"Low OCR Text Quality: {r['document_type'].title()}",
                    "severity": "informational",
                    "signal_status": "inconclusive",
                    "freshness_classification": fresh_class,
                    "degradation_factor": deg_factor,
                    "raw_score": ocr_score,
                    "measurement_type": "tesseract_confidence",
                    "measurement_direction": "higher_is_safe",
                    "score_contribution": 0.0,
                    "is_synthetic": False,
                    "is_experimental": False,
                    "evidence_references": {
                        "verification_id": r["id"],
                        "ocr_quality_score": ocr_score
                    },
                    "explanation": "Document text extraction had low OCR confidence due to scan glare or resolution; not classified as fraudulent.",
                    "observed_at": doc_dt.strftime("%Y-%m-%d %H:%M:%S") if doc_dt else evaluated_at.strftime("%Y-%m-%d %H:%M:%S")
                }
                signals.append(sig)
            else:
                has_inconclusive_only = False

        if all_older_than_90:
            coverage["status"] = "stale"
            coverage["coverage_notes"] = f"All {len(rows)} document verifications are older than 90 days."
        elif coverage["actionable_count"] > 0:
            coverage["status"] = "evaluated_actionable"
            coverage["coverage_notes"] = f"{len(rows)} document verifications evaluated; {coverage['actionable_count']} authenticity issue(s) detected."
        elif has_inconclusive_only and len(rows) > 0 and all(r.get("authenticity_status") == "inconclusive" or float(r.get("ocr_quality_score") or 0.0) < 40.0 for r in rows):
            coverage["status"] = "inconclusive"
            coverage["coverage_notes"] = "Document verifications inconclusive due to low OCR scan legibility or image glare."
        else:
            coverage["status"] = "evaluated_clean"
            coverage["coverage_notes"] = f"{len(rows)} document verifications evaluated clean with verified authenticity."

        return signals, coverage

    def _collect_face_signals(
        self, user_id: int, evaluated_at: datetime, freshness: Dict[str, Any]
    ) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
        """
        Adapter for Module 04 (Biometric Face Verification).
        SAFEGUARDS:
        1. Cosine similarity direction: Higher similarity = lower risk (higher_is_safe).
        2. Cosine similarity is not a probability.
        3. Inconclusive image quality (blur, no face detected) does NOT penalize risk score!
        """
        signals = []
        conn = get_db()
        with conn.cursor() as cur:
            cur.execute("""
                SELECT id, document_verification_id, verdict, decision_outcome,
                       similarity_score, quality_assessment, threshold_used,
                       liveness_status, created_at
                FROM face_verifications
                WHERE user_id = %s AND deleted_at IS NULL
                ORDER BY created_at DESC
                LIMIT 50;
            """, (user_id,))
            rows = cur.fetchall()

        coverage = {
            "status": "never_assessed",
            "record_count": len(rows),
            "actionable_count": 0,
            "last_activity_at": None,
            "coverage_notes": "No biometric face comparisons conducted."
        }

        if not rows:
            return signals, coverage

        last_dt = _parse_db_datetime(rows[0]["created_at"])
        coverage["last_activity_at"] = last_dt.isoformat() if last_dt else None

        all_older_than_90 = True
        has_inconclusive_only = True

        for r in rows:
            f_dt = _parse_db_datetime(r["created_at"])
            fresh_class, deg_factor = self._evaluate_signal_freshness(f_dt, evaluated_at, freshness, "face_verification")

            if fresh_class != "expired":
                all_older_than_90 = False
            else:
                continue

            decision = str(r["decision_outcome"] or r["verdict"] or "").lower()
            sim = float(r["similarity_score"] or 0.0)
            thresh = float(r["threshold_used"] or 0.36)

            if decision in ("no_match", "mismatch") or (sim < thresh and decision != "inconclusive"):
                has_inconclusive_only = False
                base_pts = 18.0
                pts = round(base_pts * deg_factor, 2)
                sig_status = "stale" if fresh_class == "decayed" else "actionable"

                sig = {
                    "signal_id": f"sig_face_mm_{uuid.uuid4().hex[:12]}",
                    "source_module": "face_verification",
                    "source_service": "face_verification_service",
                    "source_record_type": "face_verification",
                    "source_record_id": str(r["id"]),
                    "signal_category": "biometric_mismatch",
                    "signal_name": "Biometric Face Comparison Mismatch",
                    "severity": "high",
                    "signal_status": sig_status,
                    "freshness_classification": fresh_class,
                    "degradation_factor": deg_factor,
                    "raw_score": sim,
                    "measurement_type": "sface_cosine_distance",
                    "measurement_direction": "higher_is_safe",  # Higher similarity is safer!
                    "score_contribution": pts,
                    "is_synthetic": False,
                    "is_experimental": False,
                    "evidence_references": {
                        "face_verification_id": r["id"],
                        "document_verification_id": r.get("document_verification_id"),
                        "similarity_score": sim,
                        "threshold_used": thresh
                    },
                    "explanation": f"Cosine similarity {sim:.3f} was below verification threshold {thresh:.2f}.",
                    "observed_at": f_dt.strftime("%Y-%m-%d %H:%M:%S") if f_dt else evaluated_at.strftime("%Y-%m-%d %H:%M:%S")
                }
                signals.append(sig)
                if sig_status == "actionable":
                    coverage["actionable_count"] += 1
            elif decision == "inconclusive":
                sig = {
                    "signal_id": f"sig_face_inc_{uuid.uuid4().hex[:12]}",
                    "source_module": "face_verification",
                    "source_service": "face_verification_service",
                    "source_record_type": "face_verification",
                    "source_record_id": str(r["id"]),
                    "signal_category": "biometric_quality",
                    "signal_name": "Inconclusive Biometric Comparison",
                    "severity": "informational",
                    "signal_status": "inconclusive",
                    "freshness_classification": fresh_class,
                    "degradation_factor": deg_factor,
                    "raw_score": sim,
                    "measurement_type": "sface_cosine_distance",
                    "measurement_direction": "higher_is_safe",
                    "score_contribution": 0.0,
                    "is_synthetic": False,
                    "is_experimental": False,
                    "evidence_references": {
                        "face_verification_id": r["id"],
                        "document_verification_id": r.get("document_verification_id"),
                        "quality_assessment": risk_repo._safe_json_loads(r["quality_assessment"]) or {}
                    },
                    "explanation": "Image quality or pose angle was insufficient for unambiguous biometric match; no fraud penalty applied.",
                    "observed_at": f_dt.strftime("%Y-%m-%d %H:%M:%S") if f_dt else evaluated_at.strftime("%Y-%m-%d %H:%M:%S")
                }
                signals.append(sig)
            else:
                has_inconclusive_only = False

        if all_older_than_90:
            coverage["status"] = "stale"
            coverage["coverage_notes"] = f"All {len(rows)} facial biometric comparisons are older than 90 days."
        elif coverage["actionable_count"] > 0:
            coverage["status"] = "evaluated_actionable"
            coverage["coverage_notes"] = f"{len(rows)} face comparisons evaluated; {coverage['actionable_count']} mismatch(es) detected."
        elif has_inconclusive_only and len(rows) > 0 and all(str(r.get("decision_outcome") or r.get("verdict") or "").lower() == "inconclusive" for r in rows):
            coverage["status"] = "inconclusive"
            coverage["coverage_notes"] = "Facial comparisons inconclusive due to low image quality or head pose."
        else:
            coverage["status"] = "evaluated_clean"
            coverage["coverage_notes"] = f"{len(rows)} facial biometric comparisons evaluated clean."

        return signals, coverage

    def _collect_deepfake_signals(
        self, user_id: int, evaluated_at: datetime, freshness: Dict[str, Any]
    ) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
        """
        Adapter for Module 03b (Experimental Deepfake Screening).
        SAFEGUARDS:
        1. Explicitly marked as experimental screening (is_experimental=True).
        2. Softmax output is not a calibrated probability.
        3. EXIF/ELA alone do not prove manipulation.
        """
        signals = []
        conn = get_db()
        with conn.cursor() as cur:
            cur.execute("""
                SELECT id, analysis_id, file_sha256, model_name, model_version,
                       risk_classification, model_score, confidence_score,
                       findings, created_at
                FROM deepfake_analyses
                WHERE user_id = %s AND deleted_at IS NULL
                ORDER BY created_at DESC
                LIMIT 50;
            """, (user_id,))
            rows = cur.fetchall()

        coverage = {
            "status": "never_assessed",
            "record_count": len(rows),
            "actionable_count": 0,
            "last_activity_at": None,
            "coverage_notes": "No media inspected by experimental deepfake detector."
        }

        if not rows:
            return signals, coverage

        last_dt = _parse_db_datetime(rows[0]["created_at"])
        coverage["last_activity_at"] = last_dt.isoformat() if last_dt else None

        all_older_than_90 = True
        for r in rows:
            df_dt = _parse_db_datetime(r["created_at"])
            fresh_class, deg_factor = self._evaluate_signal_freshness(df_dt, evaluated_at, freshness, "deepfake_detection")

            if fresh_class != "expired":
                all_older_than_90 = False
            else:
                continue

            r_class = str(r["risk_classification"]).lower()
            model_score = float(r["model_score"] or 0.0)

            if r_class == "high_suspicion" or model_score >= 0.75:
                base_pts = 16.0
                pts = round(base_pts * deg_factor, 2)
                sig_status = "stale" if fresh_class == "decayed" else "actionable"

                sig = {
                    "signal_id": f"sig_df_{uuid.uuid4().hex[:12]}",
                    "source_module": "deepfake_detection",
                    "source_service": "deepfake_detector_service",
                    "source_record_type": "deepfake_analysis",
                    "source_record_id": str(r["analysis_id"]),
                    "signal_category": "synthetic_media_screening",
                    "signal_name": "Synthetic Media Artifacts Detected (Experimental)",
                    "severity": "high",
                    "signal_status": sig_status,
                    "freshness_classification": fresh_class,
                    "degradation_factor": deg_factor,
                    "raw_score": model_score,
                    "measurement_type": "vit_patch16_softmax_screening",
                    "measurement_direction": "higher_is_risk",
                    "score_contribution": pts,
                    "is_synthetic": False,
                    "is_experimental": True,  # CLEARLY EXPERIMENTAL
                    "evidence_references": {
                        "analysis_id": r["analysis_id"],
                        "file_sha256": r["file_sha256"],
                        "model_name": r["model_name"]
                    },
                    "explanation": f"Experimental ViT classifier screening score: {model_score:.4f}. Note: Classifier output is an experimental screening aid, not calibrated proof.",
                    "observed_at": df_dt.strftime("%Y-%m-%d %H:%M:%S") if df_dt else evaluated_at.strftime("%Y-%m-%d %H:%M:%S")
                }
                signals.append(sig)
                if sig_status == "actionable":
                    coverage["actionable_count"] += 1

        if all_older_than_90:
            coverage["status"] = "stale"
            coverage["coverage_notes"] = f"All {len(rows)} deepfake analyses are older than 90 days."
        elif coverage["actionable_count"] > 0:
            coverage["status"] = "evaluated_actionable"
            coverage["coverage_notes"] = f"{len(rows)} media items screened; {coverage['actionable_count']} synthetic media artifact(s) flagged."
        else:
            coverage["status"] = "evaluated_clean"
            coverage["coverage_notes"] = f"{len(rows)} media items screened clean with experimental ViT deepfake detector."

        return signals, coverage

    def _collect_privacy_signals(
        self, user_id: int, evaluated_at: datetime, freshness: Dict[str, Any]
    ) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
        """
        Adapter for Module 08 (Personal Privacy Protection Centre).
        SAFEGUARDS:
        1. Unfulfilled requests or advance DPDP rights preparation (scheduled May 2027)
           are NOT treated as fraud or active statutory violations!
        2. Focuses on overall digital footprint exposure and unverified brokers.
        """
        signals = []
        conn = get_db()
        with conn.cursor() as cur:
            cur.execute("""
                SELECT id, assessment_id, privacy_score, risk_tier, findings, created_at
                FROM privacy_assessments
                WHERE user_id = %s AND deleted_at IS NULL
                ORDER BY created_at DESC
                LIMIT 1;
            """, (user_id,))
            assess_row = cur.fetchone()

            cur.execute("""
                SELECT COUNT(*) as req_cnt, MAX(created_at) as last_req_at
                FROM privacy_rights_requests
                WHERE user_id = %s AND deleted_at IS NULL;
            """, (user_id,))
            rights_stat = cur.fetchone()

            cur.execute("""
                SELECT COUNT(*) as consent_cnt
                FROM privacy_consents
                WHERE user_id = %s AND status = 'granted' AND deleted_at IS NULL;
            """, (user_id,))
            consent_stat = cur.fetchone()

        req_cnt = rights_stat["req_cnt"] if rights_stat else 0
        consent_cnt = consent_stat["consent_cnt"] if consent_stat else 0
        total_records = (1 if assess_row else 0) + req_cnt + consent_cnt

        coverage = {
            "status": "never_assessed",
            "record_count": total_records,
            "actionable_count": 0,
            "last_activity_at": None,
            "coverage_notes": "No privacy profile or assessment found."
        }

        if total_records == 0:
            return signals, coverage

        last_dt = None
        is_stale_assessment = False

        if assess_row:
            a_dt = _parse_db_datetime(assess_row["created_at"])
            last_dt = a_dt
            exp_score = float(assess_row["privacy_score"])
            tier = str(assess_row["risk_tier"]).lower()
            fresh_class, deg_factor = self._evaluate_signal_freshness(a_dt, evaluated_at, freshness, "privacy_protection")

            if fresh_class in ("expired", "decayed"):
                is_stale_assessment = True

            if (exp_score >= 50.0 or tier in ("high", "critical")) and fresh_class != "expired":
                base_pts = 12.0
                pts = round(base_pts * deg_factor, 2)
                sig_status = "stale" if fresh_class == "decayed" else "actionable"

                sig = {
                    "signal_id": f"sig_priv_exp_{uuid.uuid4().hex[:12]}",
                    "source_module": "privacy_protection",
                    "source_service": "privacy_service",
                    "source_record_type": "privacy_assessment",
                    "source_record_id": str(assess_row["id"]),
                    "signal_category": "digital_footprint_exposure",
                    "signal_name": "High Public Digital Footprint Exposure",
                    "severity": "medium",
                    "signal_status": sig_status,
                    "freshness_classification": fresh_class,
                    "degradation_factor": deg_factor,
                    "raw_score": exp_score,
                    "measurement_type": "privacy_index",
                    "measurement_direction": "higher_is_risk",
                    "score_contribution": pts,
                    "is_synthetic": False,
                    "is_experimental": False,
                    "evidence_references": {
                        "assessment_id": assess_row["id"],
                        "exposure_score": exp_score,
                        "risk_tier": tier
                    },
                    "explanation": f"Public digital footprint exposure score {exp_score}/100. PII index suggests elevated visibility to data brokers.",
                    "observed_at": a_dt.strftime("%Y-%m-%d %H:%M:%S") if a_dt else evaluated_at.strftime("%Y-%m-%d %H:%M:%S")
                }
                signals.append(sig)
                if sig_status == "actionable":
                    coverage["actionable_count"] += 1

        if last_dt:
            coverage["last_activity_at"] = last_dt.isoformat()

        if is_stale_assessment:
            coverage["status"] = "stale"
            coverage["coverage_notes"] = "Privacy assessment is older than 90 days."
        elif coverage["actionable_count"] > 0:
            coverage["status"] = "evaluated_actionable"
            coverage["coverage_notes"] = "High public digital footprint exposure detected."
        else:
            coverage["status"] = "evaluated_clean"
            coverage["coverage_notes"] = f"Privacy profile assessed. {consent_cnt} active consents recorded."

        return signals, coverage

    # -------------------------------------------------------------------------
    # 3. Cross-Module Explainable Correlations (Causal vs Temporal Linkage)
    # -------------------------------------------------------------------------

    def _evaluate_correlations(
        self,
        user_id: int,
        signals: List[Dict[str, Any]],
        correlation_rules: List[Dict[str, Any]],
        evaluated_at: datetime
    ) -> List[Dict[str, Any]]:
        """
        Evaluates defined cross-domain rules against actionable signals.
        Enforces:
        1. Temporal window validation.
        2. Direct evidence linkage (directly_linked_association vs temporal_association).
        3. Accurate confidence classification:
           - confirmed: Direct cryptographic/database ID linkage.
           - high: Direct attribute match (matching email, identifier, device fingerprint).
           - circumstantial: Temporal proximity only (unlinked records).
        4. Boost calibration:
           - Directly linked association gets full boost.
           - Temporal association receives reduced boost (~35-40%).
        5. Detailed explanation and contributing event IDs.
        """
        fired_correlations = []
        actionable_signals = [s for s in signals if s["signal_status"] == "actionable" and not s.get("is_synthetic")]

        conn = get_db()
        user_email = ""
        sec_events = []
        user_monitored_assets = []
        with conn.cursor() as cur:
            cur.execute("SELECT email FROM users WHERE id = %s;", (user_id,))
            u_row = cur.fetchone()
            if u_row and u_row.get("email"):
                user_email = u_row["email"].lower()

            cur.execute("""
                SELECT id, attempted_email, ip_address, device_fingerprint_hash
                FROM account_security_events
                WHERE user_id = %s
                ORDER BY created_at DESC
                LIMIT 20;
            """, (user_id,))
            sec_events = cur.fetchall()

            cur.execute("""
                SELECT asset_value, asset_type
                FROM monitored_identities
                WHERE user_id = %s;
            """, (user_id,))
            user_monitored_assets = cur.fetchall()

        for rule in correlation_rules:
            rule_id = rule.get("rule_id") or rule.get("id")
            required_modules = rule.get("modules") or rule.get("required_modules", [])
            window_hours = rule.get("window_hours", 48)

            mod_signals = {}
            for req_mod in required_modules:
                matching = [s for s in actionable_signals if s["source_module"] == req_mod]
                if matching:
                    mod_signals[req_mod] = matching

            if len(mod_signals) == len(required_modules) and len(required_modules) > 1:
                obs_dts = []
                contributing_ids = []
                evidence_refs = {}

                for m, sig_list in mod_signals.items():
                    sig = sig_list[0]
                    contributing_ids.append(sig["signal_id"])
                    evidence_refs[m] = sig.get("evidence_references", {})
                    dt = _parse_db_datetime(sig["observed_at"])
                    if dt:
                        obs_dts.append(dt)

                if obs_dts:
                    time_diff = (max(obs_dts) - min(obs_dts)).total_seconds() / 3600.0
                    if time_diff <= window_hours:
                        base_boost = float(rule.get("risk_boost", 15.0))
                        contributing_event_ids = []

                        # Rule 1: CR-DOC-FACE (Document Alteration + Face Mismatch)
                        if rule_id == "CR-DOC-FACE":
                            doc_sig = mod_signals["document_verification"][0]
                            face_sig = mod_signals["face_verification"][0]
                            doc_id = doc_sig["evidence_references"].get("verification_id")
                            face_doc_id = face_sig["evidence_references"].get("document_verification_id")
                            contributing_event_ids = [str(doc_id), str(face_sig["source_record_id"])]

                            is_linked = (face_doc_id is not None and doc_id is not None and str(face_doc_id) == str(doc_id))
                            if is_linked:
                                rel_type = "directly_linked_association"
                                conf_cat = "confirmed"
                                boost = base_boost
                                rel_ev = f"Face verification directly references document verification ID #{doc_id}."
                                exp_text = f"Direct biometric mismatch against altered document #{doc_id} in the same verification session."
                            else:
                                rel_type = "temporal_association"
                                conf_cat = "circumstantial"
                                boost = round(base_boost * 0.35, 1)
                                rel_ev = "Temporal proximity only. Face verification is unlinked to document verification record."
                                exp_text = "Document alteration and biometric mismatch occurred within time window, but belong to distinct, unlinked verification sessions."

                        # Rule 2: CR-PHISH-ATO (Phishing Threat + Account Security Anomaly)
                        elif rule_id == "CR-PHISH-ATO":
                            phish_sig = mod_signals["phishing_detection"][0]
                            sec_sig = mod_signals["account_security"][0]
                            contributing_event_ids = [str(phish_sig["source_record_id"]), str(sec_sig["source_record_id"])]
                            
                            target_str = str(phish_sig["evidence_references"].get("sanitized_target", "")).lower()
                            inds_str = str(phish_sig["evidence_references"].get("indicators", "")).lower()
                            
                            is_linked = False
                            matched_ident = None
                            if user_email and (user_email in target_str or user_email in inds_str):
                                is_linked = True
                                matched_ident = user_email
                            if not is_linked:
                                for evt in sec_events:
                                    att = (evt.get("attempted_email") or "").lower()
                                    if att and (att in target_str or att in inds_str):
                                        is_linked = True
                                        matched_ident = att
                                        break

                            if is_linked:
                                rel_type = "directly_linked_association"
                                conf_cat = "high"
                                boost = base_boost
                                rel_ev = f"Phishing target input contains matching account identifier '{matched_ident}'."
                                exp_text = f"Phishing lure targeted account credential '{matched_ident}' preceding suspicious authentication attempts."
                            else:
                                rel_type = "temporal_association"
                                conf_cat = "circumstantial"
                                boost = round(base_boost * 0.40, 1)
                                rel_ev = "Phishing submission and account security anomaly occurred within 48h, but lack matching account identifier linkage."
                                exp_text = "Phishing threat detected near account security event, but target communication does not reference user's account credentials."

                        # Rule 3: CR-BREACH-ATO (Credential Breach + Failed Login Burst)
                        elif rule_id == "CR-BREACH-ATO":
                            id_sig = mod_signals["identity_exposure"][0]
                            sec_sig = mod_signals["account_security"][0]
                            contributing_event_ids = [str(id_sig["source_record_id"]), str(sec_sig["source_record_id"])]

                            breached_asset = (id_sig["evidence_references"].get("asset_value") or "").lower()
                            is_linked = False
                            if breached_asset and user_email and breached_asset == user_email:
                                is_linked = True
                            if not is_linked and breached_asset:
                                for evt in sec_events:
                                    att = (evt.get("attempted_email") or "").lower()
                                    if att and att == breached_asset:
                                        is_linked = True
                                        break

                            if is_linked:
                                rel_type = "directly_linked_association"
                                conf_cat = "confirmed"
                                boost = base_boost
                                rel_ev = f"Breached asset '{breached_asset}' matches active account login identifier."
                                exp_text = f"Exposed credentials for '{breached_asset}' directly match failed login or credential stuffing attempts."
                            else:
                                rel_type = "temporal_association"
                                conf_cat = "circumstantial"
                                boost = round(base_boost * 0.40, 1)
                                rel_ev = "Breached identity differs from account login identifier; temporal proximity only."
                                exp_text = "Credential breach and account anomalies occurred in the same timeframe, but involve different email/account identities."

                        # Rule 4: CR-PAY-ATO (Account Anomaly + Suspicious Payment)
                        elif rule_id == "CR-PAY-ATO":
                            pay_sig = mod_signals["payment_fraud"][0]
                            sec_sig = mod_signals["account_security"][0]
                            contributing_event_ids = [str(pay_sig["source_record_id"]), str(sec_sig["source_record_id"])]

                            pay_dev = (pay_sig["evidence_references"].get("device_reference") or "").strip()
                            is_linked = False
                            if pay_dev:
                                for evt in sec_events:
                                    if evt.get("device_fingerprint_hash") and evt["device_fingerprint_hash"] == pay_dev:
                                        is_linked = True
                                        break

                            if is_linked:
                                rel_type = "directly_linked_association"
                                conf_cat = "high"
                                boost = base_boost
                                rel_ev = f"Matching device fingerprint between payment transaction and account security event."
                                exp_text = "Suspicious transaction and suspicious account access originated from the exact same device/browser profile."
                            else:
                                rel_type = "temporal_association"
                                conf_cat = "circumstantial"
                                boost = round(base_boost * 0.40, 1)
                                rel_ev = "Payment fraud alert and account security event occurred within window, but originated from different devices or channels."
                                exp_text = "Suspicious transaction and account security event occurred concurrently without device or session linkage."

                        # Rule 5: CR-MULTI-IDENTITY (Active Impersonation + High Digital Footprint)
                        elif rule_id == "CR-MULTI-IDENTITY":
                            id_sig = mod_signals["identity_exposure"][0]
                            priv_sig = mod_signals["privacy_protection"][0]
                            contributing_event_ids = [str(id_sig["source_record_id"]), str(priv_sig["source_record_id"])]

                            imp_handle = str(id_sig["evidence_references"].get("impersonator_handle_url") or "").lower()
                            imp_plat = str(id_sig["evidence_references"].get("target_platform") or "").lower()

                            is_linked = False
                            matched_val = None
                            for a in user_monitored_assets:
                                val = (a.get("asset_value") or "").lower()
                                local_part = val.split("@")[0] if "@" in val else val
                                if val and (val in imp_handle or val in imp_plat or (len(local_part) >= 3 and local_part in imp_handle)):
                                    is_linked = True
                                    matched_val = val
                                    break

                            if is_linked:
                                rel_type = "directly_linked_association"
                                conf_cat = "high"
                                boost = base_boost
                                rel_ev = f"Active impersonator operates on monitored identity handle/asset '{matched_val}'."
                                exp_text = "Public digital footprint exposure directly correlates with active identity impersonation campaign."
                            else:
                                rel_type = "temporal_association"
                                conf_cat = "circumstantial"
                                boost = round(base_boost * 0.40, 1)
                                rel_ev = "Impersonation report and privacy footprint exposure coexist without verified asset link."
                                exp_text = "Impersonation incident reported concurrently with public exposure, but target handles lack direct match."

                        else:
                            # Generic correlation fallback
                            rel_type = "temporal_association"
                            conf_cat = "circumstantial"
                            boost = base_boost
                            rel_ev = f"Correlated activity across {', '.join(required_modules)} within {window_hours} hours."
                            exp_text = rule.get("explanation", f"Cross-module correlation between {', '.join(required_modules)}.")

                        evidence_refs["metadata"] = {
                            "relationship_type": rel_type,
                            "relationship_confidence_category": conf_cat,
                            "relationship_evidence": rel_ev,
                            "correlation_explanation": exp_text,
                            "contributing_event_ids": contributing_event_ids
                        }

                        fired_correlations.append({
                            "correlation_id": f"corr_{uuid.uuid4().hex[:12]}",
                            "correlation_rule_id": rule_id,
                            "rule_title": rule.get("name", rule_id),
                            "severity": rule.get("severity", "high"),
                            "risk_boost": float(boost),
                            "relationship_type": rel_type,
                            "relationship_confidence_category": conf_cat,
                            "relationship_evidence": rel_ev,
                            "correlation_explanation": exp_text,
                            "contributing_modules": required_modules,
                            "contributing_signal_ids": contributing_ids,
                            "contributing_event_ids": contributing_event_ids,
                            "evidence_references": evidence_refs,
                            "explanation": exp_text
                        })

        return fired_correlations

    # -------------------------------------------------------------------------
    # 4. Multi-State Synthesis & Scoring
    # -------------------------------------------------------------------------

    def _synthesize_assessment(
        self,
        user_id: int,
        signals: List[Dict[str, Any]],
        correlations: List[Dict[str, Any]],
        coverage_map: Dict[str, Dict[str, Any]],
        policy: Dict[str, Any],
        evaluated_at: datetime
    ) -> Dict[str, Any]:
        """
        Produces three-state evaluation with strict genuine coverage semantics:
        1. 'insufficient_data': Fewer than 2 genuine evaluated modules and no active critical threat; returns risk_score = None.
        2. 'partial': 2–4 evaluated modules; score computed with explicit 'provisional' status and narrative disclaimer.
        3. 'evaluated': 5+ evaluated modules; comprehensive score across security posture.
        """
        weights = policy.get("domain_weights", {})
        
        # Genuine evaluated coverage: ONLY evaluated_actionable and evaluated_clean within 90 days count
        genuine_evaluated = [
            m for m, c in coverage_map.items()
            if c.get("status") in ("evaluated_actionable", "evaluated_clean")
        ]
        
        actionable_signals = [s for s in signals if s["signal_status"] == "actionable" and not s.get("is_synthetic")]
        has_non_experimental_critical = any(
            s["severity"] == "critical" and not s.get("is_experimental")
            for s in actionable_signals
        )

        domain_breakdown = {}
        weighted_score_sum = 0.0
        active_weight_sum = 0.0

        for domain, weight in weights.items():
            domain_sigs = [s for s in signals if s["source_module"] == domain and s["signal_status"] in ("actionable", "stale") and not s.get("is_synthetic")]
            dom_coverage = coverage_map.get(domain, {"status": "never_assessed"})
            
            if domain_sigs:
                dom_pts = sum(s["score_contribution"] for s in domain_sigs)
                dom_score = min(100.0, dom_pts)
            else:
                dom_score = 0.0

            domain_breakdown[domain] = {
                "weight": weight,
                "domain_score": round(dom_score, 2),
                "status": dom_coverage["status"],
                "actionable_signals": len(domain_sigs)
            }

            if dom_coverage["status"] in ("evaluated_actionable", "evaluated_clean"):
                weighted_score_sum += dom_score * weight
                active_weight_sum += weight

        total_correlation_boost = sum(c.get("risk_boost", 0.0) for c in correlations)
        
        # Decide Three-State Status:
        if len(genuine_evaluated) < 2 and not has_non_experimental_critical:
            status = "insufficient_data"
            final_score = None
            risk_tier = "insufficient_data"
            is_provisional = False
            score_label = "Insufficient Data"
            summary_narrative = (
                "Insufficient security telemetry available. IDGuard has not observed enough genuine activity "
                "across identity, authentication, or transaction domains to calculate a dependable screening score. "
                "Please verify documents, monitor identities, or perform account activity to establish a baseline."
            )
        elif len(genuine_evaluated) < 5:
            # Partial coverage: score is explicitly marked as Provisional
            status = "partial"
            is_provisional = True
            score_label = "Provisional Unified Identity Security Screening Score"
            normalized_base = (weighted_score_sum / active_weight_sum) if active_weight_sum > 0 else 0.0
            final_score = round(min(100.0, normalized_base + total_correlation_boost), 2)
            risk_tier = self._determine_tier(final_score)
            summary_narrative = (
                f"[Provisional — Incomplete Coverage] Partial Security Assessment across {len(genuine_evaluated)} active modules. "
                f"Provisional screening score is {final_score}/100 ({risk_tier.title()} Risk), including {total_correlation_boost:.0f} pts from cross-domain correlations. "
                "Score is provisional due to unconfigured modules and should not be treated as a comprehensive assessment."
            )
        else:
            # Comprehensive evaluated status
            status = "evaluated"
            is_provisional = False
            score_label = "Unified Identity Security Screening Score"
            normalized_base = (weighted_score_sum / active_weight_sum) if active_weight_sum > 0 else 0.0
            final_score = round(min(100.0, normalized_base + total_correlation_boost), 2)
            risk_tier = self._determine_tier(final_score)
            summary_narrative = (
                f"Comprehensive security posture evaluated across {len(genuine_evaluated)} modules. "
                f"Unified Identity Security Screening Score is {final_score}/100 ({risk_tier.title()} Risk). "
                f"{len(correlations)} cross-module threat correlation(s) and {len(actionable_signals)} active signal(s) analyzed."
            )

        key_findings = []
        for s in sorted(actionable_signals, key=lambda x: x["score_contribution"], reverse=True)[:5]:
            key_findings.append({
                "module": s["source_module"],
                "title": s["signal_name"],
                "severity": s["severity"],
                "points": s["score_contribution"],
                "explanation": s["explanation"]
            })

        recommendations = self._generate_recommendations(signals, correlations, status, risk_tier)

        return {
            "status": status,
            "is_provisional": is_provisional,
            "score_label": score_label,
            "risk_score": final_score,
            "risk_tier": risk_tier,
            "coverage_summary": coverage_map,
            "domain_breakdown": domain_breakdown,
            "key_findings": key_findings,
            "correlations": correlations,
            "recommendations": recommendations,
            "summary_narrative": summary_narrative,
            "total_active_threats": len(actionable_signals) + len(correlations),
            "evaluated_at": evaluated_at.isoformat()
        }

    def _determine_tier(self, score: float) -> str:
        """Determines four-level standard risk tier."""
        if score >= 80.0:
            return "critical"
        if score >= 60.0:
            return "high"
        if score >= 30.0:
            return "moderate"
        return "low"

    # -------------------------------------------------------------------------
    # 5. Prescriptive Security Recommendations
    # -------------------------------------------------------------------------

    def _generate_recommendations(
        self,
        signals: List[Dict[str, Any]],
        correlations: List[Dict[str, Any]],
        status: str,
        risk_tier: str
    ) -> List[Dict[str, Any]]:
        """
        Generates evidence-linked, actionable remediation steps.
        Never fabricates recommendations; each step points directly to observed indicators.
        """
        recs = []
        rec_id = 1

        if status == "insufficient_data":
            recs.append({
                "recommendation_id": f"rec_{rec_id}",
                "priority": "high",
                "title": "Establish Digital Identity Baseline",
                "action": "Add monitored email addresses, phone numbers, and verify an identity document to enable continuous risk monitoring.",
                "linked_module": "identity_exposure",
                "evidence": "Fewer than two security modules have activity records."
            })
            return recs

        # Correlated threat recommendations
        for c in correlations:
            recs.append({
                "recommendation_id": f"rec_{rec_id}",
                "priority": "critical" if c["severity"] == "critical" else "high",
                "title": f"Mitigate Correlated Threat: {c['rule_title']}",
                "action": f"Review correlated activity across {', '.join(c['contributing_modules'])}. Immediate review recommended.",
                "linked_module": c["contributing_modules"][0],
                "evidence": c["explanation"]
            })
            rec_id += 1

        actionable_signals = [s for s in signals if s["signal_status"] == "actionable" and not s.get("is_synthetic")]

        for s in sorted(actionable_signals, key=lambda x: x["score_contribution"], reverse=True)[:4]:
            mod = s["source_module"]
            if mod == "account_security":
                recs.append({
                    "recommendation_id": f"rec_{rec_id}",
                    "priority": "critical" if s["severity"] == "critical" else "high",
                    "title": "Secure Authentication and Active Sessions",
                    "action": "Revoke suspicious sessions from Account Security and update your password immediately.",
                    "linked_module": "account_security",
                    "evidence": s["explanation"]
                })
                rec_id += 1
            elif mod == "payment_fraud":
                recs.append({
                    "recommendation_id": f"rec_{rec_id}",
                    "priority": "high",
                    "title": "Verify Elevated Payment Activity",
                    "action": "Confirm transaction legitimacy with your issuing bank and check for unrecognized charges.",
                    "linked_module": "payment_fraud",
                    "evidence": s["explanation"]
                })
                rec_id += 1
            elif mod == "identity_exposure":
                recs.append({
                    "recommendation_id": f"rec_{rec_id}",
                    "priority": "high",
                    "title": "Remediate Exposed Credentials",
                    "action": "Rotate passwords on breached accounts and enable multi-factor authentication.",
                    "linked_module": "identity_exposure",
                    "evidence": s["explanation"]
                })
                rec_id += 1
            elif mod == "phishing_detection":
                recs.append({
                    "recommendation_id": f"rec_{rec_id}",
                    "priority": "medium",
                    "title": "Avoid Interacting with Flagged Links",
                    "action": "Do not enter credentials or download attachments from flagged communications.",
                    "linked_module": "phishing_detection",
                    "evidence": s["explanation"]
                })
                rec_id += 1

        if not recs:
            recs.append({
                "recommendation_id": f"rec_{rec_id}",
                "priority": "low",
                "title": "Maintain Good Security Hygiene",
                "action": "No immediate critical threats detected. Continue periodic monitoring of active sessions and breach alerts.",
                "linked_module": "account_security",
                "evidence": "Zero active high-risk indicators across all evaluated modules."
            })

        return recs

    # -------------------------------------------------------------------------
    # 6. Unified Threat Alerts Dispatch (Safeguards, Deduplication, Experimental Capping)
    # -------------------------------------------------------------------------

    def _dispatch_threat_alerts_if_needed(
        self,
        user_id: int,
        assessment_data: Dict[str, Any],
        correlations: List[Dict[str, Any]],
        signals: List[Dict[str, Any]]
    ):
        """
        Emits unified threat alerts when overall score or correlation triggers critical risk.
        CRITICAL SAFEGUARDS:
        1. Never emits alerts for synthetic data.
        2. Strict deduplication via deterministic incident references (no duplicate alerts for identical state).
        3. Experimental signals alone CANNOT trigger Critical unified alerts (capped at High).
        4. Partial coverage states are explicitly disclosed in alert narratives.
        5. Does not lock accounts or take destructive actions.
        """
        score = assessment_data.get("risk_score")
        tier = assessment_data.get("risk_tier")
        status = assessment_data.get("status")
        is_provisional = assessment_data.get("is_provisional", False)

        actionable_signals = [s for s in signals if s["signal_status"] == "actionable" and not s.get("is_synthetic")]
        has_non_experimental_actionable = any(not s.get("is_experimental") for s in actionable_signals)
        is_experimental_only = (len(actionable_signals) > 0 and not has_non_experimental_actionable)

        # 1. Critical/High correlations
        for c in correlations:
            if c.get("severity") in ("critical", "high"):
                incident_ref = f"ura_corr_{c['correlation_rule_id']}_{user_id}"
                c_sev = c.get("severity")
                if is_experimental_only and c_sev == "critical":
                    c_sev = "high"

                prefix = "[Provisional — Incomplete Coverage] " if is_provisional else ""
                risk_repo.create_unified_threat_alert(
                    user_id=user_id,
                    title=f"{prefix}Threat Chain: {c['rule_title']}",
                    summary=c["explanation"],
                    severity=_map_alert_severity(c_sev, is_experimental_only),
                    incident_reference=incident_ref,
                    recommended_action="Review linked evidence and secure affected accounts immediately."
                )

        # 2. Overall Critical/High Unified Posture
        if score is not None and score >= 60.0 and tier in ("critical", "high"):
            # Enforce experimental capping: experimental signals alone CANNOT trigger Critical alert
            alert_sev = tier
            if is_experimental_only and alert_sev == "critical":
                alert_sev = "high"

            incident_ref = f"ura_posture_{alert_sev}_{user_id}"
            prefix = "[Provisional — Incomplete Coverage] " if is_provisional else ""
            risk_repo.create_unified_threat_alert(
                user_id=user_id,
                title=f"{prefix}Elevated Identity Security Screening Score ({score:.0f}/100)",
                summary=assessment_data["summary_narrative"],
                severity=_map_alert_severity(alert_sev, is_experimental_only),
                incident_reference=incident_ref,
                recommended_action="Inspect the Unified Risk Assessment breakdown to review contributing factors."
            )

    # -------------------------------------------------------------------------
    # 7. Module Coverage Inspection
    # -------------------------------------------------------------------------

    def get_module_coverage(self, user_id: int) -> Dict[str, Any]:
        """Provides an on-demand breakdown of all 8 module telemetry states."""
        evaluated_at = datetime.now(timezone.utc)
        policy = risk_repo.get_active_risk_policy()
        freshness = policy.get("freshness_policy", {})

        _, sec_cov = self._collect_account_security_signals(user_id, evaluated_at, freshness)
        _, pay_cov = self._collect_payment_fraud_signals(user_id, evaluated_at, freshness)
        _, id_cov = self._collect_identity_exposure_signals(user_id, evaluated_at, freshness)
        _, phish_cov = self._collect_phishing_signals(user_id, evaluated_at, freshness)
        _, doc_cov = self._collect_document_signals(user_id, evaluated_at, freshness)
        _, face_cov = self._collect_face_signals(user_id, evaluated_at, freshness)
        _, df_cov = self._collect_deepfake_signals(user_id, evaluated_at, freshness)
        _, priv_cov = self._collect_privacy_signals(user_id, evaluated_at, freshness)

        return {
            "account_security": sec_cov,
            "payment_fraud": pay_cov,
            "identity_exposure": id_cov,
            "phishing_detection": phish_cov,
            "document_verification": doc_cov,
            "face_verification": face_cov,
            "deepfake_detection": df_cov,
            "privacy_protection": priv_cov
        }

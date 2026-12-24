"""
Alert Service - Module 10 (Unified Threat Alert Centre)
Business logic for cross-module alert aggregation, normalization, triage transitions, and deduplication.
"""
from typing import Dict, Any, List, Optional, Tuple
from datetime import datetime, timezone
import uuid
from app.db import get_db
from app.services.alert_repository import (
    create_or_update_alert,
    get_alert_by_id,
    list_user_alerts,
    transition_alert_status,
    get_alert_status_history,
    map_domain_severity
)


class AlertService:
    """Core service for Unified Threat Alert triage and lifecycle management."""

    def get_alert(self, alert_id_or_pk: Any, user_id: int) -> Optional[Dict[str, Any]]:
        """Retrieves a single alert and its transition history."""
        alert = get_alert_by_id(alert_id_or_pk, user_id)
        if not alert:
            return None
        history = get_alert_status_history(alert["id"], user_id)
        alert["status_history"] = history
        return alert

    def list_alerts(
        self,
        user_id: int,
        severity: Optional[str] = None,
        module_source: Optional[str] = None,
        status: Optional[str] = None,
        is_read: Optional[bool] = None,
        search: Optional[str] = None,
        page: int = 1,
        page_size: int = 25
    ) -> Dict[str, Any]:
        """Lists alerts with filtering and pagination."""
        offset = max(0, (page - 1) * page_size)
        alerts, total = list_user_alerts(
            user_id=user_id,
            severity=severity,
            module_source=module_source,
            status=status,
            is_read=is_read,
            search=search,
            limit=page_size,
            offset=offset
        )

        return {
            "alerts": alerts,
            "total": total,
            "page": page,
            "page_size": page_size,
            "total_pages": max(1, (total + page_size - 1) // page_size)
        }

    def acknowledge_alert(self, alert_id_or_pk: Any, user_id: int, explanation: Optional[str] = None, actor: str = "user") -> Optional[Dict[str, Any]]:
        """Transitions alert to 'acknowledged' status."""
        alert = get_alert_by_id(alert_id_or_pk, user_id)
        if not alert:
            return None
        return transition_alert_status(alert["id"], user_id, "acknowledged", actor=actor, explanation=explanation or "Alert acknowledged by user.")

    def investigate_alert(self, alert_id_or_pk: Any, user_id: int, explanation: Optional[str] = None, actor: str = "user") -> Optional[Dict[str, Any]]:
        """Transitions alert to 'investigating' status."""
        alert = get_alert_by_id(alert_id_or_pk, user_id)
        if not alert:
            return None
        return transition_alert_status(alert["id"], user_id, "investigating", actor=actor, explanation=explanation or "Investigation started.")

    def resolve_alert(self, alert_id_or_pk: Any, user_id: int, explanation: Optional[str] = None, actor: str = "user") -> Optional[Dict[str, Any]]:
        """Transitions alert to 'resolved' status."""
        alert = get_alert_by_id(alert_id_or_pk, user_id)
        if not alert:
            return None
        return transition_alert_status(alert["id"], user_id, "resolved", actor=actor, explanation=explanation or "Threat resolved.")

    def mark_false_positive(self, alert_id_or_pk: Any, user_id: int, explanation: Optional[str] = None, actor: str = "user") -> Optional[Dict[str, Any]]:
        """Transitions alert to 'false_positive' status."""
        alert = get_alert_by_id(alert_id_or_pk, user_id)
        if not alert:
            return None
        return transition_alert_status(alert["id"], user_id, "false_positive", actor=actor, explanation=explanation or "Marked as false positive.")

    def get_alert_metrics(self, user_id: int) -> Dict[str, Any]:
        """Returns high-level alert statistics for executive dashboards."""
        conn = get_db()
        with conn.cursor() as cur:
            cur.execute("""
                SELECT 
                    COUNT(*) as total_alerts,
                    SUM(CASE WHEN is_read = 0 THEN 1 ELSE 0 END) as unread_alerts,
                    SUM(CASE WHEN status = 'new' THEN 1 ELSE 0 END) as new_alerts,
                    SUM(CASE WHEN status = 'investigating' THEN 1 ELSE 0 END) as investigating_alerts,
                    SUM(CASE WHEN status IN ('resolved', 'false_positive') THEN 1 ELSE 0 END) as resolved_alerts,
                    SUM(CASE WHEN normalized_severity = 'critical' AND status NOT IN ('resolved', 'false_positive', 'archived') THEN 1 ELSE 0 END) as active_critical,
                    SUM(CASE WHEN normalized_severity = 'high' AND status NOT IN ('resolved', 'false_positive', 'archived') THEN 1 ELSE 0 END) as active_high
                FROM threat_alerts
                WHERE user_id = %s;
            """, (user_id,))
            row = cur.fetchone() or {}

        return {
            "total_alerts": int(row.get("total_alerts") or 0),
            "unread_alerts": int(row.get("unread_alerts") or 0),
            "new_alerts": int(row.get("new_alerts") or 0),
            "investigating_alerts": int(row.get("investigating_alerts") or 0),
            "resolved_alerts": int(row.get("resolved_alerts") or 0),
            "active_critical": int(row.get("active_critical") or 0),
            "active_high": int(row.get("active_high") or 0)
        }

    def synchronize_module_alerts(self, user_id: int) -> List[Dict[str, Any]]:
        """
        Synchronizes threat alerts across all 8 underlying detection modules + unified risk assessment.
        Applies deterministic deduplication so repeated executions do not create duplicate entries.
        """
        synced_alerts = []
        conn = get_db()

        with conn.cursor() as cur:
            # 1. Document Verification (Altered Documents)
            cur.execute("""
                SELECT id, document_type, document_file_name AS filename, tamper_artifact_score AS tamper_risk_score, created_at
                FROM document_verifications
                WHERE user_id = %s AND (tamper_artifact_score >= 50.0 OR risk_level IN ('high', 'critical'))
                ORDER BY created_at DESC LIMIT 5;
            """, (user_id,))
            docs = cur.fetchall()
            for d in docs:
                pk, aid, is_new = create_or_update_alert(
                    user_id=user_id,
                    alert_id=f"alt_doc_{d['id']}",
                    title=f"Potential Document Tampering Detected ({d['document_type']})",
                    summary=f"Forensic heuristics flagged alterations or metadata anomalies in file '{d['filename']}' (Tamper Risk: {d['tamper_risk_score']}/100).",
                    severity="high",
                    module_source="document_verification",
                    source_alert_reference=f"doc_{d['id']}",
                    alert_category="document_integrity",
                    recommended_action="Inspect extracted OCR fields and re-verify primary identity document in a physical branch if necessary.",
                    evidence_references={"verification_id": d["id"], "tamper_score": d["tamper_risk_score"], "filename": d["filename"]},
                    deduplication_reference=f"doc_tamper_{d['id']}"
                )
                if is_new:
                    synced_alerts.append({"id": pk, "alert_id": aid, "module": "document_verification"})

            # 2. Face Verification (Biometric Mismatches)
            cur.execute("""
                SELECT id, similarity_score, decision_outcome, created_at
                FROM face_verifications
                WHERE user_id = %s AND decision_outcome = 'no_match'
                ORDER BY created_at DESC LIMIT 5;
            """, (user_id,))
            faces = cur.fetchall()
            for f in faces:
                pk, aid, is_new = create_or_update_alert(
                    user_id=user_id,
                    alert_id=f"alt_face_{f['id']}",
                    title="Biometric Facial Mismatch Detected",
                    summary=f"SFace deep embedding comparison returned a non-matching similarity score of {f['similarity_score']:.3f} (below verification threshold 0.363).",
                    severity="high",
                    module_source="face_verification",
                    source_alert_reference=f"face_{f['id']}",
                    alert_category="biometric_discrepancy",
                    recommended_action="Ensure consenting selfie is captured under neutral lighting without facial occlusions.",
                    evidence_references={"verification_id": f["id"], "similarity_score": f["similarity_score"]},
                    deduplication_reference=f"face_mismatch_{f['id']}"
                )
                if is_new:
                    synced_alerts.append({"id": pk, "alert_id": aid, "module": "face_verification"})

            # 3. Deepfake Detection (Experimental Media Screening)
            cur.execute("""
                SELECT id, file_name AS filename, media_type, manipulation_score AS composite_suspicion_index,
                       risk_classification AS provisional_classification, created_at
                FROM deepfake_analyses
                WHERE user_id = %s AND risk_classification IN ('Medium', 'High')
                ORDER BY created_at DESC LIMIT 5;
            """, (user_id,))
            dfs = cur.fetchall()
            for df in dfs:
                pk, aid, is_new = create_or_update_alert(
                    user_id=user_id,
                    alert_id=f"alt_df_{df['id']}",
                    title=f"Synthetic Media Anomaly ({df['media_type'].upper()})",
                    summary=f"Vision Transformer and frequency analysis flagged synthetic artifacts in '{df['filename']}' (Suspicion Index: {df['composite_suspicion_index']:.2f}, Provisional: {df['provisional_classification']}).",
                    severity="high",
                    module_source="deepfake_detection",
                    source_alert_reference=f"df_{df['id']}",
                    alert_category="synthetic_media",
                    recommended_action="Treat as experimental screening observation. Corroborate with primary source documentation before drawing definitive conclusions.",
                    evidence_references={"analysis_id": df["id"], "suspicion_index": df["composite_suspicion_index"], "filename": df["filename"]},
                    deduplication_reference=f"df_suspicion_{df['id']}",
                    is_experimental=True
                )
                if is_new:
                    synced_alerts.append({"id": pk, "alert_id": aid, "module": "deepfake_detection"})

            # 4. Phishing Detection (High/Critical Scans)
            cur.execute("""
                SELECT id, input_type, sanitized_input AS sanitized_target, classification, risk_score, created_at
                FROM phishing_scans
                WHERE user_id = %s AND classification IN ('High', 'Critical')
                ORDER BY created_at DESC LIMIT 5;
            """, (user_id,))
            phishs = cur.fetchall()
            for p in phishs:
                pk, aid, is_new = create_or_update_alert(
                    user_id=user_id,
                    alert_id=f"alt_phish_{p['id']}",
                    title=f"Deceptive {p['input_type'].upper()} Payload Detected",
                    summary=f"Rule-based heuristic scanner classified '{p['sanitized_target']}' as {p['classification']} risk (Score: {p['risk_score']}/100).",
                    severity="critical" if p["classification"] == "Critical" else "high",
                    module_source="phishing_detection",
                    source_alert_reference=f"phish_{p['id']}",
                    alert_category="credential_harvesting",
                    recommended_action="Do not open or interact with the flagged link or message. Quarantine sender and alert IT security if received on enterprise email.",
                    evidence_references={"scan_id": p["id"], "target": p["sanitized_target"], "classification": p["classification"]},
                    deduplication_reference=f"phish_threat_{p['id']}"
                )
                if is_new:
                    synced_alerts.append({"id": pk, "alert_id": aid, "module": "phishing_detection"})

            # 5. Identity Exposure & Impersonation (Verified Breaches & Impersonations)
            cur.execute("""
                SELECT b.id, b.breach_source AS breach_name, b.severity, b.exposed_data_classes AS compromised_fields, i.asset_value
                FROM identity_breach_records b
                JOIN monitored_identities i ON b.monitored_identity_id = i.id
                WHERE i.user_id = %s AND b.is_resolved = 0 AND b.deleted_at IS NULL
                ORDER BY b.breach_date DESC LIMIT 5;
            """, (user_id,))
            breaches = cur.fetchall()
            for b in breaches:
                pk, aid, is_new = create_or_update_alert(
                    user_id=user_id,
                    alert_id=f"alt_breach_{b['id']}",
                    title=f"Exposed Credentials in Data Breach ({b['breach_name']})",
                    summary=f"Monitored asset '{b['asset_value']}' appeared in data breach '{b['breach_name']}' affecting fields: {b['compromised_fields']}.",
                    severity=b["severity"],
                    module_source="identity_exposure",
                    source_alert_reference=f"breach_{b['id']}",
                    alert_category="credential_exposure",
                    recommended_action="Rotate passwords on the breached service immediately and terminate all active sessions. Enable multi-factor authentication (MFA).",
                    evidence_references={"breach_id": b["id"], "breach_name": b["breach_name"], "asset": b["asset_value"]},
                    deduplication_reference=f"id_breach_{b['id']}"
                )
                if is_new:
                    synced_alerts.append({"id": pk, "alert_id": aid, "module": "identity_exposure"})

            cur.execute("""
                SELECT id, target_platform, impersonator_handle_url, created_at
                FROM impersonation_reports
                WHERE user_id = %s AND status IN ('pending', 'investigating') AND deleted_at IS NULL
                ORDER BY created_at DESC LIMIT 5;
            """, (user_id,))
            imps = cur.fetchall()
            for imp in imps:
                pk, aid, is_new = create_or_update_alert(
                    user_id=user_id,
                    alert_id=f"alt_imp_{imp['id']}",
                    title=f"Active Impersonation Campaign ({imp['target_platform']})",
                    summary=f"Impersonator detected operating under handle '{imp['impersonator_handle_url']}' on {imp['target_platform']}.",
                    severity="warning",
                    module_source="identity_exposure",
                    source_alert_reference=f"imp_{imp['id']}",
                    alert_category="identity_theft",
                    recommended_action="Submit formal abuse takedown request through platform moderation channels and issue protective warnings to contacts.",
                    evidence_references={"report_id": imp["id"], "platform": imp["target_platform"], "handle": imp["impersonator_handle_url"]},
                    deduplication_reference=f"id_imp_{imp['id']}"
                )
                if is_new:
                    synced_alerts.append({"id": pk, "alert_id": aid, "module": "identity_exposure"})

            # 6. Payment Fraud Detection (High/Critical Transactions)
            cur.execute("""
                SELECT id, transaction_reference, amount, currency, merchant AS merchant_name, fraud_score, classification, created_at
                FROM payment_transactions
                WHERE user_id = %s AND classification IN ('high', 'critical') AND deleted_at IS NULL
                ORDER BY created_at DESC LIMIT 5;
            """, (user_id,))
            payments = cur.fetchall()
            for pay in payments:
                pk, aid, is_new = create_or_update_alert(
                    user_id=user_id,
                    alert_id=f"alt_pay_{pay['id']}",
                    title=f"Suspicious Payment Transaction ({pay['currency']} {pay['amount']:,.2f})",
                    summary=f"Transaction #{pay['transaction_reference']} at '{pay['merchant_name']}' flagged by anomaly detector (Fraud Score: {pay['fraud_score']}/100, Class: {pay['classification'].upper()}).",
                    severity=pay["classification"],
                    module_source="payment_fraud",
                    source_alert_reference=f"pay_{pay['id']}",
                    alert_category="financial_fraud",
                    recommended_action="Review transaction with payment processor. Temporarily freeze payment card if unauthorized.",
                    evidence_references={"transaction_id": pay["id"], "reference": pay["transaction_reference"], "amount": str(pay["amount"])},
                    deduplication_reference=f"pay_fraud_{pay['id']}"
                )
                if is_new:
                    synced_alerts.append({"id": pk, "alert_id": aid, "module": "payment_fraud"})

            # 7. Account Security Monitoring (High/Critical Evaluations)
            cur.execute("""
                SELECT id, evaluation_id, risk_score, risk_tier, active_indicators, evaluated_at
                FROM account_security_evaluations
                WHERE user_id = %s AND risk_tier IN ('high', 'critical') AND is_inconclusive = 0
                ORDER BY evaluated_at DESC LIMIT 1;
            """, (user_id,))
            sec = cur.fetchone()
            if sec:
                pk, aid, is_new = create_or_update_alert(
                    user_id=user_id,
                    alert_id=f"alt_sec_{sec['id']}",
                    title=f"Account Takeover Risk Elevated ({sec['risk_tier'].upper()})",
                    summary=f"Authentication telemetry screening flagged elevated account departure indicators (Risk Score: {sec['risk_score']}/100).",
                    severity=sec["risk_tier"],
                    module_source="account_security",
                    source_alert_reference=f"eval_{sec['id']}",
                    alert_category="account_takeover",
                    recommended_action="Review active sessions in Account Security and invoke 'Revoke All Other Sessions' if unrecognized devices appear.",
                    evidence_references={"evaluation_id": sec["evaluation_id"], "risk_score": sec["risk_score"]},
                    deduplication_reference=f"sec_eval_{sec['id']}"
                )
                if is_new:
                    synced_alerts.append({"id": pk, "alert_id": aid, "module": "account_security"})

        return synced_alerts

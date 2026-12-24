"""
Evidence Service - Module 11 (Part B: Secure Evidence Centre)
Business logic for evidence vault management, SHA-256 integrity verification, access audits, and safe exports.
"""
from typing import Dict, Any, List, Optional, Tuple
from datetime import datetime, timezone
from pathlib import Path
import os
from app.db import get_db
from app.config import Config, get_storage_root
from app.services.evidence_repository import (
    create_evidence_record,
    get_evidence_record_by_id,
    list_user_evidence,
    verify_evidence_file_integrity,
    log_evidence_access,
    soft_delete_evidence,
    BACKEND_DIR
)


class EvidenceService:
    """Core service managing evidence artifacts, cryptographic integrity, and access security."""

    def get_evidence(self, evidence_id_or_pk: Any, user_id: int) -> Optional[Dict[str, Any]]:
        """Retrieves an evidence record and logs a 'view' action."""
        rec = get_evidence_record_by_id(evidence_id_or_pk, user_id)
        if rec:
            log_evidence_access(rec["id"], user_id, action="view")
        return rec

    def list_evidence(
        self,
        user_id: int,
        source_module: Optional[str] = None,
        evidence_origin: Optional[str] = None,
        incident_id: Optional[int] = None,
        search: Optional[str] = None,
        page: int = 1,
        page_size: int = 25
    ) -> Dict[str, Any]:
        """Lists user evidence records with pagination."""
        offset = max(0, (page - 1) * page_size)
        items, total = list_user_evidence(
            user_id=user_id,
            source_module=source_module,
            evidence_origin=evidence_origin,
            incident_id=incident_id,
            search=search,
            limit=page_size,
            offset=offset
        )

        return {
            "evidence": items,
            "total": total,
            "page": page,
            "page_size": page_size,
            "total_pages": max(1, (total + page_size - 1) // page_size)
        }

    def verify_integrity(self, evidence_id_or_pk: Any, user_id: int) -> Tuple[bool, str, Optional[Dict[str, Any]]]:
        """
        Calculates SHA-256 of the stored physical evidence file and verifies against database record.
        Logs integrity outcome and returns verification details.
        """
        rec = get_evidence_record_by_id(evidence_id_or_pk, user_id)
        if not rec:
            return False, "Evidence record not found.", None

        is_intact, outcome, updated_rec = verify_evidence_file_integrity(rec["id"], user_id)
        log_evidence_access(
            rec["id"],
            user_id,
            action="verify",
            integrity_check_passed=is_intact,
            details=f"Integrity check outcome: {outcome}"
        )

        return is_intact, outcome, updated_rec

    def get_file_for_download(
        self,
        evidence_id_or_pk: Any,
        user_id: int,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None
    ) -> Tuple[Optional[Path], Optional[str], Optional[str], Optional[str]]:
        """
        Retrieves file path for authenticated download, performing a mandatory integrity check first.
        Returns: (file_path, filename, mime_type, error_message)
        """
        rec = get_evidence_record_by_id(evidence_id_or_pk, user_id)
        if not rec:
            return None, None, None, "Evidence item not found."

        storage_ref = rec.get("storage_reference", "")
        # Prevent path traversal
        if ".." in storage_ref or storage_ref.startswith("/"):
            return None, None, None, "Invalid storage reference."

        file_path = get_storage_root() / storage_ref
        if not file_path.exists():
            legacy_path = BACKEND_DIR / "storage" / storage_ref
            if legacy_path.exists():
                file_path = legacy_path
            else:
                log_evidence_access(rec["id"], user_id, action="download", ip_address=ip_address, user_agent=user_agent, integrity_check_passed=False, details="File missing from disk.")
                return None, None, None, "Physical evidence file is missing from vault storage."

        # Verify integrity
        is_intact, outcome, _ = verify_evidence_file_integrity(rec["id"], user_id)
        if not is_intact:
            log_evidence_access(rec["id"], user_id, action="download", ip_address=ip_address, user_agent=user_agent, integrity_check_passed=False, details="Integrity checksum mismatch on download attempt.")
            return None, None, None, f"File integrity check failed ({outcome}). Export aborted for safety."

        log_evidence_access(rec["id"], user_id, action="download", ip_address=ip_address, user_agent=user_agent, integrity_check_passed=True, details="File downloaded successfully.")
        filename = rec.get("original_filename") or f"{rec['evidence_id']}.json"
        mime_type = rec.get("mime_type") or "application/json"

        return file_path, filename, mime_type, None

    def delete_evidence(self, evidence_id_or_pk: Any, user_id: int) -> Tuple[bool, str]:
        """Soft-deletes an evidence item, enforcing active-incident protection."""
        rec = get_evidence_record_by_id(evidence_id_or_pk, user_id)
        if not rec:
            return False, "Evidence record not found."

        success, msg = soft_delete_evidence(rec["id"], user_id)
        if success:
            log_evidence_access(rec["id"], user_id, action="delete", details="Evidence soft-deleted by user.")
        return success, msg

    def synchronize_module_evidence(self, user_id: int) -> List[Dict[str, Any]]:
        """
        Captures high-value forensic evidence from all detection modules and stores them in the vault.
        Ensures zero raw passwords, PANs, or biometric nodal vectors are written.
        """
        captured = []
        conn = get_db()

        with conn.cursor() as cur:
            # 1. Document Verifications
            cur.execute("""
                SELECT id, document_type, document_file_name AS filename, tamper_artifact_score AS tamper_risk_score,
                       (tamper_artifact_score >= 50.0) AS is_tampered,
                       ocr_extracted_fields AS extracted_fields, created_at
                FROM document_verifications
                WHERE user_id = %s
                ORDER BY created_at DESC LIMIT 5;
            """, (user_id,))
            for d in cur.fetchall():
                eid = f"evi_doc_{d['id']}"
                payload = {
                    "evidence_id": eid,
                    "module": "document_verification",
                    "verification_id": d["id"],
                    "document_type": d["document_type"],
                    "filename": d["filename"],
                    "tamper_risk_score": d["tamper_risk_score"],
                    "is_tampered": bool(d["is_tampered"]),
                    "extracted_fields_summary": d.get("extracted_fields") or {},
                    "captured_at": d["created_at"].isoformat() if hasattr(d["created_at"], "isoformat") else str(d["created_at"]),
                    "disclosure": "Algorithmic document verification heuristics for risk screening only. Not an official government certification."
                }
                rec = create_evidence_record(
                    user_id=user_id,
                    evidence_id=eid,
                    source_module="document_verification",
                    source_record_type="document_verification",
                    source_record_id=str(d["id"]),
                    evidence_type="document_verification_dossier",
                    title=f"Document OCR & Forensic Dossier ({d['document_type']})",
                    description=f"Extracted fields and tamper heuristics for '{d['filename']}'. Tamper Risk: {d['tamper_risk_score']}/100.",
                    payload_dict=payload,
                    evidence_origin="system_generated",
                    capture_timestamp=d["created_at"]
                )
                captured.append(rec)

            # 2. Deepfake Screenings
            cur.execute("""
                SELECT id, file_name AS filename, media_type, manipulation_score AS composite_suspicion_index,
                       risk_classification AS provisional_classification,
                       spectral_indicators, created_at
                FROM deepfake_analyses
                WHERE user_id = %s
                ORDER BY created_at DESC LIMIT 5;
            """, (user_id,))
            for df in cur.fetchall():
                eid = f"evi_df_{df['id']}"
                payload = {
                    "evidence_id": eid,
                    "module": "deepfake_detection",
                    "analysis_id": df["id"],
                    "filename": df["filename"],
                    "media_type": df["media_type"],
                    "suspicion_index": float(df["composite_suspicion_index"] or 0),
                    "provisional_classification": df["provisional_classification"],
                    "spectral_indicators": df.get("spectral_indicators") or {},
                    "captured_at": df["created_at"].isoformat() if hasattr(df["created_at"], "isoformat") else str(df["created_at"]),
                    "disclosure": "Experimental Vision Transformer (ViT) image/video screening heuristics. Observations require corroborating evidence."
                }
                rec = create_evidence_record(
                    user_id=user_id,
                    evidence_id=eid,
                    source_module="deepfake_detection",
                    source_record_type="deepfake_analysis",
                    source_record_id=str(df["id"]),
                    evidence_type="deepfake_forensic_report",
                    title=f"Synthetic Media Forensic Ledger ({df['filename']})",
                    description=f"Experimental screening outputs and spectral energy features for '{df['filename']}'. Suspicion: {float(df['composite_suspicion_index'] or 0):.2f}.",
                    payload_dict=payload,
                    evidence_origin="experimental_model_output",
                    capture_timestamp=df["created_at"]
                )
                captured.append(rec)

            # 3. Phishing Scans
            cur.execute("""
                SELECT id, input_type, sanitized_input AS sanitized_target, classification, risk_score, indicators, created_at
                FROM phishing_scans
                WHERE user_id = %s
                ORDER BY created_at DESC LIMIT 5;
            """, (user_id,))
            for p in cur.fetchall():
                eid = f"evi_phish_{p['id']}"
                payload = {
                    "evidence_id": eid,
                    "module": "phishing_detection",
                    "scan_id": p["id"],
                    "input_type": p["input_type"],
                    "sanitized_target": p["sanitized_target"],
                    "classification": p["classification"],
                    "risk_score": p["risk_score"],
                    "indicators": p.get("indicators") or [],
                    "captured_at": p["created_at"].isoformat() if hasattr(p["created_at"], "isoformat") else str(p["created_at"]),
                    "disclosure": "Rule-based heuristic analysis of inert sanitized target. Does not execute active web requests or malware."
                }
                rec = create_evidence_record(
                    user_id=user_id,
                    evidence_id=eid,
                    source_module="phishing_detection",
                    source_record_type="phishing_scan",
                    source_record_id=str(p["id"]),
                    evidence_type="phishing_scan_report",
                    title=f"Deceptive Payload Forensic Scan ({p['input_type'].upper()})",
                    description=f"Sanitized indicators for '{p['sanitized_target']}'. Classification: {p['classification']}.",
                    payload_dict=payload,
                    evidence_origin="system_generated",
                    capture_timestamp=p["created_at"]
                )
                captured.append(rec)

            # 4. Identity Breaches
            cur.execute("""
                SELECT b.id, b.breach_source AS breach_name, b.breach_date, b.severity, b.exposed_data_classes AS compromised_fields,
                       b.remediation_notes, i.asset_value, b.created_at
                FROM identity_breach_records b
                JOIN monitored_identities i ON b.monitored_identity_id = i.id
                WHERE i.user_id = %s AND b.deleted_at IS NULL
                ORDER BY b.created_at DESC LIMIT 5;
            """, (user_id,))
            for b in cur.fetchall():
                eid = f"evi_breach_{b['id']}"
                payload = {
                    "evidence_id": eid,
                    "module": "identity_exposure",
                    "breach_id": b["id"],
                    "breach_name": b["breach_name"],
                    "asset_monitored": b["asset_value"],
                    "breach_date": str(b["breach_date"]),
                    "compromised_fields": b["compromised_fields"],
                    "severity": b["severity"],
                    "captured_at": b["created_at"].isoformat() if hasattr(b["created_at"], "isoformat") else str(b["created_at"]),
                    "disclosure": "Aggregated breach telemetry from public security databases. No compromised passwords retained."
                }
                rec = create_evidence_record(
                    user_id=user_id,
                    evidence_id=eid,
                    source_module="identity_exposure",
                    source_record_type="identity_breach_record",
                    source_record_id=str(b["id"]),
                    evidence_type="identity_breach_record",
                    title=f"Data Breach Ingestion Record ({b['breach_name']})",
                    description=f"Compromise disclosure for '{b['asset_value']}'. Exposed fields: {b['compromised_fields']}.",
                    payload_dict=payload,
                    evidence_origin="externally_sourced",
                    capture_timestamp=b["created_at"]
                )
                captured.append(rec)

            # 5. Payment Fraud Transactions
            cur.execute("""
                SELECT id, transaction_reference, amount, currency, merchant AS merchant_name, merchant_category,
                       classification, fraud_score, created_at
                FROM payment_transactions
                WHERE user_id = %s AND deleted_at IS NULL
                ORDER BY created_at DESC LIMIT 5;
            """, (user_id,))
            for pay in cur.fetchall():
                eid = f"evi_pay_{pay['id']}"
                payload = {
                    "evidence_id": eid,
                    "module": "payment_fraud",
                    "transaction_id": pay["id"],
                    "reference": pay["transaction_reference"],
                    "amount": float(pay["amount"]),
                    "currency": pay["currency"],
                    "merchant": pay["merchant_name"],
                    "category": pay["merchant_category"],
                    "fraud_score": pay["fraud_score"],
                    "classification": pay["classification"],
                    "captured_at": pay["created_at"].isoformat() if hasattr(pay["created_at"], "isoformat") else str(pay["created_at"]),
                    "disclosure": "Synthetic transaction reference with explainable anomaly heuristics. Zero bank credentials harvested."
                }
                rec = create_evidence_record(
                    user_id=user_id,
                    evidence_id=eid,
                    source_module="payment_fraud",
                    source_record_type="payment_transaction",
                    source_record_id=str(pay["id"]),
                    evidence_type="payment_transaction_screening",
                    title=f"Payment Transaction Anomaly Ledger (#{pay['transaction_reference']})",
                    description=f"{pay['currency']} {pay['amount']:,.2f} at '{pay['merchant_name']}'. Class: {pay['classification']}.",
                    payload_dict=payload,
                    evidence_origin="system_generated",
                    capture_timestamp=pay["created_at"]
                )
                captured.append(rec)

            # 6. Unified Risk Snapshots
            cur.execute("""
                SELECT id, assessment_id, status, risk_score, risk_tier, policy_version,
                       total_signals_analyzed, total_active_threats, evaluated_at
                FROM risk_assessments
                WHERE user_id = %s
                ORDER BY evaluated_at DESC LIMIT 3;
            """, (user_id,))
            for ra in cur.fetchall():
                eid = f"evi_ura_{ra['id']}"
                payload = {
                    "evidence_id": eid,
                    "module": "unified_risk",
                    "assessment_id": ra["assessment_id"],
                    "status": ra["status"],
                    "screening_score": ra["risk_score"],
                    "risk_tier": ra["risk_tier"],
                    "policy_version": ra["policy_version"],
                    "signals_analyzed": ra["total_signals_analyzed"],
                    "active_threats": ra["total_active_threats"],
                    "evaluated_at": ra["evaluated_at"].isoformat() if hasattr(ra["evaluated_at"], "isoformat") else str(ra["evaluated_at"]),
                    "disclosure": "Deterministic evidence-fusion screening score. Proves neither complete security nor legal certainty."
                }
                rec = create_evidence_record(
                    user_id=user_id,
                    evidence_id=eid,
                    source_module="unified_risk",
                    source_record_type="risk_assessment",
                    source_record_id=str(ra["assessment_id"]),
                    evidence_type="unified_risk_snapshot",
                    title=f"Unified Risk Assessment Snapshot ({ra['assessment_id'][:12]})",
                    description=f"Posture status '{ra['status']}', screening score: {ra['risk_score']}/100 ({ra['risk_tier'].title()} Risk).",
                    payload_dict=payload,
                    evidence_origin="system_generated",
                    capture_timestamp=ra["evaluated_at"]
                )
                captured.append(rec)

        return captured

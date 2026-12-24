"""
Report Service - Module 11 (Part B: Security Report Generation)
Server-side generation of professional, forensically sound PDF, JSON, and CSV security reports using ReportLab.
"""
from typing import Dict, Any, List, Optional, Tuple
from datetime import datetime, timezone
from pathlib import Path
import os
import json
import csv
import io
import hashlib
import uuid
import pymysql

from reportlab.lib.pagesizes import letter
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
    HRFlowable,
    KeepTogether
)
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib import colors

from app.db import get_db
from app.services.alert_repository import get_alert_by_id
from app.services.incident_repository import get_incident_by_id
from app.services.unified_risk_repository import get_risk_assessment_by_id
from app.config import Config, get_storage_root

BACKEND_DIR = Path(__file__).resolve().parent.parent.parent
REPORTS_BASE_DIR = Config.REPORTS_STORAGE_DIR


def get_reports_base_dir() -> Path:
    """Returns active reports directory from Flask app config or Config fallback."""
    from flask import current_app
    try:
        if current_app:
            return Path(current_app.config.get("REPORTS_STORAGE_DIR", Config.REPORTS_STORAGE_DIR))
    except Exception:
        pass
    return get_storage_root() / "reports"


def ensure_reports_dir(user_id: int) -> Path:
    """Ensures private per-user reports storage directory exists."""
    user_reports = get_reports_base_dir() / str(user_id)
    os.makedirs(user_reports, exist_ok=True)
    return user_reports


def compute_file_sha256(filepath: Path) -> str:
    """Computes SHA-256 checksum for a file."""
    h = hashlib.sha256()
    with open(filepath, "rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest()


class NumberedCanvas:
    """Canvas wrapper to print page numbers and footer stamps."""
    # Used implicitly by ReportLab if needed or via flowables
    pass


class ReportService:
    """Generates official security dossiers, machine-readable IOCs, and tabular timelines."""

    # Mandatory Legal & Technical Disclosures
    STANDARD_DISCLOSURES = [
        "1. Heuristic Screening Notice: Algorithmic detection outputs represent statistical and forensic risk screening indicators, not conclusive legal proof of fraud or forgery.",
        "2. Biometric Disclaimer: 1:1 facial biometric comparisons evaluate morphological similarity embeddings and do not constitute official statutory identity certification.",
        "3. Synthetic Media & Experimental Screening: Deepfake screening uses experimental quantized Vision Transformer heuristics, synthetic artifact models, and 2D FFT spectral gradients; findings indicate acoustic/visual anomalies rather than proof of malicious manipulation.",
        "4. Privacy Rights Notice: Data broker removal tracking records internal dispatch and customer follow-up cadence; it does not independently verify external third-party record deletion.",
        "5. Evidence Integrity Scope: A matching SHA-256 cryptographic checksum demonstrates physical file integrity against the recorded database digest; it does not independently prove original document authenticity or courtroom admissibility.",
        "6. Correlation & Causality: Direct database or identifier linkages establish evidentiary associations; temporal proximity alone indicates circumstantial correlation rather than confirmed causation.",
        "7. Assessment Scope & Coverage Notice: Assessments evaluating fewer than 5 security modules reflect partial coverage and are explicitly provisional, indicating unconfigured or unobserved detection sources rather than guaranteed absence of threat."
    ]

    def _get_user_display_subject(self, user_id: int) -> str:
        """Retrieves user masked email and timezone for report header."""
        conn = get_db()
        with conn.cursor() as cur:
            cur.execute("SELECT email, timezone FROM users WHERE id = %s;", (user_id,))
            row = cur.fetchone()
        if not row:
            return f"User ID #{user_id}"
        email = row.get("email") or ""
        if "@" in email:
            parts = email.split("@")
            masked = parts[0][:2] + "***@" + parts[1]
        else:
            masked = f"User #{user_id}"
        tz = row.get("timezone") or "UTC"
        return f"{masked} (Timezone: {tz})"

    def generate_alert_report(self, user_id: int, alert_pk: int, report_format: str = "pdf") -> Dict[str, Any]:
        """Generates an individual threat alert dossier."""
        alert = get_alert_by_id(alert_pk, user_id)
        if not alert:
            raise ValueError("Alert not found or access denied.")

        report_ref = f"IDG-RPT-ALT-{datetime.now(timezone.utc).strftime('%Y%m%d')}-{uuid.uuid4().hex[:4].upper()}"
        title = f"Threat Alert Security Dossier: {alert['title']}"
        subject = self._get_user_display_subject(user_id)
        user_reports_dir = ensure_reports_dir(user_id)

        if report_format.lower() == "json":
            safe_filename = f"{report_ref}.json"
            file_path = user_reports_dir / safe_filename
            report_data = {
                "report_reference": report_ref,
                "title": title,
                "scope": "alert",
                "generated_at": datetime.now(timezone.utc).isoformat(),
                "subject": subject,
                "alert": alert,
                "disclosures": self.STANDARD_DISCLOSURES
            }
            json_bytes = json.dumps(report_data, indent=2, sort_keys=True, default=str).encode("utf-8")
            with open(file_path, "wb") as f:
                f.write(json_bytes)
            file_size = len(json_bytes)
            sha256_hash = hashlib.sha256(json_bytes).hexdigest()
        else:
            # Generate PDF
            safe_filename = f"{report_ref}.pdf"
            file_path = user_reports_dir / safe_filename
            self._render_alert_pdf(file_path, alert, report_ref, title, subject)
            file_size = os.path.getsize(file_path)
            sha256_hash = compute_file_sha256(file_path)

        relative_path = f"reports/{user_id}/{safe_filename}"
        report_record = self._persist_report_record(
            user_id=user_id,
            report_id=report_ref,
            report_scope="alert",
            target_reference_id=alert["alert_id"],
            title=title,
            report_format=report_format.lower(),
            file_path=relative_path,
            file_size=file_size,
            integrity_hash=sha256_hash,
            metadata={"alert_id": alert["id"], "severity": alert["severity"], "module": alert["module_source"]}
        )
        return report_record

    def generate_incident_report(self, user_id: int, incident_pk: int, report_format: str = "pdf") -> Dict[str, Any]:
        """Generates an official incident case dossier."""
        incident = get_incident_by_id(incident_pk, user_id)
        if not incident:
            raise ValueError("Incident not found or access denied.")

        report_ref = f"IDG-RPT-INC-{datetime.now(timezone.utc).strftime('%Y%m%d')}-{uuid.uuid4().hex[:4].upper()}"
        title = f"Incident Case File Dossier: {incident['incident_number']}"
        subject = self._get_user_display_subject(user_id)
        user_reports_dir = ensure_reports_dir(user_id)

        if report_format.lower() == "json":
            safe_filename = f"{report_ref}.json"
            file_path = user_reports_dir / safe_filename
            report_data = {
                "report_reference": report_ref,
                "title": title,
                "scope": "incident",
                "generated_at": datetime.now(timezone.utc).isoformat(),
                "subject": subject,
                "incident": incident,
                "disclosures": self.STANDARD_DISCLOSURES
            }
            json_bytes = json.dumps(report_data, indent=2, sort_keys=True, default=str).encode("utf-8")
            with open(file_path, "wb") as f:
                f.write(json_bytes)
            file_size = len(json_bytes)
            sha256_hash = hashlib.sha256(json_bytes).hexdigest()
        elif report_format.lower() == "csv":
            safe_filename = f"{report_ref}_timeline.csv"
            file_path = user_reports_dir / safe_filename
            with open(file_path, "w", newline="", encoding="utf-8") as f:
                writer = csv.writer(f)
                writer.writerow(["EventID", "EventType", "Title", "Description", "SourceModule", "OccurredAt", "IngestedAt", "Actor"])
                for ev in incident.get("timeline", []):
                    writer.writerow([
                        ev.get("id"), ev.get("event_type"), ev.get("title"),
                        ev.get("description"), ev.get("source_module"),
                        ev.get("event_occurred_at"), ev.get("event_ingested_at"),
                        ev.get("actor")
                    ])
            file_size = os.path.getsize(file_path)
            sha256_hash = compute_file_sha256(file_path)
        else:
            safe_filename = f"{report_ref}.pdf"
            file_path = user_reports_dir / safe_filename
            self._render_incident_pdf(file_path, incident, report_ref, title, subject)
            file_size = os.path.getsize(file_path)
            sha256_hash = compute_file_sha256(file_path)

        relative_path = f"reports/{user_id}/{safe_filename}"
        report_record = self._persist_report_record(
            user_id=user_id,
            report_id=report_ref,
            report_scope="incident",
            target_reference_id=incident["incident_number"],
            title=title,
            report_format=report_format.lower(),
            file_path=relative_path,
            file_size=file_size,
            integrity_hash=sha256_hash,
            metadata={"incident_id": incident["id"], "incident_number": incident["incident_number"], "status": incident["status"]}
        )
        return report_record

    def generate_assessment_report(self, user_id: int, assessment_id: str, report_format: str = "pdf") -> Dict[str, Any]:
        """Generates a Unified Identity Security Screening Assessment dossier."""
        assessment = get_risk_assessment_by_id(user_id, str(assessment_id))
        if not assessment:
            raise ValueError("Risk assessment snapshot not found.")

        report_ref = f"IDG-RPT-URA-{datetime.now(timezone.utc).strftime('%Y%m%d')}-{uuid.uuid4().hex[:4].upper()}"
        title = "Unified Identity Security Posture Assessment Report"
        subject = self._get_user_display_subject(user_id)
        user_reports_dir = ensure_reports_dir(user_id)

        if report_format.lower() == "json":
            safe_filename = f"{report_ref}.json"
            file_path = user_reports_dir / safe_filename
            report_data = {
                "report_reference": report_ref,
                "title": title,
                "scope": "unified_assessment",
                "generated_at": datetime.now(timezone.utc).isoformat(),
                "subject": subject,
                "assessment": assessment,
                "disclosures": self.STANDARD_DISCLOSURES
            }
            json_bytes = json.dumps(report_data, indent=2, sort_keys=True, default=str).encode("utf-8")
            with open(file_path, "wb") as f:
                f.write(json_bytes)
            file_size = len(json_bytes)
            sha256_hash = hashlib.sha256(json_bytes).hexdigest()
        else:
            safe_filename = f"{report_ref}.pdf"
            file_path = user_reports_dir / safe_filename
            self._render_assessment_pdf(file_path, assessment, report_ref, title, subject)
            file_size = os.path.getsize(file_path)
            sha256_hash = compute_file_sha256(file_path)

        relative_path = f"reports/{user_id}/{safe_filename}"
        report_record = self._persist_report_record(
            user_id=user_id,
            report_id=report_ref,
            report_scope="unified_assessment",
            target_reference_id=assessment["assessment_id"],
            title=title,
            report_format=report_format.lower(),
            file_path=relative_path,
            file_size=file_size,
            integrity_hash=sha256_hash,
            metadata={"assessment_id": assessment["assessment_id"], "risk_score": assessment.get("risk_score"), "status": assessment["status"]}
        )
        return report_record

    def generate_summary_report(self, user_id: int, report_format: str = "pdf") -> Dict[str, Any]:
        """Generates a complete User Security Summary across alerts, incidents, and evidence."""
        conn = get_db()
        with conn.cursor() as cur:
            cur.execute("SELECT COUNT(*) as alert_cnt FROM threat_alerts WHERE user_id = %s;", (user_id,))
            alert_cnt = cur.fetchone()["alert_cnt"]
            cur.execute("SELECT COUNT(*) as inc_cnt FROM incidents WHERE user_id = %s;", (user_id,))
            inc_cnt = cur.fetchone()["inc_cnt"]
            cur.execute("SELECT COUNT(*) as evi_cnt FROM evidence_records WHERE user_id = %s AND is_deleted = 0;", (user_id,))
            evi_cnt = cur.fetchone()["evi_cnt"]
            cur.execute("""
                SELECT risk_score, risk_tier, status, evaluated_at
                FROM risk_assessments
                WHERE user_id = %s
                ORDER BY evaluated_at DESC LIMIT 1;
            """, (user_id,))
            latest_ura = cur.fetchone()

        summary_data = {
            "total_alerts": alert_cnt,
            "total_incidents": inc_cnt,
            "total_evidence_records": evi_cnt,
            "latest_assessment": latest_ura
        }

        report_ref = f"IDG-RPT-SUM-{datetime.now(timezone.utc).strftime('%Y%m%d')}-{uuid.uuid4().hex[:4].upper()}"
        title = "Comprehensive Digital Identity Security Summary"
        subject = self._get_user_display_subject(user_id)
        user_reports_dir = ensure_reports_dir(user_id)

        if report_format.lower() == "json":
            safe_filename = f"{report_ref}.json"
            file_path = user_reports_dir / safe_filename
            report_data = {
                "report_id": report_ref,
                "report_reference": report_ref,
                "title": title,
                "scope": "comprehensive_summary",
                "generated_at": datetime.now(timezone.utc).isoformat(),
                "subject": subject,
                "summary": summary_data,
                "alerts": alert_cnt,
                "incidents": inc_cnt,
                "disclosures": self.STANDARD_DISCLOSURES
            }
            json_bytes = json.dumps(report_data, indent=2, sort_keys=True, default=str).encode("utf-8")
            with open(file_path, "wb") as f:
                f.write(json_bytes)
            file_size = len(json_bytes)
            sha256_hash = hashlib.sha256(json_bytes).hexdigest()
        elif report_format.lower() == "csv":
            safe_filename = f"{report_ref}.csv"
            file_path = user_reports_dir / safe_filename
            csv_lines = [
                "SECTION,ITEM_ID,TITLE,SEVERITY,STATUS,MODULE,TIMESTAMP,DIGEST",
                f"SUMMARY,account_summary,{title},info,active,all,{datetime.now(timezone.utc).isoformat()},{report_ref}",
                f"METRIC,alerts_count,Total Threat Alerts,info,active,all,,{alert_cnt}",
                f"METRIC,incidents_count,Total Incidents,info,active,all,,{inc_cnt}",
                f"METRIC,evidence_count,Total Evidence Records,info,active,all,,{evi_cnt}"
            ]
            csv_bytes = "\n".join(csv_lines).encode("utf-8")
            with open(file_path, "wb") as f:
                f.write(csv_bytes)
            file_size = len(csv_bytes)
            sha256_hash = hashlib.sha256(csv_bytes).hexdigest()
        else:
            safe_filename = f"{report_ref}.pdf"
            file_path = user_reports_dir / safe_filename
            self._render_summary_pdf(file_path, summary_data, report_ref, title, subject)
            file_size = os.path.getsize(file_path)
            sha256_hash = compute_file_sha256(file_path)

        relative_path = f"reports/{user_id}/{safe_filename}"
        report_record = self._persist_report_record(
            user_id=user_id,
            report_id=report_ref,
            report_scope="comprehensive_summary",
            target_reference_id="account_summary",
            title=title,
            report_format=report_format.lower(),
            file_path=relative_path,
            file_size=file_size,
            integrity_hash=sha256_hash,
            metadata={"alerts": alert_cnt, "incidents": inc_cnt, "evidence": evi_cnt}
        )
        return report_record

    def get_report_file_for_download(self, report_id_or_pk: Any, user_id: int) -> Tuple[Optional[Path], Optional[str], Optional[str], Optional[str]]:
        """
        Validates ownership, checks file integrity, and returns file path for authenticated download.
        Returns: (file_path, download_filename, mime_type, error_message)
        """
        conn = get_db()
        with conn.cursor() as cur:
            if isinstance(report_id_or_pk, int) or (isinstance(report_id_or_pk, str) and report_id_or_pk.isdigit()):
                cur.execute("SELECT * FROM evidence_reports WHERE (id = %s OR report_id = %s) AND user_id = %s AND is_deleted = 0;", (int(report_id_or_pk), str(report_id_or_pk), user_id))
            else:
                cur.execute("SELECT * FROM evidence_reports WHERE report_id = %s AND user_id = %s AND is_deleted = 0;", (str(report_id_or_pk), user_id))
            rep = cur.fetchone()

        if not rep:
            return None, None, None, "Report not found or access denied."

        file_path_str = rep.get("file_path", "")
        if ".." in file_path_str or file_path_str.startswith("/"):
            return None, None, None, "Invalid report storage reference."

        full_path = get_storage_root() / file_path_str
        if not full_path.exists():
            legacy_path = BACKEND_DIR / "storage" / file_path_str
            if legacy_path.exists():
                full_path = legacy_path
            else:
                return None, None, None, "Report file not found on disk."

        # Verify integrity
        cur_hash = compute_file_sha256(full_path)
        if cur_hash != rep["integrity_hash"]:
            return None, None, None, "Report integrity hash mismatch. File may have been altered."

        # Increment download count
        with conn.cursor() as cur:
            cur.execute("UPDATE evidence_reports SET download_count = download_count + 1 WHERE id = %s;", (rep["id"],))
            conn.commit()

        fmt = rep.get("report_format", "pdf").lower()
        mime_map = {
            "pdf": "application/pdf",
            "json": "application/json",
            "csv": "text/csv"
        }
        mime_type = mime_map.get(fmt, "application/octet-stream")
        download_name = f"{rep.get('report_id', 'report')}.{fmt}"

        return full_path, download_name, mime_type, None

    def list_reports(self, user_id: int, limit: int = 50, offset: int = 0) -> Tuple[List[Dict[str, Any]], int]:
        """Lists generated reports for user."""
        conn = get_db()
        with conn.cursor() as cur:
            cur.execute("SELECT COUNT(*) as total FROM evidence_reports WHERE user_id = %s AND is_deleted = 0;", (user_id,))
            total = cur.fetchone()["total"]

            cur.execute("""
                SELECT * FROM evidence_reports
                WHERE user_id = %s AND is_deleted = 0
                ORDER BY generated_at DESC, id DESC
                LIMIT %s OFFSET %s;
            """, (user_id, limit, offset))
            rows = cur.fetchall()

        formatted = []
        for r in rows:
            meta = r.get("report_metadata")
            if isinstance(meta, str):
                try:
                    meta = json.loads(meta)
                except Exception:
                    meta = {}
            formatted.append({
                "id": r["id"],
                "report_id": r.get("report_id") or f"rep_{r['id']}",
                "report_scope": r.get("report_scope") or "incident",
                "target_reference_id": r.get("target_reference_id"),
                "title": r.get("title") or "IDGuard Security Report",
                "report_format": r["report_format"],
                "file_size": r.get("file_size") or 0,
                "download_count": r.get("download_count") or 0,
                "integrity_hash": r["integrity_hash"],
                "generated_at": r["generated_at"].strftime("%Y-%m-%d %H:%M:%S") if isinstance(r["generated_at"], datetime) else str(r["generated_at"]),
                "metadata": meta or {}
            })
        return formatted, total

    # -------------------------------------------------------------------------
    # Private Helpers & PDF Renderers (ReportLab)
    # -------------------------------------------------------------------------

    def _persist_report_record(
        self,
        user_id: int,
        report_id: str,
        report_scope: str,
        target_reference_id: str,
        title: str,
        report_format: str,
        file_path: str,
        file_size: int,
        integrity_hash: str,
        metadata: Dict[str, Any]
    ) -> Dict[str, Any]:
        """Persists report ledger entry into evidence_reports."""
        conn = get_db()
        with conn.cursor() as cur:
            cur.execute("""
                INSERT INTO evidence_reports (
                    report_id, user_id, report_scope, target_reference_id, title,
                    incident_id, generated_by, report_format, file_path, file_size,
                    download_count, status, is_deleted, report_metadata, integrity_hash, generated_at
                ) VALUES (
                    %s, %s, %s, %s, %s,
                    NULL, %s, %s, %s, %s,
                    0, 'ready', 0, %s, %s, CURRENT_TIMESTAMP
                );
            """, (
                report_id, user_id, report_scope, target_reference_id, title,
                user_id, report_format, file_path, file_size,
                json.dumps(metadata, default=str), integrity_hash
            ))
            pk = cur.lastrowid
            conn.commit()

        return {
            "id": pk,
            "report_id": report_id,
            "report_scope": report_scope,
            "target_reference_id": target_reference_id,
            "title": title,
            "report_format": report_format,
            "file_size": file_size,
            "integrity_hash": integrity_hash,
            "download_url": f"/api/v1/reports/{report_id}/download",
            "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
        }

    def _get_pdf_styles(self) -> Dict[str, ParagraphStyle]:
        """Builds clean, professional typographical hierarchy."""
        base_styles = getSampleStyleSheet()
        return {
            "Title": ParagraphStyle(
                "DocTitle",
                parent=base_styles["Title"],
                fontName="Helvetica-Bold",
                fontSize=20,
                leading=24,
                textColor=colors.HexColor("#0f172a"),
                alignment=0,
                spaceAfter=6
            ),
            "Subtitle": ParagraphStyle(
                "DocSubtitle",
                parent=base_styles["Normal"],
                fontName="Helvetica-Bold",
                fontSize=11,
                leading=15,
                textColor=colors.HexColor("#2563eb"),
                spaceAfter=12
            ),
            "Meta": ParagraphStyle(
                "DocMeta",
                parent=base_styles["Normal"],
                fontName="Helvetica",
                fontSize=8.5,
                leading=12,
                textColor=colors.HexColor("#475569")
            ),
            "Heading2": ParagraphStyle(
                "DocH2",
                parent=base_styles["Heading2"],
                fontName="Helvetica-Bold",
                fontSize=12,
                leading=16,
                textColor=colors.HexColor("#0f172a"),
                spaceBefore=14,
                spaceAfter=6
            ),
            "Body": ParagraphStyle(
                "DocBody",
                parent=base_styles["Normal"],
                fontName="Helvetica",
                fontSize=9,
                leading=13,
                textColor=colors.HexColor("#1e293b")
            ),
            "Code": ParagraphStyle(
                "DocCode",
                parent=base_styles["Normal"],
                fontName="Courier",
                fontSize=8,
                leading=10,
                textColor=colors.HexColor("#0f172a")
            ),
            "Disclosure": ParagraphStyle(
                "DocDisclosure",
                parent=base_styles["Normal"],
                fontName="Helvetica",
                fontSize=7.5,
                leading=10.5,
                textColor=colors.HexColor("#64748b")
            )
        }

    def _render_alert_pdf(self, filepath: Path, alert: Dict[str, Any], report_ref: str, title: str, subject: str):
        """Renders single alert PDF dossier."""
        doc = SimpleDocTemplate(str(filepath), pagesize=letter, rightMargin=36, leftMargin=36, topMargin=36, bottomMargin=36)
        styles = self._get_pdf_styles()
        story = []

        # Header Banner
        story.append(Paragraph("IDGuard Security Platform", styles["Subtitle"]))
        story.append(Paragraph(title, styles["Title"]))
        meta_text = f"Report Reference: <b>{report_ref}</b> | Generated: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')} | Subject: {subject}"
        story.append(Paragraph(meta_text, styles["Meta"]))
        story.append(Spacer(1, 10))
        story.append(HRFlowable(width="100%", thickness=1, color=colors.HexColor("#cbd5e1"), spaceAfter=14))

        # Alert Summary Table
        summary_data = [
            [Paragraph("<b>Alert ID</b>", styles["Body"]), Paragraph(str(alert.get("alert_id")), styles["Body"])],
            [Paragraph("<b>Source Module</b>", styles["Body"]), Paragraph(str(alert.get("module_source")).replace("_", " ").title(), styles["Body"])],
            [Paragraph("<b>Normalized Severity</b>", styles["Body"]), Paragraph(str(alert.get("normalized_severity", alert.get("severity"))).upper(), styles["Body"])],
            [Paragraph("<b>Triage Status</b>", styles["Body"]), Paragraph(str(alert.get("status")).upper(), styles["Body"])],
            [Paragraph("<b>Observation Time</b>", styles["Body"]), Paragraph(str(alert.get("created_at")), styles["Body"])],
            [Paragraph("<b>Recommended Action</b>", styles["Body"]), Paragraph(str(alert.get("recommended_action")), styles["Body"])]
        ]
        t = Table(summary_data, colWidths=[140, 400])
        t.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (0, -1), colors.HexColor("#f8fafc")),
            ('TEXTCOLOR', (0, 0), (-1, -1), colors.HexColor("#0f172a")),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor("#e2e8f0")),
            ('TOPPADDING', (0, 0), (-1, -1), 5),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 5),
        ]))
        story.append(t)
        story.append(Spacer(1, 14))

        # Narrative Explanation
        story.append(Paragraph("Threat Narrative & Diagnostic Summary", styles["Heading2"]))
        story.append(Paragraph(alert.get("summary", "No diagnostic summary available."), styles["Body"]))
        story.append(Spacer(1, 10))

        # Evidence references table
        ev_refs = alert.get("evidence_references") or {}
        if ev_refs:
            story.append(Paragraph("Supporting Evidence References", styles["Heading2"]))
            ev_rows = [[Paragraph("<b>Parameter</b>", styles["Body"]), Paragraph("<b>Captured Value</b>", styles["Body"])]]
            for k, v in ev_refs.items():
                ev_rows.append([Paragraph(str(k), styles["Body"]), Paragraph(str(v), styles["Code"])])
            et = Table(ev_rows, colWidths=[180, 360])
            et.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor("#f1f5f9")),
                ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor("#e2e8f0")),
                ('TOPPADDING', (0, 0), (-1, -1), 4),
                ('BOTTOMPADDING', (0, 0), (-1, -1), 4),
            ]))
            story.append(et)
            story.append(Spacer(1, 14))

        # Legal Disclosures
        story.append(Spacer(1, 10))
        story.append(HRFlowable(width="100%", thickness=0.5, color=colors.HexColor("#cbd5e1"), spaceAfter=8))
        story.append(Paragraph("<b>METHODOLOGY & STATUTORY LIMITATION DISCLOSURES</b>", styles["Disclosure"]))
        for d in self.STANDARD_DISCLOSURES[:5]:
            story.append(Paragraph(d, styles["Disclosure"]))

        doc.build(story)

    def _render_incident_pdf(self, filepath: Path, incident: Dict[str, Any], report_ref: str, title: str, subject: str):
        """Renders comprehensive incident case file PDF."""
        doc = SimpleDocTemplate(str(filepath), pagesize=letter, rightMargin=36, leftMargin=36, topMargin=36, bottomMargin=36)
        styles = self._get_pdf_styles()
        story = []

        # Header Banner
        story.append(Paragraph("IDGuard Incident Management & Evidence Dossier", styles["Subtitle"]))
        story.append(Paragraph(title, styles["Title"]))
        meta_text = f"Case Ref: <b>{incident['incident_number']}</b> | Dossier Ref: <b>{report_ref}</b> | Subject: {subject}"
        story.append(Paragraph(meta_text, styles["Meta"]))
        story.append(Spacer(1, 8))
        story.append(HRFlowable(width="100%", thickness=1, color=colors.HexColor("#cbd5e1"), spaceAfter=12))

        # Incident Overview Table
        overview_data = [
            [Paragraph("<b>Incident Number</b>", styles["Body"]), Paragraph(incident["incident_number"], styles["Code"])],
            [Paragraph("<b>Category</b>", styles["Body"]), Paragraph(incident.get("category", "").replace("_", " ").title(), styles["Body"])],
            [Paragraph("<b>Case Severity</b>", styles["Body"]), Paragraph(incident.get("severity", "").upper(), styles["Body"])],
            [Paragraph("<b>Investigation Status</b>", styles["Body"]), Paragraph(incident.get("status", "").upper(), styles["Body"])],
            [Paragraph("<b>Lead Operations Desk</b>", styles["Body"]), Paragraph(incident.get("lead_analyst", ""), styles["Body"])],
            [Paragraph("<b>Master Integrity Hash</b>", styles["Body"]), Paragraph(incident.get("sha256_hash", ""), styles["Code"])],
            [Paragraph("<b>First Observed</b>", styles["Body"]), Paragraph(str(incident.get("first_observed_at")), styles["Body"])],
            [Paragraph("<b>Last Activity</b>", styles["Body"]), Paragraph(str(incident.get("last_activity_at")), styles["Body"])]
        ]
        t = Table(overview_data, colWidths=[140, 400])
        t.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (0, -1), colors.HexColor("#f8fafc")),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor("#e2e8f0")),
            ('TOPPADDING', (0, 0), (-1, -1), 4),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 4),
        ]))
        story.append(t)
        story.append(Spacer(1, 14))

        # Description
        story.append(Paragraph("Incident Scope & Description", styles["Heading2"]))
        story.append(Paragraph(incident.get("description") or "Multi-vector incident case file.", styles["Body"]))
        story.append(Spacer(1, 10))

        # Linked Threat Alerts
        linked_alerts = incident.get("linked_alerts", [])
        if linked_alerts:
            story.append(Paragraph(f"Associated Threat Alerts ({len(linked_alerts)})", styles["Heading2"]))
            alert_rows = [[
                Paragraph("<b>Alert ID</b>", styles["Body"]),
                Paragraph("<b>Module</b>", styles["Body"]),
                Paragraph("<b>Title</b>", styles["Body"]),
                Paragraph("<b>Severity</b>", styles["Body"]),
                Paragraph("<b>Relationship Type</b>", styles["Body"])
            ]]
            for a in linked_alerts:
                rel_label = a.get("relationship_type", "directly_linked_association").replace("_", " ").title()
                alert_rows.append([
                    Paragraph(f"#{a['alert_id']}", styles["Code"]),
                    Paragraph(a["module_source"].replace("_", " ").title(), styles["Body"]),
                    Paragraph(a["title"], styles["Body"]),
                    Paragraph(a.get("normalized_severity", a.get("severity")).upper(), styles["Body"]),
                    Paragraph(rel_label, styles["Body"])
                ])
            at = Table(alert_rows, colWidths=[65, 95, 180, 65, 135])
            at.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor("#f1f5f9")),
                ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor("#e2e8f0")),
                ('TOPPADDING', (0, 0), (-1, -1), 4),
                ('BOTTOMPADDING', (0, 0), (-1, -1), 4),
            ]))
            story.append(at)
            story.append(Spacer(1, 14))

        # Chronological Timeline
        timeline = incident.get("timeline", [])
        if timeline:
            story.append(Paragraph("Forensic Investigation Timeline", styles["Heading2"]))
            tl_rows = [[
                Paragraph("<b>Timestamp (UTC)</b>", styles["Body"]),
                Paragraph("<b>Actor</b>", styles["Body"]),
                Paragraph("<b>Event Details</b>", styles["Body"])
            ]]
            for ev in timeline:
                tl_rows.append([
                    Paragraph(str(ev.get("event_occurred_at")), styles["Code"]),
                    Paragraph(str(ev.get("actor")), styles["Body"]),
                    Paragraph(f"<b>{ev.get('title')}</b>: {ev.get('description')}", styles["Body"])
                ])
            tt = Table(tl_rows, colWidths=[120, 80, 340])
            tt.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor("#f1f5f9")),
                ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor("#e2e8f0")),
                ('TOPPADDING', (0, 0), (-1, -1), 4),
                ('BOTTOMPADDING', (0, 0), (-1, -1), 4),
            ]))
            story.append(tt)
            story.append(Spacer(1, 14))

        # Disclosures
        story.append(HRFlowable(width="100%", thickness=0.5, color=colors.HexColor("#cbd5e1"), spaceAfter=8))
        story.append(Paragraph("<b>METHODOLOGY & STATUTORY LIMITATION DISCLOSURES</b>", styles["Disclosure"]))
        for d in self.STANDARD_DISCLOSURES:
            story.append(Paragraph(d, styles["Disclosure"]))

        doc.build(story)

    def _render_assessment_pdf(self, filepath: Path, assessment: Dict[str, Any], report_ref: str, title: str, subject: str):
        """Renders Unified Risk Assessment Posture PDF."""
        doc = SimpleDocTemplate(str(filepath), pagesize=letter, rightMargin=36, leftMargin=36, topMargin=36, bottomMargin=36)
        styles = self._get_pdf_styles()
        story = []

        # Header
        story.append(Paragraph("IDGuard Explainable AI Risk Intelligence", styles["Subtitle"]))
        story.append(Paragraph(title, styles["Title"]))
        meta_text = f"Assessment ID: <b>{assessment['assessment_id']}</b> | Policy: <b>{assessment.get('policy_version', 'v1.1.0')}</b> | Subject: {subject}"
        story.append(Paragraph(meta_text, styles["Meta"]))
        story.append(Spacer(1, 8))
        story.append(HRFlowable(width="100%", thickness=1, color=colors.HexColor("#cbd5e1"), spaceAfter=12))

        # Score & Status Box
        score_val = f"{assessment['risk_score']:.1f}/100" if assessment.get("risk_score") is not None else "--/100 (Insufficient Data)"
        score_status = assessment.get("status", "evaluated").upper()
        ura_rows = [
            [Paragraph("<b>Posture Evaluation Status</b>", styles["Body"]), Paragraph(score_status, styles["Body"])],
            [Paragraph("<b>Unified Screening Score</b>", styles["Body"]), Paragraph(f"<b>{score_val}</b> ({assessment.get('risk_tier', 'N/A').title()} Risk)", styles["Body"])],
            [Paragraph("<b>Evaluation Timestamp</b>", styles["Body"]), Paragraph(str(assessment.get("evaluated_at")), styles["Body"])],
            [Paragraph("<b>Policy Framework</b>", styles["Body"]), Paragraph(f"{assessment.get('policy_version', 'v1.1.0')} (Versioned Evidence Fusion)", styles["Body"])],
            [Paragraph("<b>Total Active Signals Analyzed</b>", styles["Body"]), Paragraph(str(assessment.get("total_signals_analyzed", 0)), styles["Body"])]
        ]
        t = Table(ura_rows, colWidths=[160, 380])
        t.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (0, -1), colors.HexColor("#f8fafc")),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor("#e2e8f0")),
            ('TOPPADDING', (0, 0), (-1, -1), 4),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 4),
        ]))
        story.append(t)
        story.append(Spacer(1, 14))

        # Narrative
        story.append(Paragraph("Posture Analysis Narrative", styles["Heading2"]))
        story.append(Paragraph(assessment.get("summary_narrative", ""), styles["Body"]))
        story.append(Spacer(1, 10))

        # Recommendations
        recs = assessment.get("recommendations", [])
        if recs:
            story.append(Paragraph("Actionable Security Playbooks", styles["Heading2"]))
            rec_rows = [[Paragraph("<b>Priority</b>", styles["Body"]), Paragraph("<b>Action Item</b>", styles["Body"]), Paragraph("<b>Module</b>", styles["Body"])]]
            for r in recs:
                rec_rows.append([
                    Paragraph(r.get("priority", "medium").upper(), styles["Body"]),
                    Paragraph(f"<b>{r.get('title')}</b>: {r.get('action')}", styles["Body"]),
                    Paragraph(r.get("linked_module", "").replace("_", " ").title(), styles["Body"])
                ])
            rt = Table(rec_rows, colWidths=[80, 360, 100])
            rt.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor("#f1f5f9")),
                ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor("#e2e8f0")),
                ('TOPPADDING', (0, 0), (-1, -1), 4),
                ('BOTTOMPADDING', (0, 0), (-1, -1), 4),
            ]))
            story.append(rt)
            story.append(Spacer(1, 14))

        # Disclosures
        story.append(HRFlowable(width="100%", thickness=0.5, color=colors.HexColor("#cbd5e1"), spaceAfter=8))
        story.append(Paragraph("<b>METHODOLOGY & STATUTORY LIMITATION DISCLOSURES</b>", styles["Disclosure"]))
        for d in self.STANDARD_DISCLOSURES:
            story.append(Paragraph(d, styles["Disclosure"]))

        doc.build(story)

    def _render_summary_pdf(self, filepath: Path, summary: Dict[str, Any], report_ref: str, title: str, subject: str):
        """Renders comprehensive user security overview PDF."""
        doc = SimpleDocTemplate(str(filepath), pagesize=letter, rightMargin=36, leftMargin=36, topMargin=36, bottomMargin=36)
        styles = self._get_pdf_styles()
        story = []

        # Header
        story.append(Paragraph("IDGuard Digital Identity Executive Summary", styles["Subtitle"]))
        story.append(Paragraph(title, styles["Title"]))
        meta_text = f"Report Reference: <b>{report_ref}</b> | Subject: {subject} | Generated: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}"
        story.append(Paragraph(meta_text, styles["Meta"]))
        story.append(Spacer(1, 8))
        story.append(HRFlowable(width="100%", thickness=1, color=colors.HexColor("#cbd5e1"), spaceAfter=12))

        # High-level Metrics
        latest = summary.get("latest_assessment") or {}
        score_val = f"{latest['risk_score']:.1f}/100" if latest.get("risk_score") is not None else "--/100"
        metrics_data = [
            [Paragraph("<b>Active Threat Alerts</b>", styles["Body"]), Paragraph(str(summary.get("total_alerts", 0)), styles["Body"])],
            [Paragraph("<b>Security Incident Cases</b>", styles["Body"]), Paragraph(str(summary.get("total_incidents", 0)), styles["Body"])],
            [Paragraph("<b>Vault Evidence Artifacts</b>", styles["Body"]), Paragraph(str(summary.get("total_evidence_records", 0)), styles["Body"])],
            [Paragraph("<b>Latest Screening Score</b>", styles["Body"]), Paragraph(f"{score_val} ({latest.get('status', 'Unassessed')})", styles["Body"])]
        ]
        t = Table(metrics_data, colWidths=[180, 360])
        t.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (0, -1), colors.HexColor("#f8fafc")),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor("#e2e8f0")),
            ('TOPPADDING', (0, 0), (-1, -1), 5),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 5),
        ]))
        story.append(t)
        story.append(Spacer(1, 14))

        # Disclosures
        story.append(HRFlowable(width="100%", thickness=0.5, color=colors.HexColor("#cbd5e1"), spaceAfter=8))
        story.append(Paragraph("<b>METHODOLOGY & STATUTORY LIMITATION DISCLOSURES</b>", styles["Disclosure"]))
        for d in self.STANDARD_DISCLOSURES:
            story.append(Paragraph(d, styles["Disclosure"]))

        doc.build(story)

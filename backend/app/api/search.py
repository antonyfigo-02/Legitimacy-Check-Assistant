"""
IDGuard Global Search REST API Blueprint (Milestone 16.1)
Provides authenticated, multi-tenant-isolated global search across user alerts,
incidents, evidence dossiers, phishing scans, and platform navigation destinations.
"""
from typing import List, Dict, Any
from flask import Blueprint, request, jsonify, g, current_app
from ..utils.security import login_required
from ..db import get_db

search_bp = Blueprint("search", __name__, url_prefix="/v1/search")

# Curated platform navigation catalog for direct command/destination routing
PLATFORM_MODULE_CATALOG = [
    {
        "id": "nav-dashboard",
        "type": "module",
        "title": "Security Dashboard",
        "description": "Unified platform security posture, critical alerts and subsystem telemetry",
        "source_module": "dashboard",
        "destination": "dashboard",
        "keywords": ["dashboard", "overview", "home", "posture", "summary", "stats", "telemetry"]
    },
    {
        "id": "nav-documents",
        "type": "module",
        "title": "Document Verification & OCR",
        "description": "Inspect passports, national IDs, and driver licenses with Tesseract OCR",
        "source_module": "document_verification",
        "destination": "document-verification",
        "keywords": ["document", "id", "passport", "license", "ocr", "forgery", "tamper", "verification"]
    },
    {
        "id": "nav-face",
        "type": "module",
        "title": "Facial Biometric & Liveness Verification",
        "description": "1:1 facial biometric matching and liveness screening using OpenCV YuNet & SFace",
        "source_module": "face_verification",
        "destination": "face-verification",
        "keywords": ["face", "biometric", "portrait", "selfie", "sface", "yunet", "liveness"]
    },
    {
        "id": "nav-deepfake",
        "type": "module",
        "title": "Deepfake & Synthetic Media Detection",
        "description": "Spectral frequency FFT and ViT screening for manipulated images and video",
        "source_module": "deepfake_detection",
        "destination": "deepfake-detection",
        "keywords": ["deepfake", "synthetic", "ai image", "manipulation", "vit", "spectral", "fft", "video"]
    },
    {
        "id": "nav-phishing",
        "type": "module",
        "title": "Phishing & Deceptive URL Detection",
        "description": "Analyze suspicious URLs, SMS, and QR codes for deceptive indicators",
        "source_module": "phishing_detection",
        "destination": "phishing-detection",
        "keywords": ["phishing", "url", "sms", "smishing", "link", "scam", "deceptive", "punycode"]
    },
    {
        "id": "nav-identity",
        "type": "module",
        "title": "Identity Theft & Exposure Monitoring",
        "description": "Monitor compromised emails, leaked credentials and impersonation reports",
        "source_module": "identity_theft",
        "destination": "identity-theft",
        "keywords": ["identity", "breach", "leak", "exposure", "hibp", "compromised", "theft", "impersonation"]
    },
    {
        "id": "nav-payment",
        "type": "module",
        "title": "Payment Fraud & Velocity Anomaly Detection",
        "description": "Rule-based and Isolation Forest detection for transactional fraud and velocity spikes",
        "source_module": "payment_fraud",
        "destination": "payment-fraud",
        "keywords": ["payment", "fraud", "card", "transaction", "velocity", "anomaly", "isolation forest", "inr"]
    },
    {
        "id": "nav-account",
        "type": "module",
        "title": "Account Security & Session Telemetry",
        "description": "Inspect active sessions, recognized devices, and authentication risk events",
        "source_module": "account_security",
        "destination": "account-security",
        "keywords": ["account", "security", "sessions", "login", "device", "mfa", "token", "lockout"]
    },
    {
        "id": "nav-privacy",
        "type": "module",
        "title": "Privacy Protection & Broker Opt-Out",
        "description": "Catalog of 11 data brokers, automated opt-out notices and DPDP/GDPR workflows",
        "source_module": "privacy_protection",
        "destination": "privacy-protection",
        "keywords": ["privacy", "broker", "opt-out", "removal", "dpdp", "gdpr", "consent", "exposure"]
    },
    {
        "id": "nav-risk",
        "type": "module",
        "title": "AI Risk Assessment Engine",
        "description": "Evidence-Based Fusion v1 cross-module risk scoring and correlation rules",
        "source_module": "unified_risk",
        "destination": "ai-risk-assessment",
        "keywords": ["risk", "engine", "fusion", "posture", "assessment", "score", "correlation"]
    },
    {
        "id": "nav-alerts",
        "type": "module",
        "title": "Threat Alert Centre & Notifications",
        "description": "Normalized threat alert triage, status transitions, and critical dispatches",
        "source_module": "threat_alerts",
        "destination": "threat-alerts",
        "keywords": ["alert", "alerts", "threats", "notifications", "unread", "critical", "triage"]
    },
    {
        "id": "nav-incidents",
        "type": "module",
        "title": "Incident Case Management & Evidence",
        "description": "IDG-INC case dossiers, master SHA-256 state digests, and timeline tracking",
        "source_module": "incident_management",
        "destination": "incident-management",
        "keywords": ["incident", "case", "dossier", "investigation", "timeline", "cases"]
    },
    {
        "id": "nav-reports",
        "type": "module",
        "title": "Evidence Reports & Forensics Export",
        "description": "Tamper-evident evidence vault, SHA-256 verification and PDF report generation",
        "source_module": "evidence_vault",
        "destination": "evidence-reports",
        "keywords": ["report", "reports", "pdf", "evidence", "vault", "forensics", "export"]
    },
    {
        "id": "nav-settings",
        "type": "module",
        "title": "Account Settings & Access Control",
        "description": "Manage user profile, password, timezone, and security preferences",
        "source_module": "account_settings",
        "destination": "account-settings",
        "keywords": ["settings", "profile", "password", "timezone", "preferences"]
    },
    {
        "id": "nav-status",
        "type": "module",
        "title": "System Status & API Diagnostics",
        "description": "Real-time health status, database ping, and ML model readiness checks",
        "source_module": "system_status",
        "destination": "system-status",
        "keywords": ["status", "health", "system", "diagnostic", "ping", "api"]
    }
]


@search_bp.route("", methods=["GET"])
@search_bp.route("/", methods=["GET"])
@login_required
def global_search():
    """
    Executes a multi-tenant-isolated global search across:
    1. Threat alerts
    2. Incident case files
    3. Generated security reports
    4. Private evidence records
    5. Phishing scan history
    6. Platform module navigation destinations
    """
    user_id = g.current_user["id"]
    query = request.args.get("q", "").strip()
    limit = min(max(1, request.args.get("limit", 15, type=int)), 50)

    # Require at least 2 characters for search
    if len(query) < 2:
        return jsonify({
            "status": "success",
            "query": query,
            "count": 0,
            "data": []
        }), 200

    # Cap excessive query length to prevent abusive pattern matching
    if len(query) > 100:
        query = query[:100]

    q_lower = query.lower()
    like_pattern = f"%{query}%"
    results: List[Dict[str, Any]] = []

    # 1. Match Platform Modules / Navigation
    matched_modules = []
    for mod in PLATFORM_MODULE_CATALOG:
        if (q_lower in mod["title"].lower() or 
            q_lower in mod["description"].lower() or 
            any(q_lower in kw for kw in mod["keywords"])):
            matched_modules.append({
                "id": mod["id"],
                "type": "module",
                "title": mod["title"],
                "description": mod["description"],
                "source_module": mod["source_module"],
                "destination": mod["destination"]
            })
    results.extend(matched_modules[:4])

    try:
        conn = get_db()
        with conn.cursor() as cur:
            # 2. Search Threat Alerts
            cur.execute("""
                SELECT alert_id, title, summary, normalized_severity, module_source, status, created_at
                FROM threat_alerts
                WHERE user_id = %s AND (title LIKE %s OR summary LIKE %s OR alert_id LIKE %s)
                ORDER BY created_at DESC
                LIMIT %s;
            """, (user_id, like_pattern, like_pattern, like_pattern, limit))
            for row in cur.fetchall():
                results.append({
                    "id": row["alert_id"],
                    "type": "alert",
                    "title": row["title"],
                    "description": row["summary"] or f"Status: {row['status']} • Severity: {row['normalized_severity']}",
                    "source_module": row["module_source"],
                    "severity": row["normalized_severity"],
                    "destination": "threat-alerts",
                    "created_at": row["created_at"].isoformat() if hasattr(row["created_at"], "isoformat") else str(row["created_at"])
                })

            # 3. Search Incident Cases
            cur.execute("""
                SELECT incident_number, title, category, status, severity, description, created_at
                FROM incidents
                WHERE user_id = %s AND (title LIKE %s OR incident_number LIKE %s OR description LIKE %s)
                ORDER BY created_at DESC
                LIMIT %s;
            """, (user_id, like_pattern, like_pattern, like_pattern, limit))
            for row in cur.fetchall():
                results.append({
                    "id": row["incident_number"],
                    "type": "incident",
                    "title": f"[{row['incident_number']}] {row['title']}",
                    "description": row["description"] or f"Case Status: {row['status']} • Severity: {row['severity']}",
                    "source_module": "incident_management",
                    "severity": row["severity"],
                    "destination": "incident-management",
                    "created_at": row["created_at"].isoformat() if hasattr(row["created_at"], "isoformat") else str(row["created_at"])
                })

            # 4. Search Evidence Reports
            cur.execute("""
                SELECT report_id, title, report_scope, report_format, generated_at
                FROM evidence_reports
                WHERE user_id = %s AND (title LIKE %s OR report_id LIKE %s)
                ORDER BY generated_at DESC
                LIMIT %s;
            """, (user_id, like_pattern, like_pattern, limit))
            for row in cur.fetchall():
                gen_at = row["generated_at"]
                results.append({
                    "id": row["report_id"] or f"report-{row.get('id', '')}",
                    "type": "report",
                    "title": f"Report: {row['title']}",
                    "description": f"Scope: {row['report_scope']} • Format: {row['report_format'].upper()}",
                    "source_module": "evidence_reports",
                    "destination": "evidence-reports",
                    "created_at": gen_at.isoformat() if hasattr(gen_at, "isoformat") else str(gen_at)
                })

            # 5. Search Phishing Scans
            cur.execute("""
                SELECT scan_id, input_type, sanitized_input, threat_category, severity, classification, created_at
                FROM phishing_scans
                WHERE user_id = %s AND (sanitized_input LIKE %s OR threat_category LIKE %s)
                ORDER BY created_at DESC
                LIMIT %s;
            """, (user_id, like_pattern, like_pattern, limit))
            for row in cur.fetchall():
                sanitized_preview = row["sanitized_input"][:50] + ("..." if len(row["sanitized_input"]) > 50 else "")
                results.append({
                    "id": row["scan_id"],
                    "type": "phishing_scan",
                    "title": f"Phishing Scan: {sanitized_preview}",
                    "description": f"Category: {row['threat_category']} • Classification: {row['classification']}",
                    "source_module": "phishing_detection",
                    "severity": row["severity"],
                    "destination": "phishing-detection",
                    "created_at": row["created_at"].isoformat() if hasattr(row["created_at"], "isoformat") else str(row["created_at"])
                })

        # Cap results at limit
        final_results = results[:limit]

        return jsonify({
            "status": "success",
            "query": query,
            "count": len(final_results),
            "data": final_results
        }), 200

    except Exception as e:
        current_app.logger.error("Error executing global search for user %s: %s", user_id, e, exc_info=True)
        return jsonify({
            "status": "error",
            "message": "Failed to complete search query."
        }), 500

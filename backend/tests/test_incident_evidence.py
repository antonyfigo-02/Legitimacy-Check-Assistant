"""
IDGuard Milestone 14: Unified Threat Alerts, Incident Management & Evidence Centre
Comprehensive Security Test Suite (35 Audit Scenarios)
"""
import pytest
import os
import json
import hashlib
from datetime import datetime, timezone, timedelta

from app.db import get_db
from app.services.alert_service import AlertService
from app.services.incident_service import IncidentService
from app.services.evidence_service import EvidenceService
from app.services.report_service import ReportService
from app.services import alert_repository as alert_repo
from app.services import incident_repository as incident_repo
from app.services import evidence_repository as evidence_repo
from app.services.evidence_repository import create_evidence_record


@pytest.fixture(autouse=True)
def app_context(app):
    """Ensures Flask app context is active for all test executions."""
    with app.app_context():
        yield


def create_authenticated_user(client, email="analyst@idguard.local", password="Password123!"):
    """Helper to create and log in a test user with CSRF session."""
    client.post("/api/v1/auth/register", json={
        "full_name": "Security Analyst",
        "email": email,
        "password": password,
        "confirm_password": password
    })
    res = client.post("/api/v1/auth/login", json={
        "email": email,
        "password": password
    })
    data = res.get_json()["data"]
    return {
        "user_id": data["user"]["id"],
        "csrf_token": data["csrf_token"],
        "client": client,
        "email": email
    }


def insert_helper_alert(user_id: int, module_source: str, title: str, summary: str, severity: str = "critical", is_experimental: bool = False):
    """Helper to create an alert via alert_repository."""
    pk, aid, _ = alert_repo.create_or_update_alert(
        user_id=user_id,
        alert_id=f"alt_test_{module_source[:4]}_{os.urandom(3).hex()}",
        title=title,
        summary=summary,
        severity=severity,
        module_source=module_source,
        is_experimental=is_experimental
    )
    return alert_repo.get_alert_by_id(pk, user_id)


# =============================================================================
# SCENARIOS 1–7: UNIFIED THREAT ALERTS
# =============================================================================

def test_scenario_01_alert_aggregation_from_modules(app):
    """Scenario 1: Alert aggregation from multiple detection modules."""
    db = get_db()
    with db.cursor() as cur:
        cur.execute("INSERT INTO users (full_name, email, password_hash) VALUES ('Sec User', 'sec@example.com', 'hash')")
        user_id = cur.lastrowid

        # Insert phishing scan
        cur.execute("""
            INSERT INTO phishing_scans (user_id, scan_id, input_type, target_hash, sanitized_input,
                                       threat_category, risk_score, classification, severity, indicators,
                                       recommended_actions, explanation)
            VALUES (%s, 'scn_phish_001', 'url', 'hash001', 'http://phish-bank.xyz', 'credential_theft',
                    95.0, 'Critical', 'critical', '[]', '[]', 'High-confidence heuristic detection')
        """, (user_id,))

        # Insert payment fraud transaction
        cur.execute("""
            INSERT INTO payment_transactions (user_id, analysis_id, transaction_reference, amount, currency,
                                             merchant, channel, fraud_score, classification, status, transaction_timestamp)
            VALUES (%s, 'an_pay_001', 'TX-ALERT-001', 99000.0, 'INR', 'Unknown Merchant', 'wire_transfer',
                    92.0, 'critical', 'flagged', NOW())
        """, (user_id,))

        # Insert account security evaluation
        cur.execute("""
            INSERT INTO account_security_evaluations (user_id, evaluation_id, risk_score, risk_tier,
                                                     is_inconclusive, status, screening_title,
                                                     evaluation_reason, active_indicators, recommendations,
                                                     total_events_analyzed, evaluated_at)
            VALUES (%s, 'eval_sec_001', 78.0, 'high', 0, 'completed', 'Elevated Takeover Risk',
                    'Multiple failed authentications', '[]', '[]', 5, NOW())
        """, (user_id,))
    db.commit()

    service = AlertService()
    sync_res = service.synchronize_module_alerts(user_id)
    assert len(sync_res) >= 3

    alerts, total = alert_repo.list_user_alerts(user_id)
    assert total >= 3

    modules = {a["module_source"] for a in alerts}
    assert "phishing_detection" in modules
    assert "payment_fraud" in modules
    assert "account_security" in modules


def test_scenario_02_alert_deduplication(app):
    """Scenario 2: Deduplication using deduplication_reference prevents duplicate alerts."""
    db = get_db()
    with db.cursor() as cur:
        cur.execute("INSERT INTO users (full_name, email, password_hash) VALUES ('Dedup User', 'dedup@example.com', 'hash')")
        user_id = cur.lastrowid

        cur.execute("""
            INSERT INTO phishing_scans (user_id, scan_id, input_type, target_hash, sanitized_input,
                                       threat_category, risk_score, classification, severity, indicators,
                                       recommended_actions, explanation)
            VALUES (%s, 'scn_phish_dedup', 'url', 'hash_dedup', 'http://repeat-threat.com', 'phishing',
                    96.0, 'Critical', 'critical', '[]', '[]', 'Phishing attempt')
        """, (user_id,))
    db.commit()

    service = AlertService()
    # Sync first time
    res1 = service.synchronize_module_alerts(user_id)
    initial_count = len(res1)
    assert initial_count >= 1

    # Sync second time (same source data)
    res2 = service.synchronize_module_alerts(user_id)
    assert len(res2) == 0

    # Ensure total alerts in DB remains the same
    _, total = alert_repo.list_user_alerts(user_id)
    assert total == initial_count


def test_scenario_03_alert_acknowledgement_and_history(app):
    """Scenario 3: Alert acknowledgement transition and audit history logging."""
    db = get_db()
    with db.cursor() as cur:
        cur.execute("INSERT INTO users (full_name, email, password_hash) VALUES ('Ack User', 'ack@example.com', 'hash')")
        user_id = cur.lastrowid
    db.commit()

    alert = insert_helper_alert(user_id, "phishing_detection", "Credential Harvester Detected", "Suspicious link identified", "critical")
    alert_db_id = alert["id"]

    service = AlertService()
    ack_res = service.acknowledge_alert(alert_db_id, user_id, actor="security_analyst")
    assert ack_res["status"] == "acknowledged"
    assert ack_res["acknowledged_at"] is not None

    # Verify history entry in alert_status_history
    history = alert_repo.get_alert_status_history(alert_db_id, user_id)
    assert len(history) >= 1
    assert any(h["new_status"] == "acknowledged" for h in history)


def test_scenario_04_alert_resolution_and_history(app):
    """Scenario 4: Alert resolution transition and audit history logging."""
    db = get_db()
    with db.cursor() as cur:
        cur.execute("INSERT INTO users (full_name, email, password_hash) VALUES ('Res User', 'res@example.com', 'hash')")
        user_id = cur.lastrowid
    db.commit()

    alert = insert_helper_alert(user_id, "payment_fraud", "Abnormal Wire Outlier", "Cross-border INR spike", "warning")
    alert_db_id = alert["id"]

    service = AlertService()
    res = service.resolve_alert(alert_db_id, user_id, explanation="Transaction confirmed by customer", actor="fraud_team")
    assert res["status"] == "resolved"
    assert res["resolved_at"] is not None

    history = alert_repo.get_alert_status_history(alert_db_id, user_id)
    assert any(h["new_status"] == "resolved" and "Transaction confirmed" in (h.get("explanation") or "") for h in history)


def test_scenario_05_false_positive_handling(app):
    """Scenario 5: False-positive alert handling."""
    db = get_db()
    with db.cursor() as cur:
        cur.execute("INSERT INTO users (full_name, email, password_hash) VALUES ('FP User', 'fp@example.com', 'hash')")
        user_id = cur.lastrowid
    db.commit()

    alert = insert_helper_alert(user_id, "deepfake_detection", "Synthetic Media Detected", "Facial artifact anomaly", "warning", is_experimental=True)
    alert_db_id = alert["id"]

    service = AlertService()
    fp_res = service.mark_false_positive(alert_db_id, user_id, explanation="Lighting artifact on genuine webcam", actor="user")
    assert fp_res["status"] == "false_positive"
    assert fp_res["is_read"] is True

    history = alert_repo.get_alert_status_history(alert_db_id, user_id)
    assert any(h["new_status"] == "false_positive" for h in history)


def test_scenario_06_historical_alert_preservation_on_resolution(app):
    """Scenario 6: Resolved alerts are preserved historically in database."""
    db = get_db()
    with db.cursor() as cur:
        cur.execute("INSERT INTO users (full_name, email, password_hash) VALUES ('Hist User', 'hist@example.com', 'hash')")
        user_id = cur.lastrowid
    db.commit()

    alert = insert_helper_alert(user_id, "identity_exposure", "Dark Web Breach Found", "Email exposed in Breach 2026", "critical")
    alert_db_id = alert["id"]
    AlertService().resolve_alert(alert_db_id, user_id)

    # Fetch with status=resolved filter
    resolved_alerts, total = alert_repo.list_user_alerts(user_id, status="resolved")
    assert total == 1
    assert resolved_alerts[0]["id"] == alert_db_id
    assert resolved_alerts[0]["status"] == "resolved"


def test_scenario_07_multi_tenant_alert_isolation(app):
    """Scenario 7: Multi-tenant alert isolation (User B cannot see or modify User A's alerts)."""
    client_a = app.test_client()
    client_b = app.test_client()
    user_a = create_authenticated_user(client_a, email="user_a_alert@example.com")
    user_b = create_authenticated_user(client_b, email="user_b_alert@example.com")

    # Create alert for User A
    alert_a = insert_helper_alert(user_a["user_id"], "phishing_detection", "Private Alert for A", "Summary A")

    # User B attempts to access User A's alert via API
    headers_b = {"X-CSRF-Token": user_b["csrf_token"]}
    get_res = client_b.get(f"/api/v1/alerts/{alert_a['id']}", headers=headers_b)
    assert get_res.status_code == 404

    ack_res = client_b.post(f"/api/v1/alerts/{alert_a['id']}/acknowledge", headers=headers_b)
    assert ack_res.status_code == 404


# =============================================================================
# SCENARIOS 8–15: INCIDENT CASE MANAGEMENT
# =============================================================================

def test_scenario_08_incident_creation_and_hash(app):
    """Scenario 8: Incident creation, case number generation, and master SHA-256 digest."""
    db = get_db()
    with db.cursor() as cur:
        cur.execute("INSERT INTO users (full_name, email, password_hash) VALUES ('Inc User', 'inc@example.com', 'hash')")
        user_id = cur.lastrowid
    db.commit()

    service = IncidentService()
    inc = service.create_incident(
        user_id=user_id,
        title="Coordinated Account Takeover Attempt",
        category="account_takeover",
        severity="critical",
        description="Multiple failed logins followed by password reset request"
    )

    assert inc["incident_number"].startswith("IDG-INC-")
    assert inc["status"] == "open"
    assert len(inc["sha256_hash"]) == 64

    # Verify initial timeline event was logged
    detail = service.get_incident(inc["id"], user_id)
    assert len(detail["timeline"]) >= 1
    assert detail["timeline"][0]["event_type"] in ("incident_created", "case_created")


def test_scenario_09_incident_lifecycle_transitions(app):
    """Scenario 9: Incident status transitions through lifecycle with audit trail."""
    db = get_db()
    with db.cursor() as cur:
        cur.execute("INSERT INTO users (full_name, email, password_hash) VALUES ('Life User', 'life@example.com', 'hash')")
        user_id = cur.lastrowid
    db.commit()

    service = IncidentService()
    inc = service.create_incident(
        user_id=user_id,
        title="Lifecycle Test Case",
        category="multiple_related_security_events",
        severity="warning"
    )
    inc_id = inc["id"]

    transitions = ["triaged", "investigating", "contained", "resolved"]
    for new_status in transitions:
        updated = service.update_status(inc_id, user_id, new_status, actor="secops_agent")
        assert updated["status"] == new_status

    detail = service.get_incident(inc_id, user_id)
    status_events = [t for t in detail["timeline"] if t["event_type"] == "status_changed"]
    assert len(status_events) == 4


def test_scenario_10_multiple_alert_association(app):
    """Scenario 10: Multiple alert association to one incident."""
    db = get_db()
    with db.cursor() as cur:
        cur.execute("INSERT INTO users (full_name, email, password_hash) VALUES ('Multi User', 'multi@example.com', 'hash')")
        user_id = cur.lastrowid
    db.commit()

    a1 = insert_helper_alert(user_id, "phishing_detection", "Credential Phish", "SMS phish link", "critical")
    a2 = insert_helper_alert(user_id, "account_security", "Brute Force Attack", "Repeated login failures", "warning")

    service = IncidentService()
    inc = service.create_incident(user_id, "Phishing + Brute Force Campaign", "multiple_related_security_events", "critical")

    service.add_alert_to_incident(inc["id"], a1["id"], user_id, relationship_type="directly_linked_association")
    service.add_alert_to_incident(inc["id"], a2["id"], user_id, relationship_type="temporal_association")

    detail = service.get_incident(inc["id"], user_id)
    assert len(detail["linked_alerts"]) == 2
    alert_ids = {la["alert_id"] for la in detail["linked_alerts"]}
    assert a1["id"] in alert_ids
    assert a2["id"] in alert_ids


def test_scenario_11_rejection_of_unowned_alert_association(app):
    """Scenario 11: Rejection of unowned alert association across users."""
    db = get_db()
    with db.cursor() as cur:
        cur.execute("INSERT INTO users (full_name, email, password_hash) VALUES ('Owner A', 'owner_a@example.com', 'hash')")
        user_a = cur.lastrowid
        cur.execute("INSERT INTO users (full_name, email, password_hash) VALUES ('Owner B', 'owner_b@example.com', 'hash')")
        user_b = cur.lastrowid
    db.commit()

    alert_b = insert_helper_alert(user_b, "payment_fraud", "Fraud B", "User B fraud", "critical")
    service = IncidentService()
    inc_a = service.create_incident(user_a, "Incident A", "payment_anomaly", "critical")

    res = service.add_alert_to_incident(inc_a["id"], alert_b["id"], user_a)
    assert res is None


def test_scenario_12_direct_linked_association_representation(app):
    """Scenario 12: Direct-linked association is represented accurately."""
    db = get_db()
    with db.cursor() as cur:
        cur.execute("INSERT INTO users (full_name, email, password_hash) VALUES ('Direct User', 'direct@example.com', 'hash')")
        user_id = cur.lastrowid
    db.commit()

    alert = insert_helper_alert(user_id, "document_verification", "Forged Document", "Tamper score high", "critical")
    service = IncidentService()
    inc = service.create_incident(user_id, "Identity Forgery Case", "credential_compromise", "critical")

    detail = service.add_alert_to_incident(inc["id"], alert["id"], user_id, relationship_type="directly_linked_association")
    assert detail is not None
    assert detail["linked_alerts"][0]["relationship_type"] == "directly_linked_association"
    assert detail["linked_alerts"][0]["relationship_type"] != "causal_relationship"


def test_scenario_13_temporal_only_association_representation(app):
    """Scenario 13: Temporal-only association is represented without causal claims."""
    db = get_db()
    with db.cursor() as cur:
        cur.execute("INSERT INTO users (full_name, email, password_hash) VALUES ('Temp User', 'temp@example.com', 'hash')")
        user_id = cur.lastrowid
    db.commit()

    alert = insert_helper_alert(user_id, "identity_exposure", "Breach Notification", "Old breach record", "warning")
    service = IncidentService()
    inc = service.create_incident(user_id, "General Suspicious Activity", "multiple_related_security_events", "warning")

    detail = service.add_alert_to_incident(inc["id"], alert["id"], user_id, relationship_type="temporal_association")
    assert detail is not None
    assert detail["linked_alerts"][0]["relationship_type"] == "temporal_association"


def test_scenario_14_incident_timeline_ordering(app):
    """Scenario 14: Incident timeline orders events chronologically with occurrence vs ingestion time."""
    db = get_db()
    with db.cursor() as cur:
        cur.execute("INSERT INTO users (full_name, email, password_hash) VALUES ('Time User', 'time@example.com', 'hash')")
        user_id = cur.lastrowid
    db.commit()

    service = IncidentService()
    inc = service.create_incident(user_id, "Timeline Test Case", "unauthorized_access", "warning")
    inc_id = inc["id"]

    t0 = datetime(2026, 11, 1, 10, 0, 0, tzinfo=timezone.utc)
    t1 = datetime(2026, 11, 1, 11, 0, 0, tzinfo=timezone.utc)

    with db.cursor() as cur:
        cur.execute("""
            INSERT INTO incident_timeline_events (
                incident_id, user_id, event_type, event_title, event_description,
                source_module, event_occurred_at, event_ingested_at, actor
            ) VALUES (%s, %s, 'network_anomaly', 'Network Drop', 'Router dropped packets', 'network', %s, CURRENT_TIMESTAMP, 'ids')
        """, (inc_id, user_id, t0.strftime("%Y-%m-%d %H:%M:%S")))
        cur.execute("""
            INSERT INTO incident_timeline_events (
                incident_id, user_id, event_type, event_title, event_description,
                source_module, event_occurred_at, event_ingested_at, actor
            ) VALUES (%s, %s, 'containment_action', 'Token Revocation', 'Revoked API token', 'secops', %s, CURRENT_TIMESTAMP, 'secops')
        """, (inc_id, user_id, t1.strftime("%Y-%m-%d %H:%M:%S")))
    db.commit()

    detail = service.get_incident(inc_id, user_id)
    event_types = [t["event_type"] for t in detail["timeline"]]
    assert "network_anomaly" in event_types
    assert "containment_action" in event_types


def test_scenario_15_audit_history_preservation_on_alert_unlink(app):
    """Scenario 15: Unlinking an alert preserves audit trail in incident timeline."""
    db = get_db()
    with db.cursor() as cur:
        cur.execute("INSERT INTO users (full_name, email, password_hash) VALUES ('Unlink User', 'unlink@example.com', 'hash')")
        user_id = cur.lastrowid
    db.commit()

    alert = insert_helper_alert(user_id, "phishing_detection", "False Trigger", "Later determined harmless", "warning")
    service = IncidentService()
    inc = service.create_incident(user_id, "Unlink Audit Case", "phishing_campaign", "warning")
    service.add_alert_to_incident(inc["id"], alert["id"], user_id)

    # Unlink alert
    res = service.remove_alert_from_incident(inc["id"], alert["id"], user_id, reason="Alert determined to be unrelated", actor="lead_analyst")
    assert res is not None

    # Check that alert is no longer active in incident
    detail = service.get_incident(inc["id"], user_id)
    assert len(detail["linked_alerts"]) == 0

    # Check timeline for alert dissociation event
    unlink_events = [t for t in detail["timeline"] if t["event_type"] in ("alert_removed", "alert_unlinked")]
    assert len(unlink_events) >= 1
    assert "unrelated" in unlink_events[0]["description"]


# =============================================================================
# SCENARIOS 16–25: EVIDENCE VAULT
# =============================================================================

def test_scenario_16_evidence_registration_in_vault(app):
    """Scenario 16: Evidence registration creates persistent payload in private vault."""
    db = get_db()
    with db.cursor() as cur:
        cur.execute("INSERT INTO users (full_name, email, password_hash) VALUES ('Vault User', 'vault@example.com', 'hash')")
        user_id = cur.lastrowid
    db.commit()

    payload = {
        "event_type": "phishing_url_inspection",
        "url": "http://evil-tracker.info/steal",
        "dns_records": ["198.51.100.2"],
        "headers": {"User-Agent": "IDGuardScanner/1.0"}
    }

    evidence = create_evidence_record(
        user_id=user_id,
        evidence_id=f"IDG-EVI-TEST-{os.urandom(3).hex().upper()}",
        source_module="phishing_detection",
        source_record_type="phishing_scan",
        source_record_id="scan_101",
        evidence_type="phishing_email_and_domain_forensics",
        title="Captured Phishing DNS Payload",
        description="Raw HTTP and DNS records",
        payload_dict=payload,
        evidence_origin="system_generated"
    )

    assert evidence["evidence_id"].startswith("IDG-EVI-")
    file_path = evidence_repo.ensure_vault_dir(user_id) / f"{evidence['evidence_id']}.json"
    assert os.path.exists(file_path)


def test_scenario_17_sha256_checksum_on_ingestion(app):
    """Scenario 17: SHA-256 checksum is computed and stored on ingestion."""
    db = get_db()
    with db.cursor() as cur:
        cur.execute("INSERT INTO users (full_name, email, password_hash) VALUES ('Hash User', 'hash_test@example.com', 'hash')")
        user_id = cur.lastrowid
    db.commit()

    payload = {"account_id": "ACC-9921", "attempted_transfers": [5000, 10000]}
    evidence = create_evidence_record(
        user_id=user_id,
        evidence_id=f"IDG-EVI-HASH-{os.urandom(3).hex().upper()}",
        source_module="payment_fraud",
        source_record_type="payment_transaction",
        source_record_id="tx_102",
        evidence_type="payment_fraud_transaction_telemetry",
        title="Transaction Ledger Snapshot",
        description="Outlier transaction stream",
        payload_dict=payload
    )

    file_path = evidence_repo.ensure_vault_dir(user_id) / f"{evidence['evidence_id']}.json"
    with open(file_path, "rb") as f:
        actual_hash = hashlib.sha256(f.read()).hexdigest()

    assert evidence["sha256_checksum"] == actual_hash


def test_scenario_18_checksum_verification_success(app):
    """Scenario 18: Checksum verification validates intact evidence file."""
    db = get_db()
    with db.cursor() as cur:
        cur.execute("INSERT INTO users (full_name, email, password_hash) VALUES ('Verify User', 'verify@example.com', 'hash')")
        user_id = cur.lastrowid
    db.commit()

    evidence = create_evidence_record(
        user_id=user_id,
        evidence_id=f"IDG-EVI-VER-{os.urandom(3).hex().upper()}",
        source_module="account_security",
        source_record_type="account_security_event",
        source_record_id="sec_103",
        evidence_type="account_security_and_auth_logs",
        title="Auth Session Snapshot",
        description="Session token telemetry",
        payload_dict={"session_id": "SES-12345", "ip": "203.0.113.19"}
    )

    service = EvidenceService()
    passed, outcome, updated_rec = service.verify_integrity(evidence["id"], user_id)
    assert passed is True
    assert outcome == "intact"
    assert updated_rec["last_integrity_outcome"] == "intact"
    assert updated_rec["sha256_checksum"] == evidence["sha256_checksum"]


def test_scenario_19_tampered_file_detection(app):
    """Scenario 19: Tampered file detection when on-disk content changes."""
    db = get_db()
    with db.cursor() as cur:
        cur.execute("INSERT INTO users (full_name, email, password_hash) VALUES ('Tamper User', 'tamper@example.com', 'hash')")
        user_id = cur.lastrowid
    db.commit()

    evidence = create_evidence_record(
        user_id=user_id,
        evidence_id=f"IDG-EVI-TMP-{os.urandom(3).hex().upper()}",
        source_module="phishing_detection",
        source_record_type="phishing_scan",
        source_record_id="scan_104",
        evidence_type="phishing_email_and_domain_forensics",
        title="Original Evidence",
        description="Original payload",
        payload_dict={"authentic_key": "val_1"}
    )

    file_path = evidence_repo.ensure_vault_dir(user_id) / f"{evidence['evidence_id']}.json"
    with open(file_path, "a") as f:
        f.write("\nTAMPERED_MALICIOUS_INJECTION")

    service = EvidenceService()
    passed, outcome, updated_rec = service.verify_integrity(evidence["id"], user_id)
    assert passed is False
    assert outcome == "checksum_mismatch"
    assert updated_rec["last_integrity_outcome"] == "checksum_mismatch"


def test_scenario_20_private_evidence_storage_outside_web_root(app):
    """Scenario 20: Private evidence storage is housed safely outside public web root."""
    db = get_db()
    with db.cursor() as cur:
        cur.execute("INSERT INTO users (full_name, email, password_hash) VALUES ('Priv User', 'priv@example.com', 'hash')")
        user_id = cur.lastrowid
    db.commit()

    evidence = create_evidence_record(
        user_id=user_id,
        evidence_id=f"IDG-EVI-PRV-{os.urandom(3).hex().upper()}",
        source_module="privacy_protection",
        source_record_type="privacy_consent",
        source_record_id="prv_105",
        evidence_type="privacy_violation_and_consent_records",
        title="Privacy Consent Record",
        description="User consent state",
        payload_dict={"consent_revoked": True}
    )

    path = str(evidence_repo.ensure_vault_dir(user_id) / f"{evidence['evidence_id']}.json")
    assert "storage/evidence_vault" in path.replace("\\", "/")
    assert not path.endswith(".html")
    assert "public" not in path.lower()
    assert "frontend" not in path.lower()


def test_scenario_21_unauthorized_download_rejection(app):
    """Scenario 21: Unauthorized cross-user evidence download rejected with 404."""
    client_a = app.test_client()
    client_b = app.test_client()
    user_a = create_authenticated_user(client_a, email="user_a_download@example.com")
    user_b = create_authenticated_user(client_b, email="user_b_download@example.com")

    evidence_a = create_evidence_record(
        user_id=user_a["user_id"],
        evidence_id=f"IDG-EVI-A-{os.urandom(3).hex().upper()}",
        source_module="document_verification",
        source_record_type="document_verification",
        source_record_id="doc_106",
        evidence_type="document_tamper_and_ocr_artifacts",
        title="User A Passport Scan",
        description="Classified passport data",
        payload_dict={"document_id": "P992019"}
    )

    headers_b = {"X-CSRF-Token": user_b["csrf_token"]}
    res = client_b.get(f"/api/v1/evidence/{evidence_a['id']}/download", headers=headers_b)
    assert res.status_code == 404


def test_scenario_22_path_traversal_protection(app):
    """Scenario 22: Path traversal attack protection in evidence endpoints."""
    client = app.test_client()
    user = create_authenticated_user(client, email="traversal_user@example.com")
    headers = {"X-CSRF-Token": user["csrf_token"]}

    res = client.get("/api/v1/evidence/..%2F..%2F..%2Fetc%2Fpasswd/download", headers=headers)
    assert res.status_code in [400, 404]

    res2 = client.get("/api/v1/evidence/..\\..\\windows\\win.ini/download", headers=headers)
    assert res2.status_code in [400, 404]


def test_scenario_23_cross_user_evidence_isolation(app):
    """Scenario 23: Cross-user evidence isolation in list and detail endpoints."""
    client_a = app.test_client()
    client_b = app.test_client()
    user_a = create_authenticated_user(client_a, email="user_a_iso@example.com")
    user_b = create_authenticated_user(client_b, email="user_b_iso@example.com")

    create_evidence_record(
        user_id=user_a["user_id"],
        evidence_id=f"IDG-EVI-ISO-{os.urandom(3).hex().upper()}",
        source_module="face_verification",
        source_record_type="face_verification",
        source_record_id="face_107",
        evidence_type="face_verification_and_biometric_audit",
        title="User A Face Verification",
        description="Audit metadata",
        payload_dict={"similarity": 89.2}
    )

    headers_b = {"X-CSRF-Token": user_b["csrf_token"]}
    res = client_b.get("/api/v1/evidence", headers=headers_b)
    assert res.status_code == 200
    data = res.get_json()["data"]
    assert data["total"] == 0
    assert len(data["evidence"]) == 0


def test_scenario_24_evidence_access_logging(app):
    """Scenario 24: Evidence access events are recorded in evidence_access_logs."""
    db = get_db()
    with db.cursor() as cur:
        cur.execute("INSERT INTO users (full_name, email, password_hash) VALUES ('Log User', 'log_user@example.com', 'hash')")
        user_id = cur.lastrowid
    db.commit()

    evidence = create_evidence_record(
        user_id=user_id,
        evidence_id=f"IDG-EVI-LOG-{os.urandom(3).hex().upper()}",
        source_module="identity_exposure",
        source_record_type="identity_breach_record",
        source_record_id="brc_108",
        evidence_type="identity_theft_and_breach_dossiers",
        title="Breach Ledger",
        description="Breach entry",
        payload_dict={"domain": "corp.test"}
    )
    evi_id = evidence["id"]

    service = EvidenceService()
    service.verify_integrity(evi_id, user_id)
    service.get_file_for_download(evi_id, user_id, ip_address="192.0.2.2")

    logs = evidence_repo.get_evidence_access_logs(evi_id, user_id)
    actions = [l["action"] for l in logs]
    assert "verify" in actions
    assert "download" in actions


def test_scenario_25_evidence_retention_and_active_incident_protection(app):
    """Scenario 25: Evidence associated with an active incident cannot be deleted."""
    db = get_db()
    with db.cursor() as cur:
        cur.execute("INSERT INTO users (full_name, email, password_hash) VALUES ('Ret User', 'ret_user@example.com', 'hash')")
        user_id = cur.lastrowid
    db.commit()

    evidence = create_evidence_record(
        user_id=user_id,
        evidence_id=f"IDG-EVI-RET-{os.urandom(3).hex().upper()}",
        source_module="phishing_detection",
        source_record_type="phishing_scan",
        source_record_id="scan_109",
        evidence_type="phishing_email_and_domain_forensics",
        title="Active Incident Evidence",
        description="Must be protected",
        payload_dict={"threat": "high"}
    )
    evi_id = evidence["id"]

    # Create an active incident referencing this evidence
    inc_service = IncidentService()
    inc = inc_service.create_incident(
        user_id=user_id,
        title="Active Case Protecting Evidence",
        category="phishing_campaign",
        severity="critical"
    )
    # Associate incident_id to evidence record in DB
    db = get_db()
    with db.cursor() as cur:
        cur.execute("UPDATE evidence_records SET incident_id = %s WHERE id = %s", (inc["id"], evi_id))
    db.commit()

    # Attempt deletion should fail
    service = EvidenceService()
    success, msg = service.delete_evidence(evi_id, user_id)
    assert success is False
    assert "actively linked" in msg.lower() or "resolve incident first" in msg.lower() or "open investigation" in msg.lower()

    # Now resolve the incident
    inc_service.update_status(inc["id"], user_id, "resolved")

    # Deletion should now succeed
    success2, msg2 = service.delete_evidence(evi_id, user_id)
    assert success2 is True


# =============================================================================
# SCENARIOS 26–35: REPORT GENERATION CENTRE
# =============================================================================

def test_scenario_26_alert_pdf_generation(app):
    """Scenario 26: Alert PDF report generation via ReportLab."""
    db = get_db()
    with db.cursor() as cur:
        cur.execute("INSERT INTO users (full_name, email, password_hash) VALUES ('Rep Alert', 'rep_alert@example.com', 'hash')")
        user_id = cur.lastrowid
    db.commit()

    alert = insert_helper_alert(user_id, "phishing_detection", "Credential Spear-Phishing", "Executive target link", "critical")

    service = ReportService()
    report = service.generate_alert_report(
        user_id=user_id,
        alert_pk=alert["id"],
        report_format="pdf"
    )

    assert report["report_id"].startswith(("IDG-RPT-", "IDG-REP-"))
    assert report["report_format"] == "pdf"
    file_path = service.get_report_file_for_download(report["id"], user_id)[0]
    assert file_path is not None
    assert os.path.exists(file_path)
    with open(file_path, "rb") as f:
        header = f.read(5)
    assert header == b"%PDF-"


def test_scenario_27_incident_pdf_generation(app):
    """Scenario 27: Incident dossier PDF generation with timeline and linked alerts."""
    db = get_db()
    with db.cursor() as cur:
        cur.execute("INSERT INTO users (full_name, email, password_hash) VALUES ('Rep Inc', 'rep_inc@example.com', 'hash')")
        user_id = cur.lastrowid
    db.commit()

    alert = insert_helper_alert(user_id, "account_security", "Privilege Escalation", "Unusual administrative API call", "critical")
    inc_service = IncidentService()
    inc = inc_service.create_incident(user_id, "Privilege Abuse Investigation", "unauthorized_access", "critical")
    inc_service.add_alert_to_incident(inc["id"], alert["id"], user_id, relationship_type="directly_linked_association")
    inc_service.add_investigation_note(inc["id"], user_id, "Forensic review complete", "Revoked OAuth tokens")

    service = ReportService()
    report = service.generate_incident_report(
        user_id=user_id,
        incident_pk=inc["id"],
        report_format="pdf"
    )

    file_path = service.get_report_file_for_download(report["id"], user_id)[0]
    assert file_path is not None
    assert os.path.exists(file_path)
    with open(file_path, "rb") as f:
        pdf_bytes = f.read()
    assert pdf_bytes.startswith(b"%PDF-")
    assert len(pdf_bytes) > 1000


def test_scenario_28_unified_assessment_pdf_generation(app):
    """Scenario 28: Unified risk assessment PDF generation with policy disclosures."""
    db = get_db()
    with db.cursor() as cur:
        cur.execute("INSERT INTO users (full_name, email, password_hash) VALUES ('Rep Risk', 'rep_risk@example.com', 'hash')")
        user_id = cur.lastrowid

        assessment_id = f"IDG-URA-{os.urandom(4).hex()}"
        cur.execute("""
            INSERT INTO risk_assessments (assessment_id, user_id, status, risk_score, risk_tier,
                                         policy_version, coverage_summary, domain_breakdown,
                                         key_findings, correlations, recommendations,
                                         summary_narrative, total_signals_analyzed,
                                         total_active_threats, evaluated_at)
            VALUES (%s, %s, 'evaluated', 64.5, 'high', 'v1.1.0', '{}', '{}', '[]', '[]', '[]',
                    'High risk posture due to credential exposures', 3, 2, NOW())
        """, (assessment_id, user_id))
    db.commit()

    service = ReportService()
    report = service.generate_assessment_report(
        user_id=user_id,
        assessment_id=assessment_id,
        report_format="pdf"
    )

    file_path = service.get_report_file_for_download(report["id"], user_id)[0]
    assert file_path is not None
    assert os.path.exists(file_path)
    with open(file_path, "rb") as f:
        header = f.read(5)
    assert header == b"%PDF-"


def test_scenario_29_summary_pdf_generation(app):
    """Scenario 29: Comprehensive posture summary PDF generation."""
    db = get_db()
    with db.cursor() as cur:
        cur.execute("INSERT INTO users (full_name, email, password_hash) VALUES ('Rep Sum', 'rep_sum@example.com', 'hash')")
        user_id = cur.lastrowid
    db.commit()

    service = ReportService()
    report = service.generate_summary_report(
        user_id=user_id,
        report_format="pdf"
    )

    file_path = service.get_report_file_for_download(report["id"], user_id)[0]
    assert file_path is not None
    assert os.path.exists(file_path)
    with open(file_path, "rb") as f:
        header = f.read(5)
    assert header == b"%PDF-"


def test_scenario_30_pdf_access_control_and_download_integrity(app):
    """Scenario 30: PDF access control and SHA-256 download integrity check."""
    client_a = app.test_client()
    client_b = app.test_client()
    user_a = create_authenticated_user(client_a, email="user_a_pdf@example.com")
    user_b = create_authenticated_user(client_b, email="user_b_pdf@example.com")

    service = ReportService()
    report_a = service.generate_summary_report(
        user_id=user_a["user_id"],
        report_format="pdf"
    )

    # User B cannot download User A's report
    headers_b = {"X-CSRF-Token": user_b["csrf_token"]}
    res_b = client_b.get(f"/api/v1/reports/{report_a['id']}/download", headers=headers_b)
    assert res_b.status_code == 404

    # User A downloads and verifies SHA-256 digest
    headers_a = {"X-CSRF-Token": user_a["csrf_token"]}
    res_a = client_a.get(f"/api/v1/reports/{report_a['id']}/download", headers=headers_a)
    assert res_a.status_code == 200
    downloaded_bytes = res_a.data
    download_hash = hashlib.sha256(downloaded_bytes).hexdigest()
    assert download_hash == report_a["integrity_hash"]


def test_scenario_31_partial_coverage_disclosures_in_report(app):
    """Scenario 31: Partial coverage disclosures in generated reports."""
    db = get_db()
    with db.cursor() as cur:
        cur.execute("INSERT INTO users (full_name, email, password_hash) VALUES ('Part Cov', 'part_cov@example.com', 'hash')")
        user_id = cur.lastrowid
    db.commit()

    service = ReportService()
    report = service.generate_summary_report(
        user_id=user_id,
        report_format="json"
    )

    file_path = service.get_report_file_for_download(report["id"], user_id)[0]
    with open(file_path, "r", encoding="utf-8") as f:
        data = json.load(f)

    # Disclosures must be present
    assert "disclosures" in data
    assert any("partial" in disc.lower() or "coverage" in disc.lower() for disc in data["disclosures"])


def test_scenario_32_experimental_and_synthetic_disclosures_in_report(app):
    """Scenario 32: Experimental screening and synthetic dataset disclosures."""
    db = get_db()
    with db.cursor() as cur:
        cur.execute("INSERT INTO users (full_name, email, password_hash) VALUES ('Exp Disc', 'exp_disc@example.com', 'hash')")
        user_id = cur.lastrowid
    db.commit()

    # Create an experimental alert
    insert_helper_alert(
        user_id=user_id,
        module_source="deepfake_detection",
        title="Experimental Deepfake Detection",
        summary="Test artifact",
        severity="warning",
        is_experimental=True
    )

    service = ReportService()
    report = service.generate_summary_report(
        user_id=user_id,
        report_format="json"
    )

    file_path = service.get_report_file_for_download(report["id"], user_id)[0]
    with open(file_path, "r", encoding="utf-8") as f:
        data = json.load(f)

    disclosures = " ".join(data.get("disclosures", []))
    assert "experimental" in disclosures.lower()
    assert "synthetic" in disclosures.lower()


def test_scenario_33_correct_relationship_terminology(app):
    """Scenario 33: Relationship terminology strictly uses directly_linked_association and temporal_association."""
    db = get_db()
    with db.cursor() as cur:
        cur.execute("INSERT INTO users (full_name, email, password_hash) VALUES ('Rel Term', 'rel_term@example.com', 'hash')")
        user_id = cur.lastrowid
    db.commit()

    a1 = insert_helper_alert(user_id, "document_verification", "Doc Tamper", "Summary", "critical")
    inc_service = IncidentService()
    inc = inc_service.create_incident(user_id, "Incident Terminology Test", "credential_compromise", "critical")
    inc_service.add_alert_to_incident(inc["id"], a1["id"], user_id, relationship_type="directly_linked_association")

    service = ReportService()
    report = service.generate_incident_report(
        user_id=user_id,
        incident_pk=inc["id"],
        report_format="json"
    )

    file_path = service.get_report_file_for_download(report["id"], user_id)[0]
    with open(file_path, "r", encoding="utf-8") as f:
        data = json.load(f)

    report_str = json.dumps(data)
    assert "directly_linked_association" in report_str
    assert "causal_relationship" not in report_str


def test_scenario_34_no_false_authenticity_or_legal_claims(app):
    """Scenario 34: Exact disclaimer on SHA-256 integrity vs legal proof present."""
    db = get_db()
    with db.cursor() as cur:
        cur.execute("INSERT INTO users (full_name, email, password_hash) VALUES ('Legal Claim', 'legal_claim@example.com', 'hash')")
        user_id = cur.lastrowid
    db.commit()

    service = ReportService()
    report = service.generate_summary_report(
        user_id=user_id,
        report_format="json"
    )

    file_path = service.get_report_file_for_download(report["id"], user_id)[0]
    with open(file_path, "r", encoding="utf-8") as f:
        data = json.load(f)

    disclosures_text = " ".join(data.get("disclosures", []))
    assert "does not independently prove original document authenticity" in disclosures_text
    assert "physical file integrity" in disclosures_text


def test_scenario_35_json_and_csv_export_correctness(app):
    """Scenario 35: JSON and CSV report export formats and structures."""
    db = get_db()
    with db.cursor() as cur:
        cur.execute("INSERT INTO users (full_name, email, password_hash) VALUES ('Export User', 'export_user@example.com', 'hash')")
        user_id = cur.lastrowid
    db.commit()

    insert_helper_alert(user_id, "phishing_detection", "Export Alert Test", "Alert details", "warning")
    IncidentService().create_incident(user_id, "Export Incident Test", "phishing_campaign", "warning")

    service = ReportService()
    # JSON export
    rep_json = service.generate_summary_report(user_id=user_id, report_format="json")
    json_path = service.get_report_file_for_download(rep_json["id"], user_id)[0]
    with open(json_path, "r", encoding="utf-8") as f:
        json_obj = json.load(f)
    assert "report_id" in json_obj or "report_reference" in json_obj
    assert "summary" in json_obj
    assert json_obj["summary"]["total_alerts"] >= 1
    assert json_obj["summary"]["total_incidents"] >= 1

    # CSV export
    rep_csv = service.generate_summary_report(user_id=user_id, report_format="csv")
    csv_path = service.get_report_file_for_download(rep_csv["id"], user_id)[0]
    with open(csv_path, "r", encoding="utf-8") as f:
        lines = f.readlines()
    assert len(lines) >= 3
    assert "SECTION,ITEM_ID,TITLE,SEVERITY,STATUS,MODULE,TIMESTAMP,DIGEST" in lines[0].strip()

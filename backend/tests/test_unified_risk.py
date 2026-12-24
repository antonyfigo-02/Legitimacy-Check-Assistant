"""
IDGuard Unified Explainable AI Risk Assessment Engine Test Suite (Milestone 13 - Module 09)
Comprehensive validation covering:
1. All 8 module adapters (Account Security, Payment, Identity, Phishing, Document, Face, Deepfake, Privacy).
2. OCR quality safeguard (extraction noise != forgery).
3. Biometric measurement direction (higher similarity is safer).
4. Experimental deepfake screening label and limitations.
5. Strict exclusion of synthetic/demo breach data from risk scores.
6. Privacy rights preparation (DPDP 2027) not penalized as statutory violations.
7. Freshness policy, aging, degradation (40% at 90d), and historical exclusion (180d).
8. Cross-module explainable correlation rules (CR-DOC-FACE, CR-PHISH-ATO, CR-BREACH-ATO, CR-PAY-ATO, CR-MULTI-IDENTITY).
9. Temporal window enforcement and window expiration.
10. Three-state evaluation: 'insufficient_data' (risk_score = None), 'partial', and 'evaluated'.
11. Verified zero-risk score semantics.
12. Repeated assessment stability and deduplication.
13. Strict multi-tenant user isolation.
14. Threat alert dispatch with duplicate suppression and zero synthetic alerts.
15. REST API endpoints, CSRF protection, and history/detail retrieval.
"""
import pytest
import json
import uuid
from datetime import datetime, timezone, timedelta

from app.db import get_db
from app.services.unified_risk_service import UnifiedRiskService
from app.services import unified_risk_repository as risk_repo


@pytest.fixture(autouse=True)
def app_context(app):
    """Ensures application context is active for all repository and service calls."""
    with app.app_context():
        yield


def register_and_login(client, email="risk_user@example.com", password="Password123!"):
    """Helper to register and log in a test user."""
    client.post("/api/v1/auth/register", json={
        "full_name": "Risk User",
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
        "client": client
    }


# =============================================================================
# Database Insertion Helpers (Strict schema compliance)
# =============================================================================

def insert_test_document(conn, user_id, doc_type="passport", auth_status="verified", risk_level="low",
                         confidence=95.0, ocr_quality=90.0, tamper_score=0.0,
                         indicators=None, file_hash="sha256_mock_doc", created_at=None):
    with conn.cursor() as cur:
        if created_at:
            cur.execute("""
                INSERT INTO document_verifications (
                    user_id, document_type, verification_profile, document_file_name,
                    file_format, file_size_bytes, file_sha256, ocr_extracted_fields,
                    authenticity_status, risk_level, confidence_score, ocr_quality_score,
                    tamper_artifact_score, consistency_checks, alteration_indicators,
                    explanation, created_at
                ) VALUES (
                    %s, %s, 'identity', 'doc.pdf',
                    'pdf', 1024, %s, '{}',
                    %s, %s, %s, %s,
                    %s, '[]', %s,
                    'Document explanation', %s
                );
            """, (user_id, doc_type, file_hash, auth_status, risk_level, confidence, ocr_quality, tamper_score,
                  json.dumps(indicators or []), created_at.strftime("%Y-%m-%d %H:%M:%S")))
        else:
            cur.execute("""
                INSERT INTO document_verifications (
                    user_id, document_type, verification_profile, document_file_name,
                    file_format, file_size_bytes, file_sha256, ocr_extracted_fields,
                    authenticity_status, risk_level, confidence_score, ocr_quality_score,
                    tamper_artifact_score, consistency_checks, alteration_indicators,
                    explanation
                ) VALUES (
                    %s, %s, 'identity', 'doc.pdf',
                    'pdf', 1024, %s, '{}',
                    %s, %s, %s, %s,
                    %s, '[]', %s,
                    'Document explanation'
                );
            """, (user_id, doc_type, file_hash, auth_status, risk_level, confidence, ocr_quality, tamper_score,
                  json.dumps(indicators or [])))
        doc_id = cur.lastrowid
        conn.commit()
    return doc_id


def insert_test_face(conn, user_id, doc_id=None, decision="match_candidate", verdict="match",
                     sim=0.90, threshold=0.36, created_at=None):
    with conn.cursor() as cur:
        if created_at:
            cur.execute("""
                INSERT INTO face_verifications (
                    user_id, document_verification_id, model_name, model_version, has_user_consent,
                    similarity_score, verdict, decision_outcome, threshold_used,
                    liveness_score, liveness_status, explanation, created_at
                ) VALUES (
                    %s, %s, 'yunet_sface', '2023mar_2021dec', 1,
                    %s, %s, %s, %s,
                    90.0, 'verified', 'Face comparison explanation', %s
                );
            """, (user_id, doc_id, sim, verdict, decision, threshold, created_at.strftime("%Y-%m-%d %H:%M:%S")))
        else:
            cur.execute("""
                INSERT INTO face_verifications (
                    user_id, document_verification_id, model_name, model_version, has_user_consent,
                    similarity_score, verdict, decision_outcome, threshold_used,
                    liveness_score, liveness_status, explanation
                ) VALUES (
                    %s, %s, 'yunet_sface', '2023mar_2021dec', 1,
                    %s, %s, %s, %s,
                    90.0, 'verified', 'Face comparison explanation'
                );
            """, (user_id, doc_id, sim, verdict, decision, threshold))
        face_id = cur.lastrowid
        conn.commit()
    return face_id


def insert_test_deepfake(conn, user_id, analysis_id=None, risk_class="low_suspicion", model_score=0.10, created_at=None):
    aid = analysis_id or f"df_{uuid.uuid4().hex[:12]}"
    with conn.cursor() as cur:
        if created_at:
            cur.execute("""
                INSERT INTO deepfake_analyses (
                    analysis_id, user_id, media_type, file_name, file_sha256,
                    manipulation_score, verdict, risk_classification, model_score,
                    confidence_score, spectral_indicators, explanation, created_at
                ) VALUES (
                    %s, %s, 'image', 'selfie.jpg', 'sha256_mock_df',
                    %s, 'uncertain', %s, %s,
                    90.0, '[]', 'Screening explanation', %s
                );
            """, (aid, user_id, model_score * 100, risk_class, model_score, created_at.strftime("%Y-%m-%d %H:%M:%S")))
        else:
            cur.execute("""
                INSERT INTO deepfake_analyses (
                    analysis_id, user_id, media_type, file_name, file_sha256,
                    manipulation_score, verdict, risk_classification, model_score,
                    confidence_score, spectral_indicators, explanation
                ) VALUES (
                    %s, %s, 'image', 'selfie.jpg', 'sha256_mock_df',
                    %s, 'uncertain', %s, %s,
                    90.0, '[]', 'Screening explanation'
                );
            """, (aid, user_id, model_score * 100, risk_class, model_score))
        conn.commit()


def insert_test_phishing(conn, user_id, scan_id=None, url="https://example.com", risk_score=85.0,
                         classification="Critical", severity="critical", created_at=None):
    sid = scan_id or f"pscan_{uuid.uuid4().hex[:12]}"
    with conn.cursor() as cur:
        if created_at:
            cur.execute("""
                INSERT INTO phishing_scans (
                    scan_id, user_id, input_type, target_hash, sanitized_input,
                    threat_category, risk_score, classification, severity,
                    indicators, recommended_actions, explanation, created_at
                ) VALUES (
                    %s, %s, 'url', 'mock_hash', %s,
                    'credential_harvesting', %s, %s, %s,
                    '[]', '[]', 'Phishing scan explanation', %s
                );
            """, (sid, user_id, url, risk_score, classification, severity, created_at.strftime("%Y-%m-%d %H:%M:%S")))
        else:
            cur.execute("""
                INSERT INTO phishing_scans (
                    scan_id, user_id, input_type, target_hash, sanitized_input,
                    threat_category, risk_score, classification, severity,
                    indicators, recommended_actions, explanation
                ) VALUES (
                    %s, %s, 'url', 'mock_hash', %s,
                    'credential_harvesting', %s, %s, %s,
                    '[]', '[]', 'Phishing scan explanation'
                );
            """, (sid, user_id, url, risk_score, classification, severity))
        conn.commit()


def insert_test_payment(conn, user_id, analysis_id=None, amount=500.0, currency="INR",
                        fraud_score=10.0, classification="low", status="cleared",
                        tx_timestamp=None, deleted_at=None, device_reference="dev_mock"):
    aid = analysis_id or f"tx_{uuid.uuid4().hex[:12]}"
    ts = tx_timestamp or datetime.now(timezone.utc)
    with conn.cursor() as cur:
        cur.execute("""
            INSERT INTO payment_transactions (
                analysis_id, user_id, transaction_reference, amount, currency,
                merchant, merchant_category, country_code, is_card_present,
                device_reference, channel, fraud_score, classification,
                status, transaction_timestamp, deleted_at
            ) VALUES (
                %s, %s, 'REF-MOCK-TX', %s, %s,
                'Merchant Store', 'retail', 'IN', 1,
                %s, 'card_not_present', %s, %s,
                %s, %s, %s
            );
        """, (aid, user_id, amount, currency, device_reference, fraud_score, classification, status,
              ts.strftime("%Y-%m-%d %H:%M:%S"),
              deleted_at.strftime("%Y-%m-%d %H:%M:%S") if deleted_at else None))
        conn.commit()


def insert_test_privacy(conn, user_id, score=20.0, tier="low", created_at=None):
    aid = f"pa_{uuid.uuid4().hex[:12]}"
    with conn.cursor() as cur:
        if created_at:
            cur.execute("""
                INSERT INTO privacy_assessments (
                    assessment_id, user_id, privacy_score, risk_tier,
                    findings, data_sources_evaluated, causal_factors, recommended_actions,
                    summary_narrative, created_at
                ) VALUES (
                    %s, %s, %s, %s,
                    '[]', '[]', '[]', '[]',
                    'Privacy summary narrative', %s
                );
            """, (aid, user_id, score, tier, created_at.strftime("%Y-%m-%d %H:%M:%S")))
        else:
            cur.execute("""
                INSERT INTO privacy_assessments (
                    assessment_id, user_id, privacy_score, risk_tier,
                    findings, data_sources_evaluated, causal_factors, recommended_actions,
                    summary_narrative
                ) VALUES (
                    %s, %s, %s, %s,
                    '[]', '[]', '[]', '[]',
                    'Privacy summary narrative'
                );
            """, (aid, user_id, score, tier))
        conn.commit()


def insert_test_monitored_identity(conn, user_id, email="test@example.com", label="Primary"):
    with conn.cursor() as cur:
        cur.execute("""
            INSERT INTO monitored_identities (
                user_id, asset_type, asset_value, label,
                verification_status, monitoring_consent
            ) VALUES (
                %s, 'email', %s, %s,
                'verified', 1
            );
        """, (user_id, email, label))
        mon_id = cur.lastrowid
        conn.commit()
    return mon_id


def insert_test_breach(conn, monitored_identity_id,
                       source_type="provider_verified",
                       provider="Verified Threat Feed",
                       breach_source="Enterprise Credential Dump",
                       data_classes=None,
                       severity="critical",
                       remediation="unresolved",
                       is_resolved=False,
                       created_at=None):
    exp_id = f"exp_{uuid.uuid4().hex[:12]}"
    d_classes = json.dumps(data_classes or ["passwords"])
    with conn.cursor() as cur:
        if created_at:
            cur.execute("""
                INSERT INTO identity_breach_records (
                    exposure_id, source_type, provider_name, monitored_identity_id,
                    breach_source, breach_date, exposed_data_classes, severity,
                    remediation_status, is_resolved, created_at
                ) VALUES (
                    %s, %s, %s, %s,
                    %s, '2026-08-15', %s, %s,
                    %s, %s, %s
                );
            """, (exp_id, source_type, provider, monitored_identity_id,
                  breach_source, d_classes, severity, remediation, is_resolved,
                  created_at.strftime("%Y-%m-%d %H:%M:%S")))
        else:
            cur.execute("""
                INSERT INTO identity_breach_records (
                    exposure_id, source_type, provider_name, monitored_identity_id,
                    breach_source, breach_date, exposed_data_classes, severity,
                    remediation_status, is_resolved
                ) VALUES (
                    %s, %s, %s, %s,
                    %s, '2026-08-15', %s, %s,
                    %s, %s
                );
            """, (exp_id, source_type, provider, monitored_identity_id,
                  breach_source, d_classes, severity, remediation, is_resolved))
        conn.commit()
    return exp_id


def insert_test_impersonation(conn, user_id, monitored_identity_id=None,
                              platform="LinkedIn",
                              url="https://linkedin.com/in/fake-user-profile",
                              status="investigating",
                              evidence="Impersonator notes",
                              created_at=None):
    rep_id = f"rep_imp_{uuid.uuid4().hex[:12]}"
    with conn.cursor() as cur:
        if created_at:
            cur.execute("""
                INSERT INTO impersonation_reports (
                    report_id, user_id, monitored_identity_id, target_platform,
                    impersonator_handle_url, evidence_notes, status, created_at
                ) VALUES (
                    %s, %s, %s, %s,
                    %s, %s, %s, %s
                );
            """, (rep_id, user_id, monitored_identity_id, platform, url, evidence, status,
                  created_at.strftime("%Y-%m-%d %H:%M:%S")))
        else:
            cur.execute("""
                INSERT INTO impersonation_reports (
                    report_id, user_id, monitored_identity_id, target_platform,
                    impersonator_handle_url, evidence_notes, status
                ) VALUES (
                    %s, %s, %s, %s,
                    %s, %s, %s
                );
            """, (rep_id, user_id, monitored_identity_id, platform, url, evidence, status))
        conn.commit()
    return rep_id


# =============================================================================
# 1. Module Adapter Unit & Safeguard Tests
# =============================================================================

def test_document_adapter_valid_document_no_tamper(app, client):
    """Valid document without alteration indicators contributes 0 risk points."""
    user = register_and_login(client, "doc_valid@example.com")
    conn = get_db()
    insert_test_document(conn, user["user_id"], auth_status="verified", risk_level="low", ocr_quality=92.0, tamper_score=5.0)

    service = UnifiedRiskService()
    signals, coverage = service._collect_document_signals(
        user["user_id"], datetime.now(timezone.utc), {"fresh_days": 30, "stale_days": 90}
    )
    assert coverage["status"] in ("evaluated", "evaluated_clean")
    assert coverage["actionable_count"] == 0
    assert len(signals) == 0


def test_document_adapter_tamper_flagged(app, client):
    """Altered/tampered document produces actionable signal with correct contribution and hash reference."""
    user = register_and_login(client, "doc_tamper@example.com")
    conn = get_db()
    insert_test_document(
        conn, user["user_id"], auth_status="altered", risk_level="critical",
        ocr_quality=75.0, tamper_score=85.0, indicators=[{"indicator": "font_anomaly"}],
        file_hash="sha256_tampered_doc_hash"
    )

    service = UnifiedRiskService()
    signals, coverage = service._collect_document_signals(
        user["user_id"], datetime.now(timezone.utc), {"fresh_days": 30, "stale_days": 90}
    )
    assert coverage["status"] in ("evaluated", "evaluated_actionable")
    assert coverage["actionable_count"] == 1
    assert len(signals) == 1
    sig = signals[0]
    assert sig["severity"] == "critical"
    assert sig["signal_status"] == "actionable"
    assert sig["score_contribution"] == 25.0
    assert sig["evidence_references"]["file_sha256"] == "sha256_tampered_doc_hash"


def test_document_adapter_ocr_quality_safeguard(app, client):
    """Poor OCR score (< 40) alone is treated as extraction noise / scan glare, NOT fraud."""
    user = register_and_login(client, "doc_ocr@example.com")
    conn = get_db()
    insert_test_document(
        conn, user["user_id"], auth_status="inconclusive", risk_level="inconclusive",
        ocr_quality=25.0, tamper_score=10.0
    )

    service = UnifiedRiskService()
    signals, coverage = service._collect_document_signals(
        user["user_id"], datetime.now(timezone.utc), {"fresh_days": 30, "stale_days": 90}
    )
    assert coverage["actionable_count"] == 0
    assert len(signals) == 1
    sig = signals[0]
    assert sig["signal_status"] == "inconclusive"
    assert sig["score_contribution"] == 0.0
    assert "scan glare or resolution" in sig["explanation"]


def test_face_adapter_high_similarity_safe(app, client):
    """Biometric similarity is correctly treated as higher_is_safe (high cosine similarity = no risk)."""
    user = register_and_login(client, "face_safe@example.com")
    conn = get_db()
    insert_test_face(conn, user["user_id"], decision="match_candidate", verdict="match", sim=0.88)

    service = UnifiedRiskService()
    signals, coverage = service._collect_face_signals(
        user["user_id"], datetime.now(timezone.utc), {"fresh_days": 30, "stale_days": 90}
    )
    assert coverage["status"] in ("evaluated", "evaluated_clean")
    assert coverage["actionable_count"] == 0
    assert len(signals) == 0


def test_face_adapter_biometric_mismatch(app, client):
    """Biometric comparison mismatch (< threshold) produces actionable signal."""
    user = register_and_login(client, "face_mismatch@example.com")
    conn = get_db()
    insert_test_face(conn, user["user_id"], decision="no_match", verdict="mismatch", sim=0.15)

    service = UnifiedRiskService()
    signals, coverage = service._collect_face_signals(
        user["user_id"], datetime.now(timezone.utc), {"fresh_days": 30, "stale_days": 90}
    )
    assert coverage["actionable_count"] == 1
    assert len(signals) == 1
    sig = signals[0]
    assert sig["severity"] == "high"
    assert sig["measurement_direction"] == "higher_is_safe"
    assert sig["score_contribution"] == 18.0


def test_face_adapter_inconclusive_quality_no_penalty(app, client):
    """Poor image quality or pose angle yields inconclusive biometric status with 0 score contribution."""
    user = register_and_login(client, "face_inc@example.com")
    conn = get_db()
    insert_test_face(conn, user["user_id"], decision="inconclusive", verdict="inconclusive", sim=0.25)

    service = UnifiedRiskService()
    signals, coverage = service._collect_face_signals(
        user["user_id"], datetime.now(timezone.utc), {"fresh_days": 30, "stale_days": 90}
    )
    assert coverage["actionable_count"] == 0
    assert len(signals) == 1
    sig = signals[0]
    assert sig["signal_status"] == "inconclusive"
    assert sig["score_contribution"] == 0.0


def test_deepfake_adapter_experimental_screening_label(app, client):
    """Deepfake detector output is explicitly flagged as experimental screening (is_experimental=True)."""
    user = register_and_login(client, "df_exp@example.com")
    conn = get_db()
    insert_test_deepfake(conn, user["user_id"], risk_class="high_suspicion", model_score=0.8900)

    service = UnifiedRiskService()
    signals, coverage = service._collect_deepfake_signals(
        user["user_id"], datetime.now(timezone.utc), {"fresh_days": 30, "stale_days": 90}
    )
    assert coverage["status"] in ("evaluated", "evaluated_actionable")
    assert len(signals) == 1
    sig = signals[0]
    assert sig["is_experimental"] is True
    assert "experimental screening aid" in sig["explanation"]
    assert sig["severity"] == "high"


def test_phishing_adapter_threat_flagged(app, client):
    """Phishing detection flags URL/Email threat with sanitized input and target hash."""
    user = register_and_login(client, "phish_threat@example.com")
    conn = get_db()
    insert_test_phishing(conn, user["user_id"], url="https://secure-login.bank-update.fake[.]com", risk_score=85.0, classification="Critical", severity="critical")

    service = UnifiedRiskService()
    signals, coverage = service._collect_phishing_signals(
        user["user_id"], datetime.now(timezone.utc), {"fresh_days": 30, "stale_days": 90}
    )
    assert coverage["status"] in ("evaluated", "evaluated_actionable")
    assert coverage["actionable_count"] == 1
    assert len(signals) == 1
    sig = signals[0]
    assert sig["severity"] == "critical"
    assert sig["signal_status"] == "actionable"
    assert sig["score_contribution"] == 21.25


def test_identity_adapter_synthetic_demo_exclusion(app, client):
    """CRITICAL: Synthetic demo breach records contribute 0 points and are marked 'synthetic'."""
    user = register_and_login(client, "id_synth@example.com")
    conn = get_db()
    mon_id = insert_test_monitored_identity(conn, user["user_id"], email="test@example.com", label="Primary Email")
    insert_test_breach(
        conn, mon_id,
        source_type="synthetic_demo",
        provider="Demo Breach Generator",
        breach_source="Mock Telemetry Breach 2026",
        data_classes=["passwords", "emails"],
        severity="critical",
        remediation="unresolved",
        is_resolved=False
    )

    service = UnifiedRiskService()
    signals, coverage = service._collect_identity_exposure_signals(
        user["user_id"], datetime.now(timezone.utc), {"fresh_days": 30, "stale_days": 90}
    )
    assert coverage["actionable_count"] == 0
    assert len(signals) == 1
    sig = signals[0]
    assert sig["is_synthetic"] is True
    assert sig["signal_status"] == "synthetic"
    assert sig["score_contribution"] == 0.0  # ZERO RISK CONTRIBUTION!


def test_identity_adapter_verified_breach(app, client):
    """Verified live breach produces actionable risk points."""
    user = register_and_login(client, "id_live@example.com")
    conn = get_db()
    mon_id = insert_test_monitored_identity(conn, user["user_id"], email="live@example.com", label="Live Email")
    insert_test_breach(
        conn, mon_id,
        source_type="provider_verified",
        provider="Verified Threat Feed",
        breach_source="Enterprise Credential Dump",
        data_classes=["passwords"],
        severity="critical",
        remediation="unresolved",
        is_resolved=False
    )

    service = UnifiedRiskService()
    signals, coverage = service._collect_identity_exposure_signals(
        user["user_id"], datetime.now(timezone.utc), {"fresh_days": 30, "stale_days": 90}
    )
    assert coverage["actionable_count"] == 1
    sig = signals[0]
    assert sig["is_synthetic"] is False
    assert sig["signal_status"] == "actionable"
    assert sig["score_contribution"] == 25.0


def test_identity_adapter_resolved_breach_historical(app, client):
    """Resolved breaches do not penalize active risk score (contribute 0 points, marked historical)."""
    user = register_and_login(client, "id_resolved@example.com")
    conn = get_db()
    mon_id = insert_test_monitored_identity(conn, user["user_id"], email="resolved@example.com", label="Resolved Email")
    insert_test_breach(
        conn, mon_id,
        source_type="provider_verified",
        provider="Verified Feed",
        breach_source="Past Breach",
        data_classes=["emails"],
        severity="high",
        remediation="resolved",
        is_resolved=True
    )

    service = UnifiedRiskService()
    signals, coverage = service._collect_identity_exposure_signals(
        user["user_id"], datetime.now(timezone.utc), {"fresh_days": 30, "stale_days": 90}
    )
    assert coverage["actionable_count"] == 0
    sig = signals[0]
    assert sig["signal_status"] == "historical"
    assert sig["score_contribution"] == 0.0


def test_identity_adapter_active_impersonation(app, client):
    """Active impersonation report produces actionable high-severity signal."""
    user = register_and_login(client, "id_imp@example.com")
    conn = get_db()
    mon_id = insert_test_monitored_identity(conn, user["user_id"], email="imp@example.com", label="Impersonated User")
    insert_test_impersonation(
        conn, user["user_id"],
        monitored_identity_id=mon_id,
        platform="LinkedIn",
        url="https://linkedin.com/in/fake-user-profile",
        status="investigating",
        evidence="Active fake account impersonating executive"
    )

    service = UnifiedRiskService()
    signals, coverage = service._collect_identity_exposure_signals(
        user["user_id"], datetime.now(timezone.utc), {"fresh_days": 30, "stale_days": 90}
    )
    assert coverage["actionable_count"] == 1
    sig = [s for s in signals if s["source_record_type"] == "impersonation_report"][0]
    assert sig["severity"] == "high"
    assert sig["signal_status"] == "actionable"
    assert sig["score_contribution"] == 20.0


def test_payment_adapter_elevated_transaction(app, client):
    """High fraud score (>= 35) transaction produces actionable risk signal."""
    user = register_and_login(client, "pay_fraud@example.com")
    conn = get_db()
    insert_test_payment(conn, user["user_id"], amount=85000.0, currency="INR", fraud_score=78.50, classification="critical", status="flagged")

    service = UnifiedRiskService()
    signals, coverage = service._collect_payment_fraud_signals(
        user["user_id"], datetime.now(timezone.utc), {"fresh_days": 30, "stale_days": 90}
    )
    assert coverage["status"] in ("evaluated", "evaluated_actionable")
    assert coverage["actionable_count"] == 1
    sig = signals[0]
    assert sig["severity"] == "critical"
    assert sig["raw_score"] == 78.50
    assert sig["score_contribution"] > 20.0


def test_payment_adapter_deleted_transaction_ignored(app, client):
    """Soft-deleted payment transactions are excluded from analysis."""
    user = register_and_login(client, "pay_del@example.com")
    conn = get_db()
    insert_test_payment(conn, user["user_id"], amount=999.0, currency="USD", fraud_score=90.0, classification="critical", status="flagged", deleted_at=datetime.now(timezone.utc))

    service = UnifiedRiskService()
    signals, coverage = service._collect_payment_fraud_signals(
        user["user_id"], datetime.now(timezone.utc), {"fresh_days": 30, "stale_days": 90}
    )
    assert coverage["record_count"] == 0
    assert len(signals) == 0


def test_account_security_adapter_inconclusive_baseline(app, client):
    """Inconclusive baseline (< 3 logins) produces inconclusive signal without penalizing unified score."""
    user = register_and_login(client, "sec_inc@example.com")
    conn = get_db()
    with conn.cursor() as cur:
        cur.execute("""
            INSERT INTO account_security_evaluations (
                evaluation_id, user_id, risk_score, risk_tier, is_inconclusive,
                status, screening_title, evaluation_reason, active_indicators,
                recommendations, total_events_analyzed, evaluated_at
            ) VALUES (
                'eval_inc_001', %s, NULL, 'insufficient_data', TRUE,
                'insufficient_data', 'Account Security Screening',
                'Fewer than 3 historical logins', '[]', '[]', 1, NOW()
            );
        """, (user["user_id"],))
        conn.commit()

    service = UnifiedRiskService()
    signals, coverage = service._collect_account_security_signals(
        user["user_id"], datetime.now(timezone.utc), {"fresh_days": 30, "stale_days": 90}
    )
    assert coverage["status"] == "inconclusive"
    assert coverage["actionable_count"] == 0
    sig = signals[0]
    assert sig["signal_status"] == "inconclusive"
    assert sig["score_contribution"] == 0.0


def test_account_security_adapter_actionable_indicators(app, client):
    """Evaluated indicators (repeated failures, new device, etc.) produce actionable signals."""
    user = register_and_login(client, "sec_act@example.com")
    conn = get_db()
    indicators = [
        {"code": "FAILED_LOGIN_BURST", "title": "Repeated Failed Logins", "points": 25.0, "evidence_event_ids": [101]},
        {"code": "NEW_DEVICE", "title": "Unseen Device Profile", "points": 15.0, "evidence_event_ids": [102]}
    ]
    with conn.cursor() as cur:
        cur.execute("""
            INSERT INTO account_security_evaluations (
                evaluation_id, user_id, risk_score, risk_tier, is_inconclusive,
                status, screening_title, evaluation_reason, active_indicators,
                recommendations, total_events_analyzed, evaluated_at
            ) VALUES (
                'eval_act_001', %s, 40.0, 'moderate', FALSE,
                'evaluated', 'Account Security Screening',
                'Active anomalies observed', %s, '[]', 12, NOW()
            );
        """, (user["user_id"], json.dumps(indicators)))
        conn.commit()

    service = UnifiedRiskService()
    signals, coverage = service._collect_account_security_signals(
        user["user_id"], datetime.now(timezone.utc), {"fresh_days": 30, "stale_days": 90}
    )
    assert coverage["status"] in ("evaluated", "evaluated_actionable")
    assert coverage["actionable_count"] == 2
    assert len(signals) == 2
    assert signals[0]["score_contribution"] == 25.0
    assert signals[1]["score_contribution"] == 15.0


def test_privacy_adapter_exposure_signal(app, client):
    """High privacy exposure score produces actionable digital footprint signal."""
    user = register_and_login(client, "priv_exp@example.com")
    conn = get_db()
    insert_test_privacy(conn, user["user_id"], score=72.0, tier="high")

    service = UnifiedRiskService()
    signals, coverage = service._collect_privacy_signals(
        user["user_id"], datetime.now(timezone.utc), {"fresh_days": 30, "stale_days": 90}
    )
    assert coverage["status"] in ("evaluated", "evaluated_actionable")
    assert coverage["actionable_count"] == 1
    sig = signals[0]
    assert sig["score_contribution"] == 12.0
    assert sig["signal_status"] == "actionable"


def test_privacy_adapter_future_dpdp_not_statutory_violation(app, client):
    """Advance DPDP preparation rights requests (scheduled May 2027) are not penalized as statutory violations."""
    user = register_and_login(client, "priv_dpdp@example.com")
    conn = get_db()
    with conn.cursor() as cur:
        cur.execute("""
            INSERT INTO privacy_rights_requests (
                request_id, user_id, request_type, target_organisation, target_jurisdiction,
                legal_basis, subject_details, justification, generated_notice,
                is_currently_enforceable, commencement_date, enforceability_note,
                status, statutory_deadline_days
            ) VALUES (
                'req_dpdp_01', %s, 'erasure', 'Tech Services India', 'IN_DPDP',
                'DPDP Act Section 12', '{}', 'Advance right request', 'Notice content',
                FALSE, '2027-05-13', 'Future DPDP Rights Preparation — Scheduled May 2027',
                'submitted', 90
            );
        """, (user["user_id"],))
        conn.commit()

    service = UnifiedRiskService()
    signals, coverage = service._collect_privacy_signals(
        user["user_id"], datetime.now(timezone.utc), {"fresh_days": 30, "stale_days": 90}
    )
    actionable = [s for s in signals if s["signal_status"] == "actionable"]
    assert len(actionable) == 0


# =============================================================================
# 2. Freshness & Degradation Tests
# =============================================================================

def test_stale_signal_degradation(app, client):
    """Evidence older than 90 days degrades in point weight by the freshness degradation factor (40%)."""
    user = register_and_login(client, "stale_user@example.com")
    conn = get_db()
    stale_dt = datetime.now(timezone.utc) - timedelta(days=100)
    insert_test_document(
        conn, user["user_id"], auth_status="altered", risk_level="critical",
        ocr_quality=70.0, tamper_score=80.0, indicators=[{"ind": 1}],
        file_hash="sha256_stale_doc", created_at=stale_dt
    )

    service = UnifiedRiskService()
    signals, coverage = service._collect_document_signals(
        user["user_id"], datetime.now(timezone.utc),
        {"fresh_days": 30, "stale_days": 90, "stale_degradation_factor": 0.40, "max_historical_days": 180}
    )
    assert len(signals) == 1
    sig = signals[0]
    assert sig["signal_status"] == "stale"
    assert sig["score_contribution"] == 10.0  # 25.0 * 0.40 = 10.0


def test_historical_signal_exclusion(app, client):
    """Evidence older than max historical threshold (180 days) is excluded from active score contribution."""
    user = register_and_login(client, "hist_user@example.com")
    conn = get_db()
    very_old_dt = datetime.now(timezone.utc) - timedelta(days=200)
    insert_test_phishing(conn, user["user_id"], url="https://old-phish.fake[.]com", risk_score=90.0, classification="Critical", severity="critical", created_at=very_old_dt)

    service = UnifiedRiskService()
    signals, coverage = service._collect_phishing_signals(
        user["user_id"], datetime.now(timezone.utc),
        {"fresh_days": 30, "stale_days": 90, "stale_degradation_factor": 0.40, "max_historical_days": 180}
    )
    assert len(signals) == 0


# =============================================================================
# 3. Cross-Module Explainable Correlations
# =============================================================================

def test_cross_module_correlation_doc_face(app, client):
    """CR-DOC-FACE fires when suspicious document and face mismatch occur within 24 hours (+15 pts boost)."""
    user = register_and_login(client, "corr_doc_face@example.com")
    conn = get_db()
    now_dt = datetime.now(timezone.utc)
    doc_id = insert_test_document(conn, user["user_id"], auth_status="altered", risk_level="critical", ocr_quality=70.0, tamper_score=80.0, indicators=[{"ind": 1}], file_hash="sha256_corr_doc", created_at=now_dt - timedelta(hours=2))
    insert_test_face(conn, user["user_id"], doc_id=doc_id, decision="no_match", verdict="mismatch", sim=0.12, created_at=now_dt)

    service = UnifiedRiskService()
    assessment = service.assess_user_risk(user["user_id"], trigger_source="test")
    corrs = assessment["correlations"]
    doc_face_corr = [c for c in corrs if c["correlation_rule_id"] == "CR-DOC-FACE"]
    assert len(doc_face_corr) == 1
    assert doc_face_corr[0]["risk_boost"] == 15.0
    assert "face_verification" in doc_face_corr[0]["contributing_modules"]
    assert "document_verification" in doc_face_corr[0]["contributing_modules"]


def test_cross_module_correlation_phish_ato(app, client):
    """CR-PHISH-ATO fires when phishing scan is followed by account security anomaly within 48h (+15 pts)."""
    user = register_and_login(client, "corr_phish_ato@example.com")
    conn = get_db()
    now_dt = datetime.now(timezone.utc)
    indicators = [{"code": "SUSPICIOUS_SESSION", "title": "Session Hijack Anomaly", "points": 30.0, "evidence_event_ids": [201]}]

    insert_test_phishing(conn, user["user_id"], url="https://fake-login[.]com?target=corr_phish_ato@example.com", risk_score=88.0, classification="Critical", severity="critical", created_at=now_dt - timedelta(hours=6))
    with conn.cursor() as cur:
        cur.execute("""
            INSERT INTO account_security_events (
                event_id, user_id, event_type, attempted_email, ip_address, device_fingerprint_hash, created_at
            ) VALUES (
                'ase_phish_1', %s, 'suspicious_session_activity', 'corr_phish_ato@example.com', '127.0.0.1', 'dev_mock_hash', %s
            );
        """, (user["user_id"], now_dt.strftime("%Y-%m-%d %H:%M:%S")))
        cur.execute("""
            INSERT INTO account_security_evaluations (
                evaluation_id, user_id, risk_score, risk_tier, is_inconclusive,
                status, screening_title, evaluation_reason, active_indicators,
                recommendations, total_events_analyzed, evaluated_at
            ) VALUES (
                'eval_ato_1', %s, 30.0, 'moderate', FALSE,
                'evaluated', 'Security Screening', 'Anomalous session', %s, '[]', 5, %s
            );
        """, (user["user_id"], json.dumps(indicators), now_dt.strftime("%Y-%m-%d %H:%M:%S")))
        conn.commit()

    service = UnifiedRiskService()
    assessment = service.assess_user_risk(user["user_id"], trigger_source="test")
    corrs = assessment["correlations"]
    phish_ato = [c for c in corrs if c["correlation_rule_id"] == "CR-PHISH-ATO"]
    assert len(phish_ato) == 1
    assert phish_ato[0]["risk_boost"] == 15.0


def test_cross_module_correlation_breach_ato(app, client):
    """CR-BREACH-ATO fires when verified credential breach is followed by login failure burst within 7d (+20 pts)."""
    user = register_and_login(client, "corr_br_ato@example.com")
    conn = get_db()
    now_dt = datetime.now(timezone.utc)
    indicators = [{"code": "FAILED_LOGIN_BURST", "title": "Repeated Failed Logins", "points": 25.0, "evidence_event_ids": [301]}]

    mon_id = insert_test_monitored_identity(conn, user["user_id"], email="corr_br_ato@example.com", label="Primary")
    insert_test_breach(
        conn, mon_id,
        source_type="provider_verified",
        provider="BreachFeed",
        breach_source="Leaked Portal DB",
        data_classes=["passwords"],
        severity="critical",
        remediation="unresolved",
        is_resolved=False,
        created_at=now_dt - timedelta(days=2)
    )

    with conn.cursor() as cur:
        cur.execute("""
            INSERT INTO account_security_events (
                event_id, user_id, event_type, attempted_email, ip_address, device_fingerprint_hash, created_at
            ) VALUES (
                'ase_br_1', %s, 'repeated_login_failures', 'corr_br_ato@example.com', '127.0.0.1', 'dev_mock_hash', %s
            );
        """, (user["user_id"], now_dt.strftime("%Y-%m-%d %H:%M:%S")))
        cur.execute("""
            INSERT INTO account_security_evaluations (
                evaluation_id, user_id, risk_score, risk_tier, is_inconclusive,
                status, screening_title, evaluation_reason, active_indicators,
                recommendations, total_events_analyzed, evaluated_at
            ) VALUES (
                'eval_br_ato_1', %s, 25.0, 'moderate', FALSE,
                'evaluated', 'Security Screening', 'Burst failures', %s, '[]', 8, %s
            );
        """, (user["user_id"], json.dumps(indicators), now_dt.strftime("%Y-%m-%d %H:%M:%S")))
        conn.commit()

    service = UnifiedRiskService()
    assessment = service.assess_user_risk(user["user_id"], trigger_source="test")
    corrs = assessment["correlations"]
    breach_ato = [c for c in corrs if c["correlation_rule_id"] == "CR-BREACH-ATO"]
    assert len(breach_ato) == 1
    assert breach_ato[0]["risk_boost"] == 20.0


def test_cross_module_correlation_pay_ato(app, client):
    """CR-PAY-ATO fires when suspicious payment and account session anomaly occur within 24h (+15 pts)."""
    user = register_and_login(client, "corr_pay_ato@example.com")
    conn = get_db()
    now_dt = datetime.now(timezone.utc)
    indicators = [{"code": "NEW_DEVICE", "title": "New Device Session", "points": 15.0, "evidence_event_ids": [401]}]

    insert_test_payment(conn, user["user_id"], amount=125000.0, currency="INR", fraud_score=82.0, classification="critical", status="flagged", tx_timestamp=now_dt - timedelta(hours=3), device_reference="dev_mock_pay_fingerprint")

    with conn.cursor() as cur:
        cur.execute("""
            INSERT INTO account_security_events (
                event_id, user_id, event_type, ip_address, device_fingerprint_hash, created_at
            ) VALUES (
                'ase_pay_1', %s, 'suspicious_session_activity', '127.0.0.1', 'dev_mock_pay_fingerprint', %s
            );
        """, (user["user_id"], now_dt.strftime("%Y-%m-%d %H:%M:%S")))
        cur.execute("""
            INSERT INTO account_security_evaluations (
                evaluation_id, user_id, risk_score, risk_tier, is_inconclusive,
                status, screening_title, evaluation_reason, active_indicators,
                recommendations, total_events_analyzed, evaluated_at
            ) VALUES (
                'eval_pay_ato_1', %s, 15.0, 'low', FALSE,
                'evaluated', 'Security Screening', 'Unseen device', %s, '[]', 4, %s
            );
        """, (user["user_id"], json.dumps(indicators), now_dt.strftime("%Y-%m-%d %H:%M:%S")))
        conn.commit()

    service = UnifiedRiskService()
    assessment = service.assess_user_risk(user["user_id"], trigger_source="test")
    corrs = assessment["correlations"]
    pay_ato = [c for c in corrs if c["correlation_rule_id"] == "CR-PAY-ATO"]
    assert len(pay_ato) == 1
    assert pay_ato[0]["risk_boost"] == 15.0


def test_cross_module_correlation_multi_identity(app, client):
    """CR-MULTI-IDENTITY fires when impersonation report and privacy exposure occur within 30 days (+12 pts)."""
    user = register_and_login(client, "corr_multi_id@example.com")
    conn = get_db()
    now_dt = datetime.now(timezone.utc)
    mon_id = insert_test_monitored_identity(conn, user["user_id"], email="multi@example.com", label="Primary")
    insert_test_impersonation(
        conn, user["user_id"],
        monitored_identity_id=mon_id,
        platform="Instagram",
        url="https://instagram.com/multi_clone_profile",
        status="submitted",
        evidence="Reported clone account",
        created_at=now_dt - timedelta(days=5)
    )
    insert_test_privacy(conn, user["user_id"], score=65.0, tier="high", created_at=now_dt)

    service = UnifiedRiskService()
    assessment = service.assess_user_risk(user["user_id"], trigger_source="test")
    corrs = assessment["correlations"]
    multi_id = [c for c in corrs if c["correlation_rule_id"] == "CR-MULTI-IDENTITY"]
    assert len(multi_id) == 1
    assert multi_id[0]["risk_boost"] == 12.0

    service = UnifiedRiskService()
    assessment = service.assess_user_risk(user["user_id"], trigger_source="test")
    corrs = assessment["correlations"]
    multi_id = [c for c in corrs if c["correlation_rule_id"] == "CR-MULTI-IDENTITY"]
    assert len(multi_id) == 1
    assert multi_id[0]["risk_boost"] == 12.0


def test_correlation_window_expiration(app, client):
    """Events occurring outside the temporal correlation window do NOT trigger a risk boost."""
    user = register_and_login(client, "corr_expired@example.com")
    conn = get_db()
    now_dt = datetime.now(timezone.utc)
    insert_test_document(conn, user["user_id"], auth_status="altered", risk_level="critical", ocr_quality=70.0, tamper_score=80.0, indicators=[{"ind": 1}], file_hash="sha256_exp_doc", created_at=now_dt - timedelta(hours=72))
    insert_test_face(conn, user["user_id"], decision="no_match", verdict="mismatch", sim=0.10, created_at=now_dt)

    service = UnifiedRiskService()
    assessment = service.assess_user_risk(user["user_id"], trigger_source="test")
    corrs = [c for c in assessment["correlations"] if c["correlation_rule_id"] == "CR-DOC-FACE"]
    assert len(corrs) == 0  # Does NOT trigger because time difference > 24 hours!


# =============================================================================
# 4. Multi-State Assessment Semantics
# =============================================================================

def test_insufficient_data_state_null_score(app, client):
    """When fewer than 2 modules have telemetry and no critical threat exists, score is None (never false zero!)."""
    user = register_and_login(client, "insuff_user@example.com")
    service = UnifiedRiskService()
    assessment = service.assess_user_risk(user["user_id"], trigger_source="test")
    assert assessment["status"] == "insufficient_data"
    assert assessment["risk_score"] is None
    assert assessment["risk_tier"] == "insufficient_data"
    assert "Insufficient security telemetry" in assessment["summary_narrative"]


def test_zero_risk_score_verified_coverage(app, client):
    """A risk score of 0.00 is ONLY produced when sufficient modules are evaluated and 0 active risk signals exist."""
    user = register_and_login(client, "clean_user@example.com")
    conn = get_db()
    with conn.cursor() as cur:
        # 1. Clean account security evaluation
        cur.execute("""
            INSERT INTO account_security_evaluations (
                evaluation_id, user_id, risk_score, risk_tier, is_inconclusive,
                status, screening_title, evaluation_reason, active_indicators,
                recommendations, total_events_analyzed, evaluated_at
            ) VALUES (
                'eval_clean_1', %s, 0.0, 'low', FALSE,
                'evaluated', 'Security Screening', 'Clean history', '[]', '[]', 10, NOW()
            );
        """, (user["user_id"],))

    # 2. Clean valid document
    insert_test_document(conn, user["user_id"], auth_status="verified", risk_level="low", confidence=98.0, ocr_quality=95.0, tamper_score=0.0)

    # 3. Clean face match
    insert_test_face(conn, user["user_id"], decision="match_candidate", verdict="match", sim=0.90)

    # 4. Clean payment transaction
    insert_test_payment(conn, user["user_id"], amount=500.0, currency="INR", fraud_score=5.0, classification="low", status="cleared")

    # 5. Clean privacy profile
    insert_test_privacy(conn, user["user_id"], score=15.0, tier="low")

    service = UnifiedRiskService()
    assessment = service.assess_user_risk(user["user_id"], trigger_source="test")
    assert assessment["status"] == "evaluated"
    assert assessment["risk_score"] == 0.0
    assert assessment["risk_tier"] == "low"
    assert assessment["total_active_threats"] == 0


def test_partial_assessment_state(app, client):
    """When only 2 modules are active, assessment status is 'partial' and discloses coverage limitations."""
    user = register_and_login(client, "partial_user@example.com")
    conn = get_db()
    insert_test_document(conn, user["user_id"], auth_status="verified", risk_level="low", confidence=95.0, ocr_quality=90.0, tamper_score=0.0)
    insert_test_face(conn, user["user_id"], decision="match_candidate", verdict="match", sim=0.85)

    service = UnifiedRiskService()
    assessment = service.assess_user_risk(user["user_id"], trigger_source="test")
    assert assessment["status"] == "partial"
    assert "Partial Security Assessment" in assessment["summary_narrative"]


def test_repeated_assessment_stability_and_deduplication(app, client):
    """Repeated on-demand evaluations produce stable scores and do not inflate risk."""
    user = register_and_login(client, "stable_user@example.com")
    conn = get_db()
    insert_test_phishing(conn, user["user_id"], url="https://malicious[.]com", risk_score=60.0, classification="Medium", severity="warning")
    insert_test_document(conn, user["user_id"], auth_status="verified", risk_level="low", confidence=90.0, ocr_quality=90.0, tamper_score=0.0)

    service = UnifiedRiskService()
    run1 = service.assess_user_risk(user["user_id"], trigger_source="test")
    run2 = service.assess_user_risk(user["user_id"], trigger_source="test")

    assert run1["risk_score"] == run2["risk_score"]
    assert run1["risk_tier"] == run2["risk_tier"]
    assert run1["total_active_threats"] == run2["total_active_threats"]


def test_user_isolation_security(app, client):
    """Cross-user findings are strictly isolated; User A never sees User B's signals."""
    user_a = register_and_login(client, "user_a@example.com")
    user_b = register_and_login(client, "user_b@example.com")

    conn = get_db()
    insert_test_phishing(conn, user_a["user_id"], url="https://bad-link[.]com", risk_score=95.0, classification="Critical", severity="critical")

    service = UnifiedRiskService()
    assessment_a = service.assess_user_risk(user_a["user_id"], trigger_source="test")
    assessment_b = service.assess_user_risk(user_b["user_id"], trigger_source="test")

    assert assessment_a["total_active_threats"] >= 1
    assert assessment_b["total_active_threats"] == 0
    assert assessment_b["status"] == "insufficient_data"


def test_unified_threat_alert_creation_and_deduplication(app, client):
    """Critical correlated threat emits a threat alert with duplicate suppression."""
    user = register_and_login(client, "alert_user@example.com")
    conn = get_db()
    now_dt = datetime.now(timezone.utc)
    insert_test_document(conn, user["user_id"], auth_status="altered", risk_level="critical", ocr_quality=70.0, tamper_score=80.0, indicators=[{"ind": 1}], file_hash="sha256_alert_doc", created_at=now_dt)
    insert_test_face(conn, user["user_id"], decision="no_match", verdict="mismatch", sim=0.10, created_at=now_dt)

    service = UnifiedRiskService()
    service.assess_user_risk(user["user_id"], trigger_source="test")
    # Second run should suppress duplicate threat alert
    service.assess_user_risk(user["user_id"], trigger_source="test")

    with conn.cursor() as cur:
        cur.execute("""
            SELECT COUNT(*) as alert_cnt FROM threat_alerts
            WHERE user_id = %s AND module_source = 'unified_risk';
        """, (user["user_id"],))
        row = cur.fetchone()
    assert row["alert_cnt"] == 1


# =============================================================================
# 5. REST API Endpoints Tests
# =============================================================================

def test_api_overview_endpoint(app, client):
    """GET /api/v1/risk/overview returns latest assessment and module coverage."""
    user = register_and_login(client, "api_ov@example.com")
    res = client.get("/api/v1/risk/overview")
    assert res.status_code == 200
    data = res.get_json()["data"]
    assert "assessment" in data
    assert "module_coverage" in data
    assert len(data["module_coverage"]) == 8


def test_api_assess_endpoint_csrf_enforcement(app, client):
    """POST /api/v1/risk/assess enforces CSRF validation."""
    user = register_and_login(client, "api_csrf@example.com")

    # Request without CSRF token should be rejected (403)
    res_no_csrf = client.post("/api/v1/risk/assess")
    assert res_no_csrf.status_code == 403

    # Request with valid CSRF token succeeds (200)
    res_with_csrf = client.post(
        "/api/v1/risk/assess",
        headers={"X-CSRF-Token": user["csrf_token"]}
    )
    assert res_with_csrf.status_code == 200
    data = res_with_csrf.get_json()["data"]
    assert "assessment_id" in data
    assert "risk_tier" in data


def test_api_history_and_detail_endpoints(app, client):
    """History, signals, and correlations endpoints return structured data and enforce ownership."""
    user = register_and_login(client, "api_hist@example.com")

    # Trigger two assessments
    client.post("/api/v1/risk/assess", headers={"X-CSRF-Token": user["csrf_token"]})
    res_assess = client.post("/api/v1/risk/assess", headers={"X-CSRF-Token": user["csrf_token"]})
    assessment_id = res_assess.get_json()["data"]["assessment_id"]

    # History
    res_hist = client.get("/api/v1/risk/history?limit=10")
    assert res_hist.status_code == 200
    history = res_hist.get_json()["data"]
    assert len(history) >= 2

    # Detail
    res_detail = client.get(f"/api/v1/risk/assessments/{assessment_id}")
    assert res_detail.status_code == 200
    assert res_detail.get_json()["data"]["assessment_id"] == assessment_id

    # Signals
    res_sigs = client.get(f"/api/v1/risk/assessments/{assessment_id}/signals")
    assert res_sigs.status_code == 200
    assert "data" in res_sigs.get_json()

    # Correlations
    res_corrs = client.get(f"/api/v1/risk/assessments/{assessment_id}/correlations")
    assert res_corrs.status_code == 200
    assert "data" in res_corrs.get_json()


def test_api_module_coverage_endpoint(app, client):
    """GET /api/v1/risk/module-coverage returns live status for all 8 modules."""
    user = register_and_login(client, "api_cov@example.com")
    res = client.get("/api/v1/risk/module-coverage")
    assert res.status_code == 200
    cov = res.get_json()["data"]
    expected_modules = [
        "account_security", "payment_fraud", "identity_exposure",
        "phishing_detection", "document_verification", "face_verification",
        "deepfake_detection", "privacy_protection"
    ]
    for mod in expected_modules:
        assert mod in cov
        assert "status" in cov[mod]
        assert "record_count" in cov[mod]


def test_api_policy_endpoint(app, client):
    """GET /api/v1/risk/policy returns active risk policy configuration."""
    user = register_and_login(client, "api_pol@example.com")
    res = client.get("/api/v1/risk/policy")
    assert res.status_code == 200
    policy = res.get_json()["data"]
    assert policy["version_tag"] in ("v1.0.0", "v1.1.0")
    assert "domain_weights" in policy
    assert "correlation_rules" in policy


# =============================================================================
# Milestone 13.1 Accuracy and Correlation Hardening Audit Suite (20 Scenarios)
# =============================================================================

def test_correlation_unrelated_document_and_face_events(app, client):
    """Scenario 1: CR-DOC-FACE without matching document reference yields temporal association with reduced boost."""
    user = register_and_login(client, "m131_doc_face_unrel@example.com")
    conn = get_db()
    now_dt = datetime.now(timezone.utc)
    # Insert document and unlinked face verification (doc_id=None)
    insert_test_document(conn, user["user_id"], auth_status="altered", risk_level="critical", tamper_score=85.0, indicators=[{"ind": 1}], created_at=now_dt - timedelta(hours=2))
    insert_test_face(conn, user["user_id"], doc_id=None, decision="no_match", verdict="mismatch", sim=0.10, created_at=now_dt)

    service = UnifiedRiskService()
    assessment = service.assess_user_risk(user["user_id"], trigger_source="test")
    corrs = [c for c in assessment["correlations"] if c["correlation_rule_id"] == "CR-DOC-FACE"]
    assert len(corrs) == 1
    corr = corrs[0]
    assert corr["relationship_type"] == "temporal_association"
    assert corr["relationship_confidence_category"] == "circumstantial"
    assert corr["risk_boost"] < 15.0  # Reduced boost (~5.2 to 8.8 pts)
    assert "unlinked" in corr["relationship_evidence"].lower() or "temporal proximity" in corr["relationship_evidence"].lower()


def test_correlation_related_document_and_face_events(app, client):
    """Scenario 2: CR-DOC-FACE with matching document reference yields causal relationship with full confirmed boost."""
    user = register_and_login(client, "m131_doc_face_rel@example.com")
    conn = get_db()
    now_dt = datetime.now(timezone.utc)
    doc_id = insert_test_document(conn, user["user_id"], auth_status="altered", risk_level="critical", tamper_score=85.0, indicators=[{"ind": 1}], created_at=now_dt - timedelta(hours=2))
    insert_test_face(conn, user["user_id"], doc_id=doc_id, decision="no_match", verdict="mismatch", sim=0.10, created_at=now_dt)

    service = UnifiedRiskService()
    assessment = service.assess_user_risk(user["user_id"], trigger_source="test")
    corrs = [c for c in assessment["correlations"] if c["correlation_rule_id"] == "CR-DOC-FACE"]
    assert len(corrs) == 1
    corr = corrs[0]
    assert corr["relationship_type"] == "directly_linked_association"
    assert corr["relationship_confidence_category"] == "confirmed"
    assert corr["risk_boost"] == 15.0
    assert str(doc_id) in corr["relationship_evidence"]


def test_correlation_unrelated_phishing_and_account_activity(app, client):
    """Scenario 3: CR-PHISH-ATO without matching account identifier yields temporal association with reduced boost."""
    user = register_and_login(client, "m131_phish_unrel@example.com")
    conn = get_db()
    now_dt = datetime.now(timezone.utc)
    # Phishing target does not match user email
    insert_test_phishing(conn, user["user_id"], url="https://phish.target-unrelated.fake[.]com", risk_score=80.0, classification="Critical", severity="critical", created_at=now_dt - timedelta(hours=3))
    indicators = [{"code": "FAILED_LOGIN_BURST", "title": "Failed Logins", "points": 20.0, "evidence_event_ids": [501]}]
    with conn.cursor() as cur:
        cur.execute("""
            INSERT INTO account_security_events (
                event_id, user_id, event_type, attempted_email, ip_address, device_fingerprint_hash, created_at
            ) VALUES (
                'ase_unrel_1', %s, 'repeated_login_failures', 'random_other@example.com', '127.0.0.1', 'dev_unrel_hash', %s
            );
        """, (user["user_id"], now_dt.strftime("%Y-%m-%d %H:%M:%S")))
        cur.execute("""
            INSERT INTO account_security_evaluations (
                evaluation_id, user_id, risk_score, risk_tier, is_inconclusive,
                status, screening_title, evaluation_reason, active_indicators,
                recommendations, total_events_analyzed, evaluated_at
            ) VALUES (
                'eval_unrel_phish', %s, 20.0, 'low', FALSE,
                'evaluated', 'Security Screening', 'Burst', %s, '[]', 5, %s
            );
        """, (user["user_id"], json.dumps(indicators), now_dt.strftime("%Y-%m-%d %H:%M:%S")))
        conn.commit()

    service = UnifiedRiskService()
    assessment = service.assess_user_risk(user["user_id"], trigger_source="test")
    corrs = [c for c in assessment["correlations"] if c["correlation_rule_id"] == "CR-PHISH-ATO"]
    assert len(corrs) == 1
    corr = corrs[0]
    assert corr["relationship_type"] == "temporal_association"
    assert corr["relationship_confidence_category"] == "circumstantial"
    assert corr["risk_boost"] == 6.0  # 15.0 * 0.40


def test_correlation_related_phishing_and_account_activity(app, client):
    """Scenario 4: CR-PHISH-ATO with matching account identifier yields causal relationship with high confidence."""
    user = register_and_login(client, "m131_phish_rel@example.com")
    conn = get_db()
    now_dt = datetime.now(timezone.utc)
    insert_test_phishing(conn, user["user_id"], url="https://login.fake[.]com?user=m131_phish_rel@example.com", risk_score=85.0, classification="Critical", severity="critical", created_at=now_dt - timedelta(hours=3))
    indicators = [{"code": "FAILED_LOGIN_BURST", "title": "Failed Logins", "points": 25.0, "evidence_event_ids": [502]}]
    with conn.cursor() as cur:
        cur.execute("""
            INSERT INTO account_security_events (
                event_id, user_id, event_type, attempted_email, ip_address, device_fingerprint_hash, created_at
            ) VALUES (
                'ase_rel_phish', %s, 'repeated_login_failures', 'm131_phish_rel@example.com', '127.0.0.1', 'dev_rel_hash', %s
            );
        """, (user["user_id"], now_dt.strftime("%Y-%m-%d %H:%M:%S")))
        cur.execute("""
            INSERT INTO account_security_evaluations (
                evaluation_id, user_id, risk_score, risk_tier, is_inconclusive,
                status, screening_title, evaluation_reason, active_indicators,
                recommendations, total_events_analyzed, evaluated_at
            ) VALUES (
                'eval_rel_phish', %s, 25.0, 'moderate', FALSE,
                'evaluated', 'Security Screening', 'Burst', %s, '[]', 5, %s
            );
        """, (user["user_id"], json.dumps(indicators), now_dt.strftime("%Y-%m-%d %H:%M:%S")))
        conn.commit()

    service = UnifiedRiskService()
    assessment = service.assess_user_risk(user["user_id"], trigger_source="test")
    corrs = [c for c in assessment["correlations"] if c["correlation_rule_id"] == "CR-PHISH-ATO"]
    assert len(corrs) == 1
    corr = corrs[0]
    assert corr["relationship_type"] == "directly_linked_association"
    assert corr["relationship_confidence_category"] == "high"
    assert corr["risk_boost"] == 15.0


def test_correlation_matching_breach_and_login_identifier(app, client):
    """Scenario 5: CR-BREACH-ATO with matching breached email yields confirmed causal relationship."""
    user = register_and_login(client, "m131_breach_match@example.com")
    conn = get_db()
    now_dt = datetime.now(timezone.utc)
    mon_id = insert_test_monitored_identity(conn, user["user_id"], email="m131_breach_match@example.com", label="Primary")
    insert_test_breach(conn, mon_id, severity="critical", remediation="unresolved", is_resolved=False, created_at=now_dt - timedelta(days=1))
    indicators = [{"code": "FAILED_LOGIN_BURST", "title": "Burst Failures", "points": 25.0, "evidence_event_ids": [503]}]
    with conn.cursor() as cur:
        cur.execute("""
            INSERT INTO account_security_events (
                event_id, user_id, event_type, attempted_email, ip_address, device_fingerprint_hash, created_at
            ) VALUES (
                'ase_br_match', %s, 'repeated_login_failures', 'm131_breach_match@example.com', '127.0.0.1', 'dev_br_hash', %s
            );
        """, (user["user_id"], now_dt.strftime("%Y-%m-%d %H:%M:%S")))
        cur.execute("""
            INSERT INTO account_security_evaluations (
                evaluation_id, user_id, risk_score, risk_tier, is_inconclusive,
                status, screening_title, evaluation_reason, active_indicators,
                recommendations, total_events_analyzed, evaluated_at
            ) VALUES (
                'eval_br_match', %s, 25.0, 'moderate', FALSE,
                'evaluated', 'Security Screening', 'Burst', %s, '[]', 5, %s
            );
        """, (user["user_id"], json.dumps(indicators), now_dt.strftime("%Y-%m-%d %H:%M:%S")))
        conn.commit()

    service = UnifiedRiskService()
    assessment = service.assess_user_risk(user["user_id"], trigger_source="test")
    corrs = [c for c in assessment["correlations"] if c["correlation_rule_id"] == "CR-BREACH-ATO"]
    assert len(corrs) == 1
    corr = corrs[0]
    assert corr["relationship_type"] == "directly_linked_association"
    assert corr["relationship_confidence_category"] == "confirmed"
    assert corr["risk_boost"] == 20.0


def test_correlation_payment_and_device_match(app, client):
    """Scenario 6: CR-PAY-ATO with matching device fingerprint yields high confidence causal relationship."""
    user = register_and_login(client, "m131_pay_dev_match@example.com")
    conn = get_db()
    now_dt = datetime.now(timezone.utc)
    device_fp = "matched_dev_fp_12345"
    insert_test_payment(conn, user["user_id"], amount=95000.0, currency="INR", fraud_score=85.0, classification="critical", status="flagged", tx_timestamp=now_dt - timedelta(hours=2), device_reference=device_fp)
    indicators = [{"code": "NEW_DEVICE", "title": "New Device Session", "points": 15.0, "evidence_event_ids": [504]}]
    with conn.cursor() as cur:
        cur.execute("""
            INSERT INTO account_security_events (
                event_id, user_id, event_type, ip_address, device_fingerprint_hash, created_at
            ) VALUES (
                'ase_pay_match', %s, 'suspicious_session_activity', '127.0.0.1', %s, %s
            );
        """, (user["user_id"], device_fp, now_dt.strftime("%Y-%m-%d %H:%M:%S")))
        cur.execute("""
            INSERT INTO account_security_evaluations (
                evaluation_id, user_id, risk_score, risk_tier, is_inconclusive,
                status, screening_title, evaluation_reason, active_indicators,
                recommendations, total_events_analyzed, evaluated_at
            ) VALUES (
                'eval_pay_match', %s, 15.0, 'low', FALSE,
                'evaluated', 'Security Screening', 'Unseen device', %s, '[]', 4, %s
            );
        """, (user["user_id"], json.dumps(indicators), now_dt.strftime("%Y-%m-%d %H:%M:%S")))
        conn.commit()

    service = UnifiedRiskService()
    assessment = service.assess_user_risk(user["user_id"], trigger_source="test")
    corrs = [c for c in assessment["correlations"] if c["correlation_rule_id"] == "CR-PAY-ATO"]
    assert len(corrs) == 1
    corr = corrs[0]
    assert corr["relationship_type"] == "directly_linked_association"
    assert corr["relationship_confidence_category"] == "high"
    assert corr["risk_boost"] == 15.0


def test_correlation_unrelated_impersonation_and_privacy(app, client):
    """Scenario 7: CR-MULTI-IDENTITY without handle/asset match yields circumstantial temporal association."""
    user = register_and_login(client, "m131_imp_unrel@example.com")
    conn = get_db()
    now_dt = datetime.now(timezone.utc)
    mon_id = insert_test_monitored_identity(conn, user["user_id"], email="personal_identity@example.com", label="Personal")
    insert_test_impersonation(
        conn, user["user_id"],
        monitored_identity_id=mon_id,
        platform="Twitter",
        url="https://twitter.com/random_celebrity_scam",
        status="submitted",
        created_at=now_dt - timedelta(days=3)
    )
    insert_test_privacy(conn, user["user_id"], score=70.0, tier="high", created_at=now_dt)

    service = UnifiedRiskService()
    assessment = service.assess_user_risk(user["user_id"], trigger_source="test")
    corrs = [c for c in assessment["correlations"] if c["correlation_rule_id"] == "CR-MULTI-IDENTITY"]
    assert len(corrs) == 1
    corr = corrs[0]
    assert corr["relationship_type"] == "temporal_association"
    assert corr["relationship_confidence_category"] == "circumstantial"
    assert corr["risk_boost"] < 12.0  # Reduced boost (~4.8 pts)


def test_freshness_90_to_180_days_decay(app, client):
    """Scenario 8: Evidence between 90 and 180 days receives decayed classification and degraded score contribution."""
    user = register_and_login(client, "m131_decay_120d@example.com")
    conn = get_db()
    decayed_dt = datetime.now(timezone.utc) - timedelta(days=120)
    insert_test_document(
        conn, user["user_id"], auth_status="altered", risk_level="critical",
        tamper_score=80.0, indicators=[{"ind": 1}], created_at=decayed_dt
    )

    service = UnifiedRiskService()
    policy = {
        "fresh_days": 30, "aging_days": 90, "aging_degradation_factor": 0.70,
        "stale_days": 180, "stale_degradation_factor": 0.20, "max_historical_days": 180
    }
    signals, coverage = service._collect_document_signals(user["user_id"], datetime.now(timezone.utc), policy)
    assert len(signals) == 1
    sig = signals[0]
    assert sig["freshness_classification"] == "decayed"
    assert sig["degradation_factor"] == 0.20
    assert sig["score_contribution"] == 5.0  # 25.0 * 0.20
    assert sig["signal_status"] == "stale"


def test_freshness_source_specific_policy(app, client):
    """Scenario 9: Module-specific policy overrides cause account security (14d/45d) to decay faster than documents (60d/180d)."""
    service = UnifiedRiskService()
    now_dt = datetime.now(timezone.utc)
    obs_dt = now_dt - timedelta(days=50)

    policy = {
        "fresh_days": 30, "aging_days": 90, "aging_degradation_factor": 0.70,
        "stale_days": 180, "stale_degradation_factor": 0.20,
        "by_module": {
            "account_security": {"aging_days": 14, "stale_days": 45, "stale_degradation_factor": 0.15},
            "document_verification": {"aging_days": 60, "stale_days": 180, "stale_degradation_factor": 0.50}
        }
    }

    # At 50 days, account_security is expired (> 45 days)
    sec_class, sec_deg = service._evaluate_signal_freshness(obs_dt, now_dt, policy, "account_security")
    assert sec_class == "expired"
    assert sec_deg == 0.0

    # At 50 days, document_verification is only aging (<= 60 days)
    doc_class, doc_deg = service._evaluate_signal_freshness(obs_dt, now_dt, policy, "document_verification")
    assert doc_class == "aging"
    assert doc_deg == 0.70


def test_coverage_never_assessed(app, client):
    """Scenario 10: Modules with 0 records return status 'never_assessed'."""
    user = register_and_login(client, "m131_never_assessed@example.com")
    service = UnifiedRiskService()
    coverage = service.get_module_coverage(user["user_id"])
    unassessed_modules = [
        "payment_fraud", "identity_exposure", "phishing_detection",
        "document_verification", "face_verification", "deepfake_detection",
        "privacy_protection"
    ]
    for mod_name in unassessed_modules:
        assert coverage[mod_name]["status"] == "never_assessed"
        assert coverage[mod_name]["record_count"] == 0


def test_coverage_evaluated_clean(app, client):
    """Scenario 11: Modules with clean verified activity in eligibility window return 'evaluated_clean'."""
    user = register_and_login(client, "m131_eval_clean@example.com")
    conn = get_db()
    insert_test_document(conn, user["user_id"], auth_status="verified", risk_level="low", ocr_quality=95.0, tamper_score=2.0)
    insert_test_face(conn, user["user_id"], sim=0.92, verdict="match", decision="match_candidate")

    service = UnifiedRiskService()
    coverage = service.get_module_coverage(user["user_id"])
    assert coverage["document_verification"]["status"] == "evaluated_clean"
    assert coverage["face_verification"]["status"] == "evaluated_clean"


def test_coverage_synthetic_only(app, client):
    """Scenario 12: Modules with ONLY synthetic demonstration data return 'synthetic_only' and contribute 0 genuine coverage."""
    user = register_and_login(client, "m131_synth_only@example.com")
    conn = get_db()
    mon_id = insert_test_monitored_identity(conn, user["user_id"], email="synth@demo.com", label="Demo")
    insert_test_breach(conn, mon_id, source_type="synthetic_demo", provider="DemoProvider", is_resolved=False)

    service = UnifiedRiskService()
    coverage = service.get_module_coverage(user["user_id"])
    assert coverage["identity_exposure"]["status"] == "synthetic_only"


def test_partial_score_labelled_provisional(app, client):
    """Scenario 13: Users with 2-4 active modules receive 'partial' status, is_provisional=True, and provisional score label."""
    user = register_and_login(client, "m131_provisional_cov@example.com")
    conn = get_db()
    now_dt = datetime.now(timezone.utc)
    # Add activity in 2 additional modules: document and face (total 3 genuine modules with account_security)
    insert_test_document(conn, user["user_id"], auth_status="verified", risk_level="low", ocr_quality=90.0, tamper_score=5.0)
    insert_test_face(conn, user["user_id"], sim=0.88, verdict="match", decision="match_candidate")
    insert_test_phishing(conn, user["user_id"], url="https://clean-site.example.com", risk_score=10.0, classification="Safe", severity="safe")

    service = UnifiedRiskService()
    assessment = service.assess_user_risk(user["user_id"], trigger_source="test")
    assert assessment["status"] == "partial"
    assert assessment["is_provisional"] is True
    assert "Provisional" in assessment["score_label"]
    assert "[Provisional — Incomplete Coverage]" in assessment["summary_narrative"]
    assert assessment["risk_score"] is not None


def test_insufficient_coverage_returns_null_score(app, client):
    """Scenario 14: Users with fewer than 2 evaluated modules and no critical threat return null risk score."""
    user = register_and_login(client, "m131_insufficient_null@example.com")
    # User only has the initial login event (1 module: account_security); 0 documents, 0 transactions, etc.
    service = UnifiedRiskService()
    assessment = service.assess_user_risk(user["user_id"], trigger_source="test")
    assert assessment["status"] == "insufficient_data"
    assert assessment["risk_score"] is None
    assert assessment["risk_tier"] == "insufficient_data"
    assert assessment["is_provisional"] is False


def test_experimental_only_findings_cap_alert_below_critical(app, client):
    """Scenario 15: Experimental deepfake screening alone cannot trigger a Critical unified threat alert (capped at warning)."""
    user = register_and_login(client, "m131_exp_alert_cap@example.com")
    conn = get_db()
    # Insert high-suspicion deepfake analysis (experimental model)
    insert_test_deepfake(conn, user["user_id"], risk_class="high_suspicion", model_score=0.98)

    service = UnifiedRiskService()
    assessment = service.assess_user_risk(user["user_id"], trigger_source="test")

    # Inspect threat alerts generated for this user
    with conn.cursor() as cur:
        cur.execute("SELECT title, severity FROM threat_alerts WHERE user_id = %s;", (user["user_id"],))
        alerts = cur.fetchall()

    for alert in alerts:
        # Must be capped below critical (i.e. warning or info)
        assert alert["severity"] in ("warning", "info")
        assert alert["severity"] != "critical"


def test_duplicate_historical_assessments_idempotent(app, client):
    """Scenario 16: Multiple assessment runs on identical state return deterministic identical scores and tiers."""
    user = register_and_login(client, "m131_idempotent@example.com")
    conn = get_db()
    insert_test_document(conn, user["user_id"], auth_status="verified", risk_level="low", ocr_quality=90.0, tamper_score=5.0)
    insert_test_face(conn, user["user_id"], sim=0.88, verdict="match")

    service = UnifiedRiskService()
    run1 = service.assess_user_risk(user["user_id"], trigger_source="test")
    run2 = service.assess_user_risk(user["user_id"], trigger_source="test")

    assert run1["risk_score"] == run2["risk_score"]
    assert run1["status"] == run2["status"]
    assert run1["risk_tier"] == run2["risk_tier"]
    assert len(run1["key_findings"]) == len(run2["key_findings"])


def test_signal_provenance_retention(app, client):
    """Scenario 17: All generated signals retain complete provenance (source_module, service, record type, record id, observed_at)."""
    user = register_and_login(client, "m131_provenance@example.com")
    conn = get_db()
    doc_id = insert_test_document(conn, user["user_id"], auth_status="altered", risk_level="critical", tamper_score=85.0, indicators=[{"ind": 1}])

    service = UnifiedRiskService()
    assessment = service.assess_user_risk(user["user_id"], trigger_source="test")
    signals = risk_repo.get_assessment_signals(user["user_id"], assessment["assessment_id"])

    doc_sigs = [s for s in signals if s["source_module"] == "document_verification"]
    assert len(doc_sigs) >= 1
    sig = doc_sigs[0]
    assert sig["source_service"] == "document_verification_service"
    assert sig["source_record_type"] == "document_verification"
    assert str(sig["source_record_id"]) == str(doc_id)
    assert sig["observed_at"] is not None
    assert sig["measurement_direction"] == "higher_is_risk"


def test_risk_policy_reproducibility(app, client):
    """Scenario 18: Passing explicit policy overrides produces reproducible scores reflecting the override configuration."""
    user = register_and_login(client, "m131_policy_repro@example.com")
    conn = get_db()
    insert_test_document(conn, user["user_id"], auth_status="altered", risk_level="critical", tamper_score=80.0, indicators=[{"ind": 1}])
    insert_test_face(conn, user["user_id"], decision="no_match", verdict="mismatch", sim=0.15)

    custom_policy = {
        "version_tag": "v9.9.9",
        "domain_weights": {
            "account_security": 0.10, "payment_fraud": 0.10, "identity_exposure": 0.10,
            "phishing_detection": 0.10, "document_verification": 0.40, "face_verification": 0.20,
            "deepfake_detection": 0.05, "privacy_protection": 0.05
        },
        "freshness_policy": {"fresh_days": 30, "stale_days": 90, "stale_degradation_factor": 0.40, "max_historical_days": 180},
        "correlation_rules": []
    }

    service = UnifiedRiskService()
    assessment = service.assess_user_risk(user["user_id"], trigger_source="test", policy_override=custom_policy)
    assert assessment["domain_breakdown"]["document_verification"]["weight"] == 0.40
    assert assessment["domain_breakdown"]["face_verification"]["weight"] == 0.20


def test_cross_user_assessment_isolation(app, client):
    """Scenario 19: User A's assessment is strictly isolated from User B's telemetry and records."""
    user_a = register_and_login(client, "m131_user_a@example.com")
    user_b = register_and_login(client, "m131_user_b@example.com")
    conn = get_db()

    # User B has high-risk document alteration and biometric mismatch
    doc_id = insert_test_document(conn, user_b["user_id"], auth_status="altered", risk_level="critical", tamper_score=95.0, indicators=[{"ind": 1}])
    insert_test_face(conn, user_b["user_id"], doc_id=doc_id, decision="no_match", verdict="mismatch", sim=0.05)

    # User A has only a clean verified document
    insert_test_document(conn, user_a["user_id"], auth_status="verified", risk_level="low", ocr_quality=95.0, tamper_score=2.0)

    service = UnifiedRiskService()
    assessment_a = service.assess_user_risk(user_a["user_id"], trigger_source="test")

    # User A must have 0 actionable threats and 0 correlations
    assert assessment_a["total_active_threats"] == 0
    assert len(assessment_a["correlations"]) == 0


def test_threat_alert_deduplication(app, client):
    """Scenario 20: Calling assess_user_risk multiple times under the same posture tier suppresses duplicate alerts."""
    user = register_and_login(client, "m131_alert_dedup@example.com")
    conn = get_db()
    # Create sufficient high-risk findings to trigger elevated screening posture
    insert_test_payment(conn, user["user_id"], amount=150000.0, currency="INR", fraud_score=90.0, classification="critical", status="flagged")
    indicators = [{"code": "FAILED_LOGIN_BURST", "title": "Burst Failures", "points": 35.0, "evidence_event_ids": [999]}]
    with conn.cursor() as cur:
        cur.execute("""
            INSERT INTO account_security_evaluations (
                evaluation_id, user_id, risk_score, risk_tier, is_inconclusive,
                status, screening_title, evaluation_reason, active_indicators,
                recommendations, total_events_analyzed, evaluated_at
            ) VALUES (
                'eval_dedup_1', %s, 35.0, 'high', FALSE,
                'evaluated', 'Security Screening', 'Burst', %s, '[]', 5, NOW()
            );
        """, (user["user_id"], json.dumps(indicators)))
        conn.commit()

    service = UnifiedRiskService()
    # Run assessment 3 consecutive times
    service.assess_user_risk(user["user_id"], trigger_source="test")
    service.assess_user_risk(user["user_id"], trigger_source="test")
    service.assess_user_risk(user["user_id"], trigger_source="test")

    with conn.cursor() as cur:
        cur.execute("SELECT COUNT(*) as alert_count FROM threat_alerts WHERE user_id = %s;", (user["user_id"],))
        res = cur.fetchone()

    # Alerts must be deduplicated (exactly 1 posture alert)
    assert res["alert_count"] == 1


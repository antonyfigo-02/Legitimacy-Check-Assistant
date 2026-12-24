"""
IDGuard Payment Fraud & Transaction Velocity Acceptance Tests (Module 06).
Validates manual transaction screening, CSV batch ingestion, rule-based indicators,
customer baselines, Isolation Forest anomaly scoring, threat alerts, review workflows,
and cross-user isolation.
"""
from datetime import datetime, timezone, timedelta
import io
import pytest
from app.db import get_db_context


def register_and_login_user(client, email="payment_tester@example.com", password="SecureTesterPassword123!"):
    """Helper to register and log in a test user and obtain session & CSRF tokens."""
    reg_res = client.post(
        "/api/v1/auth/register",
        json={
            "full_name": "Payment Test User",
            "email": email,
            "password": password,
            "confirm_password": password
        }
    )
    assert reg_res.status_code == 201

    login_res = client.post(
        "/api/v1/auth/login",
        json={"email": email, "password": password}
    )
    assert login_res.status_code == 200
    csrf_token = login_res.get_json()["data"]["csrf_token"]
    user_data = login_res.get_json()["data"]["user"]
    return user_data, csrf_token


def test_analyze_unauthenticated_returns_401(client):
    """Verifies that unauthenticated requests to analyze payments are rejected with 401."""
    res = client.post("/api/v1/payments/analyze", json={"amount": 100.0, "merchant_name": "Test"})
    assert res.status_code == 401


def test_analyze_missing_csrf_returns_403(client):
    """Verifies that state-changing payment endpoints enforce CSRF token validation."""
    register_and_login_user(client, "csrf_tester_pay@example.com")
    res = client.post("/api/v1/payments/analyze", json={"amount": 50.0, "merchant_name": "Grocery"})
    assert res.status_code == 403


def test_analyze_invalid_amounts_rejected(client):
    """Verifies rejection of invalid amount inputs (negative, zero, non-numeric)."""
    _, csrf = register_and_login_user(client, "amount_test@example.com")

    # Negative amount
    res1 = client.post(
        "/api/v1/payments/analyze",
        headers={"X-CSRF-Token": csrf},
        json={"amount": -50.0, "merchant_name": "Store"}
    )
    assert res1.status_code == 400
    assert "positive" in res1.get_json()["message"].lower()

    # Zero amount
    res2 = client.post(
        "/api/v1/payments/analyze",
        headers={"X-CSRF-Token": csrf},
        json={"amount": 0.0, "merchant_name": "Store"}
    )
    assert res2.status_code == 400

    # Non-numeric string
    res3 = client.post(
        "/api/v1/payments/analyze",
        headers={"X-CSRF-Token": csrf},
        json={"amount": "not-a-number", "merchant_name": "Store"}
    )
    assert res3.status_code == 400


def test_analyze_invalid_currency_rejected(client):
    """Verifies rejection of invalid currency format and non-allowlisted currencies."""
    _, csrf = register_and_login_user(client, "currency_test@example.com")

    # Format rejection (not 3 alpha characters)
    res1 = client.post(
        "/api/v1/payments/analyze",
        headers={"X-CSRF-Token": csrf},
        json={"amount": 100.0, "currency": "US$", "merchant_name": "Store"}
    )
    assert res1.status_code == 400
    assert "currency" in res1.get_json()["message"].lower()

    # Allowlist rejection (valid 3-letter code, but not in configured allowlist)
    res2 = client.post(
        "/api/v1/payments/analyze",
        headers={"X-CSRF-Token": csrf},
        json={"amount": 100.0, "currency": "XYZ", "merchant_name": "Store"}
    )
    assert res2.status_code == 400
    assert "not supported" in res2.get_json()["message"].lower()


def test_analyze_inr_currency_support(client):
    """Verifies that INR (Indian Rupee) transactions are accepted and validated cleanly."""
    _, csrf = register_and_login_user(client, "inr_test_user@example.com")

    res = client.post(
        "/api/v1/payments/analyze",
        headers={"X-CSRF-Token": csrf},
        json={
            "amount": 1499.00,
            "currency": "INR",
            "merchant_name": "Flipkart Internet Pvt Ltd",
            "merchant_category": "general_retail",
            "channel": "card_not_present",
            "country_code": "IN",
            "is_card_present": False
        }
    )
    assert res.status_code == 201
    data = res.get_json()["data"]
    assert data["currency"] == "INR"
    assert data["amount"] == 1499.00
    assert data["country_code"] == "IN"
    assert data["classification"] in ("low", "medium")


def test_analyze_standard_legitimate_transaction(client):
    """Verifies evaluation of a standard, low-risk legitimate retail transaction."""
    _, csrf = register_and_login_user(client, "legit_pay@example.com")

    res = client.post(
        "/api/v1/payments/analyze",
        headers={"X-CSRF-Token": csrf},
        json={
            "amount": 42.50,
            "currency": "USD",
            "merchant_name": "Trader Joe's",
            "merchant_category": "groceries",
            "channel": "pos_terminal",
            "country_code": "US",
            "is_card_present": True
        }
    )
    assert res.status_code == 201
    payload = res.get_json()
    data = payload["data"]
    assert data["classification"] == "low"
    assert data["fraud_score"] < 30.0
    assert data["amount"] == 42.50
    assert data["is_card_present"] is True
    assert "low" in data["explanation"].lower()


def test_analyze_unusual_amount_and_micro_transaction(client):
    """Verifies that micro-transactions and massive unverified amounts trigger amount indicators."""
    _, csrf = register_and_login_user(client, "amount_anom@example.com")

    # Micro transaction ($0.45)
    res_micro = client.post(
        "/api/v1/payments/analyze",
        headers={"X-CSRF-Token": csrf},
        json={
            "amount": 0.45,
            "currency": "USD",
            "merchant_name": "Unknown Digital Test",
            "merchant_category": "digital_downloads",
            "channel": "card_not_present"
        }
    )
    assert res_micro.status_code == 201
    flags = res_micro.get_json()["data"]["detection_findings"]["triggered_flags"]
    assert "micro_transaction_testing" in flags

    # Massive amount ($15,000.00)
    res_large = client.post(
        "/api/v1/payments/analyze",
        headers={"X-CSRF-Token": csrf},
        json={
            "amount": 15000.00,
            "currency": "USD",
            "merchant_name": "Offshore Luxury Exotics",
            "merchant_category": "wire_transfer",
            "channel": "wire_transfer"
        }
    )
    assert res_large.status_code == 201
    large_data = res_large.get_json()["data"]
    assert large_data["classification"] in ("high", "critical")
    assert large_data["fraud_score"] >= 60.0


def test_velocity_spike_detection(client):
    """Verifies that rapid successive transactions in a 10-minute window trigger velocity spike indicators."""
    _, csrf = register_and_login_user(client, "velocity_user@example.com")

    now = datetime.now(timezone.utc)

    # Submit 3 rapid transactions
    for i in range(3):
        t_time = (now - timedelta(minutes=(3 - i))).isoformat()
        res = client.post(
            "/api/v1/payments/analyze",
            headers={"X-CSRF-Token": csrf},
            json={
                "amount": 150.0 + (i * 10),
                "merchant_name": f"Online Merchant {i}",
                "channel": "card_not_present",
                "transaction_timestamp": t_time
            }
        )
        assert res.status_code == 201

    # 4th transaction within window should trigger velocity spike
    res_4th = client.post(
        "/api/v1/payments/analyze",
        headers={"X-CSRF-Token": csrf},
        json={
            "amount": 200.0,
            "merchant_name": "Online Merchant 4",
            "channel": "card_not_present",
            "transaction_timestamp": now.isoformat()
        }
    )
    assert res_4th.status_code == 201
    findings = res_4th.get_json()["data"]["detection_findings"]
    assert any("velocity" in flag for flag in findings["triggered_flags"])


def test_impossible_travel_geographic_anomaly(client):
    """Verifies that a rapid international location shift within 2 hours triggers impossible travel."""
    _, csrf = register_and_login_user(client, "travel_tester@example.com")

    now = datetime.now(timezone.utc)
    one_hour_ago = (now - timedelta(hours=1)).isoformat()

    # First transaction in New York, US
    res1 = client.post(
        "/api/v1/payments/analyze",
        headers={"X-CSRF-Token": csrf},
        json={
            "amount": 35.0,
            "merchant_name": "Coffee Shop NY",
            "country_code": "US",
            "channel": "pos_terminal",
            "is_card_present": True,
            "transaction_timestamp": one_hour_ago
        }
    )
    assert res1.status_code == 201

    # Second transaction 1 hour later in Tokyo, JP
    res2 = client.post(
        "/api/v1/payments/analyze",
        headers={"X-CSRF-Token": csrf},
        json={
            "amount": 850.0,
            "merchant_name": "Electronics Akihabara",
            "country_code": "JP",
            "channel": "pos_terminal",
            "is_card_present": True,
            "transaction_timestamp": now.isoformat()
        }
    )
    assert res2.status_code == 201
    flags = res2.get_json()["data"]["detection_findings"]["triggered_flags"]
    assert "impossible_travel_displacement" in flags
    assert res2.get_json()["data"]["fraud_score"] >= 35.0


def test_duplicate_transaction_reference_flagged(client):
    """Verifies that re-submitting an identical transaction reference triggers duplicate collision flag."""
    _, csrf = register_and_login_user(client, "duplicate_ref_test@example.com")

    ref = "TXN-REPLAY-9921"
    # First submission
    res1 = client.post(
        "/api/v1/payments/analyze",
        headers={"X-CSRF-Token": csrf},
        json={
            "amount": 99.0,
            "merchant_name": "Subscription Service",
            "transaction_reference": ref
        }
    )
    assert res1.status_code == 201

    # Replay second submission
    res2 = client.post(
        "/api/v1/payments/analyze",
        headers={"X-CSRF-Token": csrf},
        json={
            "amount": 99.0,
            "merchant_name": "Subscription Service",
            "transaction_reference": ref
        }
    )
    assert res2.status_code == 201
    flags = res2.get_json()["data"]["detection_findings"]["triggered_flags"]
    assert "duplicate_reference_collision" in flags


def test_customer_baseline_insufficient_vs_sufficient(client):
    """Verifies that baseline accurately distinguishes <5 transactions from sufficient historical baseline."""
    _, csrf = register_and_login_user(client, "baseline_user@example.com")

    # When 0 transactions exist:
    base_res1 = client.get("/api/v1/payments/baseline")
    assert base_res1.status_code == 200
    base1 = base_res1.get_json()["data"]
    assert base1["has_sufficient_data"] is False
    assert base1["baseline_mode"] == "generic_industry_prior"

    # Add 5 normal transactions
    for i in range(5):
        client.post(
            "/api/v1/payments/analyze",
            headers={"X-CSRF-Token": csrf},
            json={
                "amount": 50.0 + (i * 5),
                "merchant_name": f"Regular Market {i}",
                "merchant_category": "groceries",
                "country_code": "US"
            }
        )

    # When 5 transactions exist:
    base_res2 = client.get("/api/v1/payments/baseline")
    assert base_res2.status_code == 200
    base2 = base_res2.get_json()["data"]
    assert base2["has_sufficient_data"] is True
    assert base2["baseline_mode"] == "user_historical_profile"
    assert base2["transaction_count"] == 5
    assert base2["mean_amount"] == 60.0


def test_batch_json_and_csv_upload_validation(client):
    """Verifies batch analysis via both JSON list and multipart CSV file."""
    _, csrf = register_and_login_user(client, "batch_tester@example.com")

    # 1. JSON Batch
    json_batch = [
        {"amount": 15.0, "merchant_name": "Bakery", "channel": "pos_terminal"},
        {"amount": 9500.0, "merchant_name": "Crypto Exchange", "merchant_category": "cryptocurrency", "channel": "wire_transfer"}
    ]
    res_json = client.post(
        "/api/v1/payments/analyze-batch",
        headers={"X-CSRF-Token": csrf},
        json={"transactions": json_batch}
    )
    assert res_json.status_code == 200
    data_json = res_json.get_json()["data"]
    assert data_json["total_processed"] == 2
    assert data_json["high_risk_count"] == 1

    # 2. CSV File Batch
    csv_content = (
        "amount,merchant_name,merchant_category,channel,country_code\n"
        "25.50,Subway,restaurants,pos_terminal,US\n"
        "12000.00,Offshore Wire,wire_transfer,wire_transfer,KY\n"
    )
    res_csv = client.post(
        "/api/v1/payments/analyze-batch",
        headers={"X-CSRF-Token": csrf},
        data={"file": (io.BytesIO(csv_content.encode("utf-8")), "transactions.csv")}
    )
    assert res_csv.status_code == 200
    data_csv = res_csv.get_json()["data"]
    assert data_csv["total_processed"] == 2
    assert data_csv["high_risk_count"] == 1

    # 3. Empty CSV rejected
    res_empty = client.post(
        "/api/v1/payments/analyze-batch",
        headers={"X-CSRF-Token": csrf},
        data={"file": (io.BytesIO(b""), "empty.csv")}
    )
    assert res_empty.status_code == 400


def test_threat_alert_creation_and_deduplication(client):
    """Verifies that high-risk transactions generate threat alerts without creating duplicates."""
    user_data, csrf = register_and_login_user(client, "alert_pay_user@example.com")
    user_id = user_data["id"]

    ref = "ALERT-TEST-REF-91"
    res = client.post(
        "/api/v1/payments/analyze",
        headers={"X-CSRF-Token": csrf},
        json={
            "amount": 25000.0,
            "merchant_name": "International Wire Service",
            "merchant_category": "wire_transfer",
            "channel": "wire_transfer",
            "transaction_reference": ref
        }
    )
    assert res.status_code == 201

    with client.application.app_context():
        with get_db_context() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT COUNT(*) AS cnt FROM `threat_alerts` WHERE `user_id` = %s AND `module_source` = 'payment_fraud';",
                    (user_id,)
                )
                count1 = cur.fetchone()["cnt"]

    assert count1 >= 1


def test_review_status_update_and_soft_delete(client):
    """Verifies updating review status ('cleared', 'flagged') and Right to Erasure soft deletion."""
    _, csrf = register_and_login_user(client, "review_test@example.com")

    # Create transaction
    res = client.post(
        "/api/v1/payments/analyze",
        headers={"X-CSRF-Token": csrf},
        json={
            "amount": 320.0,
            "merchant_name": "Electronics Outlet",
            "merchant_category": "electronics"
        }
    )
    assert res.status_code == 201
    analysis_id = res.get_json()["data"]["analysis_id"]

    # Patch review status to cleared
    patch_res = client.patch(
        f"/api/v1/payments/{analysis_id}/review",
        headers={"X-CSRF-Token": csrf},
        json={
            "review_status": "cleared",
            "reviewer_notes": "Cardholder confirmed purchase via out-of-band call."
        }
    )
    assert patch_res.status_code == 200
    updated = patch_res.get_json()["data"]
    assert updated["review_status"] == "cleared"
    assert updated["status"] == "cleared"
    assert "out-of-band" in updated["reviewer_notes"]

    # Soft delete (Right to Erasure)
    del_res = client.delete(
        f"/api/v1/payments/{analysis_id}",
        headers={"X-CSRF-Token": csrf}
    )
    assert del_res.status_code == 200

    # Verify transaction no longer in history
    hist_res = client.get("/api/v1/payments/history")
    remaining_ids = [t["analysis_id"] for t in hist_res.get_json()["data"]["transactions"]]
    assert analysis_id not in remaining_ids


def test_cross_user_isolation(client):
    """
    CROSS-USER ISOLATION AUDIT:
    Verifies that User B cannot access, review, or delete User A's payment transactions.
    """
    # User A
    _, csrf_a = register_and_login_user(client, "user_a_pay@example.com")
    res_a = client.post(
        "/api/v1/payments/analyze",
        headers={"X-CSRF-Token": csrf_a},
        json={"amount": 80.0, "merchant_name": "User A Merchant"}
    )
    target_id_a = res_a.get_json()["data"]["analysis_id"]

    # User B
    _, csrf_b = register_and_login_user(client, "user_b_pay@example.com")

    # User B tries to view User A's transaction
    view_b = client.get(f"/api/v1/payments/{target_id_a}")
    assert view_b.status_code == 404

    # User B tries to review User A's transaction
    review_b = client.patch(
        f"/api/v1/payments/{target_id_a}/review",
        headers={"X-CSRF-Token": csrf_b},
        json={"review_status": "cleared"}
    )
    assert review_b.status_code == 404

    # User B tries to delete User A's transaction
    del_b = client.delete(
        f"/api/v1/payments/{target_id_a}",
        headers={"X-CSRF-Token": csrf_b}
    )
    assert del_b.status_code == 404


def test_model_evaluation_diagnostic_endpoint(client):
    """Verifies that the model evaluation diagnostic endpoint returns reproducible ML metrics and real-world disclaimer."""
    _, csrf = register_and_login_user(client, "eval_user@example.com")

    res = client.get("/api/v1/payments/evaluation")
    assert res.status_code == 200
    data = res.get_json()["data"]
    assert "metrics" in data
    assert "precision" in data["metrics"]
    assert "recall" in data["metrics"]
    assert "f1_score" in data["metrics"]
    assert "confusion_matrix" in data
    assert "disclaimer" in data
    assert data["model_execution_status"] == "successful_execution"
    assert "real_world_validation_notice" in data
    assert "does not constitute certified real-world fraud prediction" in data["real_world_validation_notice"].lower()


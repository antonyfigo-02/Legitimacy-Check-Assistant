"""
Integration and unit tests for the Explainable Phishing Detection engine,
API endpoints, database persistence, and validation error handlers.
"""
import pytest
from app.services.phishing_service import scan_phishing
from app.utils.sanitizer import defang_url, redact_pii, sanitize_message_for_storage


# -----------------------------------------------------------------------------
# 1. SANITIZER TESTS
# -----------------------------------------------------------------------------
def test_defang_url():
    assert defang_url("https://malicious-login.com/auth") == "hxxps://malicious-login[.]com/auth"
    assert defang_url("http://192.168.1.1/admin") == "hxxp://192[.]168[.]1[.]1/admin"
    assert defang_url("") == ""


def test_redact_pii():
    text = "Call me at 555-123-4567 or charge card 4532 1234 5678 9012 now."
    redacted = redact_pii(text)
    assert "[REDACTED_PHONE]" in redacted
    assert "[REDACTED_PAYMENT_CARD]" in redacted
    assert "4532" not in redacted


def test_sanitize_message_for_storage():
    long_msg = "A" * 200
    snippet = sanitize_message_for_storage(long_msg, max_chars=50)
    assert len(snippet) < 100
    assert "[TRUNCATED_FOR_PRIVACY]" in snippet


# -----------------------------------------------------------------------------
# 2. PHISHING ENGINE RULE TESTS
# -----------------------------------------------------------------------------
def test_safe_url_detection():
    result = scan_phishing("url", "https://www.google.com")
    assert result.risk_score <= 10.0
    assert result.classification in ("Safe", "Low")
    assert result.threat_category == "Legitimate"
    assert "hxxps://www[.]google[.]com" in result.sanitized_input


def test_ip_based_url_detection():
    result = scan_phishing("url", "http://192.168.1.100/login.php")
    assert result.risk_score >= 40.0
    indicators = [ind["name"] for ind in result.indicators]
    assert "IP-Based Hostname" in indicators
    assert result.classification in ("Medium", "High", "Critical")


def test_punycode_url_detection():
    result = scan_phishing("url", "http://xn--pypal-4ve.com/account")
    assert result.risk_score >= 35.0
    indicators = [ind["name"] for ind in result.indicators]
    assert "Punycode Internationalized Domain (IDN)" in indicators


def test_brand_impersonation_and_suspicious_tld():
    result = scan_phishing("url", "http://paypal-security-verification.xyz/login")
    assert result.risk_score >= 55.0
    assert result.classification in ("High", "Critical")
    indicators = [ind["name"] for ind in result.indicators]
    assert any("Brand Impersonation" in ind for ind in indicators)
    assert any("High-Abuse TLD" in ind for ind in indicators)


def test_dangerous_executable_download():
    result = scan_phishing("url", "http://updates-server.top/patch.exe")
    assert result.risk_score >= 60.0
    indicators = [ind["name"] for ind in result.indicators]
    assert any("Dangerous Executable Download" in ind for ind in indicators)


def test_open_redirect_detection():
    result = scan_phishing("url", "https://legit-portal.com/login?redirect=http://attacker-site.com/steal")
    indicators = [ind["name"] for ind in result.indicators]
    assert "Potential Open Redirect Vector" in indicators


def test_phishing_sms_urgency_and_credential_demand():
    sms = "URGENT: Your bank account has been suspended within 24 hours. Enter your password and PIN now to verify."
    result = scan_phishing("sms", sms)
    assert result.risk_score >= 50.0
    indicators = [ind["name"] for ind in result.indicators]
    assert "Urgent / Coercive Language" in indicators
    assert "Credential / PIN Harvesting Pattern" in indicators
    assert len(result.recommended_actions) >= 2


def test_smishing_with_embedded_phishing_link():
    msg = "USPS: Your package delivery failed. Reschedule immediately at http://usps-parcel-tracking.xyz/reschedule"
    result = scan_phishing("sms", msg)
    assert result.risk_score >= 55.0
    assert result.classification in ("High", "Critical")
    indicators = [ind["name"] for ind in result.indicators]
    assert any("Embedded Link" in ind for ind in indicators)
    assert any("Brand Impersonation" in ind for ind in indicators)


def test_empty_content_inconclusive():
    result = scan_phishing("url", "   ")
    assert result.classification == "Inconclusive"
    assert result.risk_score == 0.0


# -----------------------------------------------------------------------------
# 3. API ENDPOINTS & DATABASE PERSISTENCE TESTS
# -----------------------------------------------------------------------------
def test_api_scan_url_success(client):
    payload = {
        "input_type": "url",
        "content": "http://chase-security-verify.xyz/login"
    }
    response = client.post("/api/v1/phishing/scan", json=payload)
    assert response.status_code == 200
    data = response.get_json()
    assert data["status"] == "success"
    
    scan = data["data"]
    assert "scan_id" in scan
    assert scan["scan_id"].startswith("SCAN-PHISH-")
    assert scan["risk_score"] >= 50.0
    assert scan["classification"] in ("High", "Critical")
    assert len(scan["indicators"]) >= 2
    assert len(scan["recommended_actions"]) >= 1

    # Verify retrieval by scan_id
    get_res = client.get(f"/api/v1/phishing/scans/{scan['scan_id']}")
    assert get_res.status_code == 200
    retrieved = get_res.get_json()["data"]
    assert retrieved["scan_id"] == scan["scan_id"]
    assert retrieved["threat_category"] == scan["threat_category"]


def test_api_scan_history(client):
    # Perform a scan first
    client.post("/api/v1/phishing/scan", json={
        "input_type": "sms",
        "content": "Immediate action required: verify your identity now."
    })
    
    # Query history
    history_res = client.get("/api/v1/phishing/history?limit=10")
    assert history_res.status_code == 200
    data = history_res.get_json()
    assert data["status"] == "success"
    assert data["count"] >= 1
    assert isinstance(data["data"], list)


def test_api_scan_invalid_inputs(client):
    # Non-json
    res1 = client.post("/api/v1/phishing/scan", data="not json")
    assert res1.status_code == 400

    # Invalid input_type
    res2 = client.post("/api/v1/phishing/scan", json={"input_type": "invalid", "content": "test"})
    assert res2.status_code == 422

    # Empty content
    res3 = client.post("/api/v1/phishing/scan", json={"input_type": "url", "content": "   "})
    assert res3.status_code == 422

    # Non-string content
    res4 = client.post("/api/v1/phishing/scan", json={"input_type": "url", "content": 12345})
    assert res4.status_code == 422

    # Content too long (>10,000 chars)
    res5 = client.post("/api/v1/phishing/scan", json={"input_type": "url", "content": "A" * 10001})
    assert res5.status_code == 413


def test_api_scan_not_found(client):
    res = client.get("/api/v1/phishing/scans/SCAN-PHISH-NONEXISTENT")
    assert res.status_code == 404
    assert res.get_json()["status"] == "error"


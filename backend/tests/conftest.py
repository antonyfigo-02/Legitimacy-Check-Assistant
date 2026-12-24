import pytest
from app import create_app


@pytest.fixture
def app():
    """Create and configure a Flask application instance for testing."""
    app = create_app("testing")
    yield app


@pytest.fixture(autouse=True)
def clean_test_db(app):
    """Cleans test database tables between test executions for test isolation."""
    assert app.config.get("TESTING") is True, "Test cleanup fixture requires TESTING=True"
    db_name = str(app.config.get("DB_NAME", "")).strip()
    assert db_name and "test" in db_name.lower() and db_name != "idguard_db", (
        f"SAFETY ABORT: Refusing to truncate non-testing database '{db_name}'."
    )

    with app.app_context():
        from app.db import get_db_context
        with get_db_context() as conn:
            with conn.cursor() as cur:
                cur.execute("SET FOREIGN_KEY_CHECKS = 0;")
                cur.execute("TRUNCATE TABLE user_sessions;")
                cur.execute("TRUNCATE TABLE phishing_scans;")
                cur.execute("TRUNCATE TABLE document_verifications;")
                cur.execute("TRUNCATE TABLE face_verifications;")
                cur.execute("TRUNCATE TABLE deepfake_analyses;")
                cur.execute("TRUNCATE TABLE monitored_identities;")
                cur.execute("TRUNCATE TABLE identity_breach_records;")
                cur.execute("TRUNCATE TABLE impersonation_reports;")
                cur.execute("TRUNCATE TABLE payment_transactions;")
                cur.execute("TRUNCATE TABLE privacy_profiles;")
                cur.execute("TRUNCATE TABLE privacy_assessments;")
                cur.execute("TRUNCATE TABLE privacy_removal_requests;")
                cur.execute("TRUNCATE TABLE privacy_rights_requests;")
                cur.execute("TRUNCATE TABLE privacy_consents;")
                cur.execute("TRUNCATE TABLE privacy_status_history;")
                cur.execute("TRUNCATE TABLE threat_alerts;")
                cur.execute("TRUNCATE TABLE alert_status_history;")
                cur.execute("TRUNCATE TABLE incident_alert_links;")
                cur.execute("TRUNCATE TABLE incident_timeline_events;")
                cur.execute("TRUNCATE TABLE evidence_access_logs;")
                cur.execute("TRUNCATE TABLE evidence_reports;")
                cur.execute("TRUNCATE TABLE evidence_records;")
                cur.execute("TRUNCATE TABLE incidents;")
                cur.execute("TRUNCATE TABLE user_known_devices;")
                cur.execute("TRUNCATE TABLE account_security_events;")
                cur.execute("TRUNCATE TABLE account_security_evaluations;")
                cur.execute("TRUNCATE TABLE user_device_identifiers;")
                cur.execute("TRUNCATE TABLE risk_assessments;")
                cur.execute("TRUNCATE TABLE unified_risk_signals;")
                cur.execute("TRUNCATE TABLE risk_assessment_evidence;")
                cur.execute("TRUNCATE TABLE audit_logs;")
                cur.execute("TRUNCATE TABLE users;")
                cur.execute("SET FOREIGN_KEY_CHECKS = 1;")
            conn.commit()
    yield


@pytest.fixture
def client(app):
    """A test client for the app."""
    return app.test_client()


@pytest.fixture
def runner(app):
    """A test CLI runner for the app."""
    return app.test_cli_runner()

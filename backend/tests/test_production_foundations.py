"""
IDGuard Production Foundations Automated Test Suite (Milestones 19 & 19.1)
Verifies:
1. Production fail-fast security (SECRET_KEY length, blacklist rejection)
2. Production rate-limiting shared storage enforcement (rejection of memory://, Redis acceptance)
3. Reverse-proxy ProxyFix safety (disabled by default, configurable trust counts, dev isolation)
4. Configurable IDGUARD_STORAGE_DIR creation, canary write testing, and full CRUD isolation
5. Rate limiting on public unauthenticated endpoints (/login, /register, /phishing/scan)
6. WSGI entry point importability and initialization
"""
import os
import secrets
from pathlib import Path
from unittest.mock import patch
import pytest
from werkzeug.middleware.proxy_fix import ProxyFix

from app import create_app
from app.config import Config, ProductionConfig, ensure_storage_directories
from app.services.auth_service import register_user
from app.services.document_service import save_secure_file
from app.services.evidence_repository import (
    create_evidence_record,
    get_evidence_record_by_id,
    verify_evidence_file_integrity
)
from app.services.evidence_service import EvidenceService
from app.services.report_service import ReportService


class TestProductionConfiguration:
    """Verifies fail-fast security controls in production configuration."""

    def test_production_rejects_default_secret_key(self, monkeypatch, tmp_path):
        """ProductionConfig must reject hardcoded default secret keys."""
        monkeypatch.setenv("APP_ENV", "production")
        monkeypatch.setenv("SECRET_KEY", "dev-insecure-key-change-in-production")
        monkeypatch.setenv("RATELIMIT_STORAGE_URI", "redis://127.0.0.1:6379/0")
        monkeypatch.setenv("IDGUARD_STORAGE_DIR", str(tmp_path))
        with pytest.raises(RuntimeError, match="PRODUCTION CONFIGURATION ERROR: SECRET_KEY"):
            create_app("production")

    def test_production_rejects_empty_secret_key(self, monkeypatch, tmp_path):
        """ProductionConfig must reject empty or blank secret keys."""
        monkeypatch.setenv("APP_ENV", "production")
        monkeypatch.setenv("SECRET_KEY", "")
        monkeypatch.setenv("RATELIMIT_STORAGE_URI", "redis://127.0.0.1:6379/0")
        monkeypatch.setenv("IDGUARD_STORAGE_DIR", str(tmp_path))
        with pytest.raises(RuntimeError, match="PRODUCTION CONFIGURATION ERROR: SECRET_KEY"):
            create_app("production")

    def test_production_rejects_memory_rate_limit_storage(self, monkeypatch, tmp_path):
        """ProductionConfig must reject in-memory rate-limit storage."""
        monkeypatch.setenv("APP_ENV", "production")
        monkeypatch.setenv("SECRET_KEY", secrets.token_hex(32))
        monkeypatch.setenv("RATELIMIT_STORAGE_URI", "memory://")
        monkeypatch.setenv("IDGUARD_STORAGE_DIR", str(tmp_path))
        with pytest.raises(RuntimeError, match="In-memory rate-limit storage is prohibited in production"):
            create_app("production")

    def test_production_rejects_missing_rate_limit_storage(self, monkeypatch, tmp_path):
        """ProductionConfig must reject missing or empty RATELIMIT_STORAGE_URI."""
        monkeypatch.setenv("APP_ENV", "production")
        monkeypatch.setenv("SECRET_KEY", secrets.token_hex(32))
        monkeypatch.setenv("RATELIMIT_STORAGE_URI", "")
        monkeypatch.setenv("IDGUARD_STORAGE_DIR", str(tmp_path))
        with pytest.raises(RuntimeError, match="RATELIMIT_STORAGE_URI is unset, empty, or set to 'memory://'"):
            create_app("production")

    def test_production_rejects_unsupported_rate_limit_scheme(self, monkeypatch, tmp_path):
        """ProductionConfig must reject unsupported storage schemes."""
        monkeypatch.setenv("APP_ENV", "production")
        monkeypatch.setenv("SECRET_KEY", secrets.token_hex(32))
        monkeypatch.setenv("RATELIMIT_STORAGE_URI", "invalid-scheme://localhost:6379/0")
        monkeypatch.setenv("IDGUARD_STORAGE_DIR", str(tmp_path))
        with pytest.raises(RuntimeError, match="Unsupported RATELIMIT_STORAGE_URI scheme"):
            create_app("production")

    def test_production_accepts_strong_secret_and_redis_storage(self, monkeypatch, tmp_path):
        """ProductionConfig must initialize cleanly when a strong secret and Redis storage URI are provided."""
        strong_key = secrets.token_hex(32)
        monkeypatch.setenv("APP_ENV", "production")
        monkeypatch.setenv("SECRET_KEY", strong_key)
        monkeypatch.setenv("RATELIMIT_STORAGE_URI", "redis://127.0.0.1:6379/0")
        monkeypatch.setenv("IDGUARD_STORAGE_DIR", str(tmp_path))

        prod_app = create_app("production")
        assert prod_app is not None
        assert prod_app.config["SECRET_KEY"] == strong_key
        assert prod_app.config["RATELIMIT_STORAGE_URI"] == "redis://127.0.0.1:6379/0"

    def test_development_config_allows_fallback(self):
        """DevelopmentConfig must start without requiring manual secret key or Redis configuration."""
        dev_app = create_app("development")
        assert dev_app is not None
        assert dev_app.config["ENV"] == "development"
        assert dev_app.config["RATELIMIT_STORAGE_URI"] == "memory://"


class TestProxyFixMiddleware:
    """Verifies Werkzeug ProxyFix reverse-proxy header normalization and safety."""

    def test_proxyfix_disabled_by_default(self, monkeypatch, tmp_path):
        """ProxyFix must be disabled by default in production unless explicitly enabled."""
        monkeypatch.setenv("APP_ENV", "production")
        monkeypatch.setenv("SECRET_KEY", secrets.token_hex(32))
        monkeypatch.setenv("RATELIMIT_STORAGE_URI", "redis://127.0.0.1:6379/0")
        monkeypatch.delenv("USE_PROXYFIX", raising=False)
        monkeypatch.setenv("IDGUARD_STORAGE_DIR", str(tmp_path))

        app = create_app("production")
        assert not isinstance(app.wsgi_app, ProxyFix)

    def test_proxyfix_applied_when_explicitly_enabled(self, monkeypatch, tmp_path):
        """When USE_PROXYFIX is explicitly true in production, wsgi_app must be wrapped in ProxyFix."""
        monkeypatch.setenv("APP_ENV", "production")
        monkeypatch.setenv("SECRET_KEY", secrets.token_hex(32))
        monkeypatch.setenv("RATELIMIT_STORAGE_URI", "redis://127.0.0.1:6379/0")
        monkeypatch.setenv("USE_PROXYFIX", "true")
        monkeypatch.setenv("IDGUARD_STORAGE_DIR", str(tmp_path))

        app = create_app("production")
        assert isinstance(app.wsgi_app, ProxyFix)

    def test_proxyfix_not_applied_in_development(self, monkeypatch, tmp_path):
        """Development environment must never wrap in ProxyFix even if USE_PROXYFIX=true."""
        monkeypatch.setenv("APP_ENV", "development")
        monkeypatch.setenv("USE_PROXYFIX", "true")
        monkeypatch.setenv("IDGUARD_STORAGE_DIR", str(tmp_path))

        app = create_app("development")
        assert not isinstance(app.wsgi_app, ProxyFix)

    def test_proxyfix_configurable_trust_counts(self, monkeypatch, tmp_path):
        """Trusted proxy counts must be configurable via PROXYFIX_X_* environment variables."""
        monkeypatch.setenv("APP_ENV", "production")
        monkeypatch.setenv("SECRET_KEY", secrets.token_hex(32))
        monkeypatch.setenv("RATELIMIT_STORAGE_URI", "redis://127.0.0.1:6379/0")
        monkeypatch.setenv("USE_PROXYFIX", "true")
        monkeypatch.setenv("PROXYFIX_X_FOR", "2")
        monkeypatch.setenv("PROXYFIX_X_PROTO", "2")
        monkeypatch.setenv("PROXYFIX_X_HOST", "1")
        monkeypatch.setenv("PROXYFIX_X_PORT", "1")
        monkeypatch.setenv("PROXYFIX_X_PREFIX", "1")
        monkeypatch.setenv("IDGUARD_STORAGE_DIR", str(tmp_path))

        app = create_app("production")
        assert isinstance(app.wsgi_app, ProxyFix)
        assert app.wsgi_app.x_for == 2
        assert app.wsgi_app.x_proto == 2
        assert app.wsgi_app.x_host == 1
        assert app.wsgi_app.x_port == 1
        assert app.wsgi_app.x_prefix == 1


class TestPersistentStorageArchitecture:
    """Verifies configurable unified storage root and canary write testing."""

    def test_ensure_storage_directories_creates_all_subdirs(self, tmp_path):
        """ensure_storage_directories must create documents, evidence_vault, reports, and deepfake_temp."""
        custom_root = tmp_path / "custom_storage"
        assert not custom_root.exists()

        ensure_storage_directories(custom_root)

        assert custom_root.exists()
        assert (custom_root / "documents").is_dir()
        assert (custom_root / "evidence_vault").is_dir()
        assert (custom_root / "reports").is_dir()
        assert (custom_root / "deepfake_temp").is_dir()

        # Canary file must be cleaned up
        assert not (custom_root / ".canary_write_test").exists()

    def test_ensure_storage_directories_fails_when_unwritable(self, tmp_path):
        """ensure_storage_directories must raise PermissionError if storage directory cannot be written to."""
        canary_target = tmp_path / "protected_storage"
        canary_target.mkdir()

        with patch.object(Path, "write_text", side_effect=PermissionError("simulated read-only mount")):
            with pytest.raises(PermissionError, match="STORAGE ACCESS ERROR"):
                ensure_storage_directories(canary_target)


class TestPersistentStorageOperationsWithCustomDir:
    """Verifies complete end-to-end CRUD operations against a custom IDGUARD_STORAGE_DIR."""

    @pytest.fixture
    def custom_storage_app(self, tmp_path, monkeypatch):
        """Creates a testing app with an isolated custom IDGUARD_STORAGE_DIR."""
        custom_dir = tmp_path / "persistent_vault"
        monkeypatch.setenv("IDGUARD_STORAGE_DIR", str(custom_dir))

        app = create_app("testing")
        yield app, custom_dir

    def test_document_save_and_retrieve_in_custom_storage(self, custom_storage_app):
        """Document files must be stored inside custom storage root documents directory."""
        app, custom_dir = custom_storage_app
        with app.app_context():
            doc_bytes = b"%PDF-1.4 Mock document verification content for storage test"
            file_path_str, sha256_hash = save_secure_file(doc_bytes, ".pdf")

            file_path = Path(file_path_str)
            assert file_path.exists()
            assert file_path.parent == custom_dir / "documents"
            assert file_path.read_bytes() == doc_bytes

    def test_evidence_save_and_integrity_check_in_custom_storage(self, custom_storage_app):
        """Evidence vault files must be saved under custom evidence_vault/<user_id> and pass SHA-256 integrity."""
        app, custom_dir = custom_storage_app
        with app.app_context():
            u = register_user("Vault User", "vault_user_storage@test.local", "Valid_P@ssw0rd123!", "127.0.0.1")
            user_id = u["id"]

            rec = create_evidence_record(
                user_id=user_id,
                evidence_id="EV-TEST-1001",
                source_module="MODULE_01_DOCUMENT",
                source_record_type="document_verification",
                source_record_id="101",
                evidence_type="forensic_artifact",
                title="Passport Verification Artifact",
                description="Test evidence storage isolation",
                payload_dict={"sample": "data", "status": "verified"},
                original_filename="passport_scan.json"
            )

            assert rec is not None
            evidence_id = rec["id"]

            # Verify file exists on physical disk in custom directory
            expected_vault_dir = custom_dir / "evidence_vault" / str(user_id)
            assert expected_vault_dir.is_dir()

            # Verify cryptographic integrity check succeeds
            is_intact, outcome, updated_rec = verify_evidence_file_integrity(evidence_id, user_id)
            assert is_intact is True
            assert outcome == "intact"

    def test_report_generation_and_storage_in_custom_dir(self, custom_storage_app):
        """Forensic reports must be saved under custom reports/<user_id> directory."""
        app, custom_dir = custom_storage_app
        with app.app_context():
            u = register_user("Report User", "rep_user_storage@test.local", "Valid_P@ssw0rd123!", "127.0.0.1")
            user_id = u["id"]
            service = ReportService()

            report_record = service.generate_summary_report(
                user_id=user_id,
                report_format="pdf"
            )

            assert report_record is not None
            expected_report_dir = custom_dir / "reports" / str(user_id)
            assert expected_report_dir.is_dir()

            # Verify download retrieval and SHA-256 match
            file_path, filename, mime_type, err = service.get_report_file_for_download(
                report_record["report_id"], user_id
            )
            assert err is None
            assert file_path is not None
            assert file_path.exists()
            assert file_path.parent == expected_report_dir

    def test_deepfake_temp_storage_root_configured(self, custom_storage_app):
        """Deepfake temp directory must resolve to custom storage root deepfake_temp."""
        app, custom_dir = custom_storage_app
        assert app.config["DEEPFAKE_TEMP_STORAGE_DIR"] == custom_dir / "deepfake_temp"
        assert (custom_dir / "deepfake_temp").is_dir()

    def test_user_storage_access_isolation(self, custom_storage_app):
        """User B must never be able to download or inspect User A's evidence vault files."""
        app, custom_dir = custom_storage_app
        with app.app_context():
            user_a = register_user("User A", "user_a_storage@test.local", "P@ssword123!", "127.0.0.1")
            user_b = register_user("User B", "user_b_storage@test.local", "P@ssword123!", "127.0.0.1")

            rec_a = create_evidence_record(
                user_id=user_a["id"],
                evidence_id="EV-USER-A-ISO",
                source_module="MODULE_01_DOCUMENT",
                source_record_type="document_verification",
                source_record_id="101",
                evidence_type="forensic_artifact",
                title="Confidential User A Evidence",
                description="Private",
                payload_dict={"secret": "user_a_data"}
            )

            # User B attempts to access User A's evidence
            file_path, filename, mime, err = EvidenceService().get_file_for_download(
                rec_a["id"], user_b["id"]
            )
            assert file_path is None
            assert "not found" in err.lower()

    def test_volume_persistence_across_restart(self, custom_storage_app, tmp_path, monkeypatch):
        """Simulates container restart: storage files remain fully intact when re-initialized."""
        app1, custom_dir = custom_storage_app

        # Write test evidence
        with app1.app_context():
            u = register_user("Persist User", "persist_user@test.local", "P@ssword123!", "127.0.0.1")
            user_id = u["id"]

            rec = create_evidence_record(
                user_id=user_id,
                evidence_id="EV-PERSIST-101",
                source_module="MODULE_02_FACE",
                source_record_type="face_verification",
                source_record_id="5",
                evidence_type="biometric_evidence",
                title="Face Verification Record",
                description="Persistence test record",
                payload_dict={"face_match": True, "confidence": 0.95},
                original_filename="selfie.json"
            )
            rec_id = rec["id"]

        # Simulate fresh app startup with identical volume mount
        monkeypatch.setenv("IDGUARD_STORAGE_DIR", str(custom_dir))
        app2 = create_app("testing")

        with app2.app_context():
            is_intact, outcome, _ = verify_evidence_file_integrity(rec_id, user_id)
            assert is_intact is True
            assert outcome == "intact"


class TestRateLimiterAbuseProtection:
    """Verifies Flask-Limiter HTTP 429 enforcement on sensitive public endpoints."""

    @pytest.fixture
    def rate_limited_client(self, tmp_path, monkeypatch):
        """Creates a dedicated client with rate limiting enabled and low thresholds for fast testing."""
        monkeypatch.setenv("TEST_ENABLE_RATELIMIT", "true")
        monkeypatch.setenv("RATELIMIT_AUTH_LOGIN", "2/minute")
        monkeypatch.setenv("RATELIMIT_AUTH_REGISTER", "2/minute")
        monkeypatch.setenv("RATELIMIT_PHISHING_SCAN", "2/minute")
        monkeypatch.setenv("IDGUARD_STORAGE_DIR", str(tmp_path))

        from app.limiter import limiter
        app = create_app("testing")
        limiter.reset()

        with app.test_client() as client:
            yield client

    def test_login_rate_limit_exceeded(self, rate_limited_client):
        """Repeated rapid login attempts must be throttled with HTTP 429."""
        payload = {"email": "ratelimit_test@example.com", "password": "WrongPassword123!"}

        # Request 1: allowed
        r1 = rate_limited_client.post("/api/v1/auth/login", json=payload)
        assert r1.status_code in (401, 422)

        # Request 2: allowed
        r2 = rate_limited_client.post("/api/v1/auth/login", json=payload)
        assert r2.status_code in (401, 422)

        # Request 3: throttled
        r3 = rate_limited_client.post("/api/v1/auth/login", json=payload)
        assert r3.status_code == 429
        data = r3.get_json()
        assert data["status_code"] == 429
        assert "Rate limit exceeded" in data["message"]

    def test_register_rate_limit_exceeded(self, rate_limited_client):
        """Repeated rapid registration attempts must be throttled with HTTP 429."""
        payload = {
            "full_name": "Test User",
            "email": "register_limit@example.com",
            "password": "Password123!",
            "confirm_password": "Password123!"
        }

        # Request 1: allowed
        r1 = rate_limited_client.post("/api/v1/auth/register", json=payload)
        assert r1.status_code in (201, 422)

        # Request 2: allowed
        r2 = rate_limited_client.post("/api/v1/auth/register", json=payload)
        assert r2.status_code in (201, 422)

        # Request 3: throttled
        r3 = rate_limited_client.post("/api/v1/auth/register", json=payload)
        assert r3.status_code == 429
        data = r3.get_json()
        assert data["status_code"] == 429

    def test_phishing_scan_rate_limit_exceeded(self, rate_limited_client):
        """Repeated rapid phishing scans must be throttled with HTTP 429."""
        payload = {
            "input_type": "url",
            "content": "https://secure-login-example.com/test"
        }

        # Request 1: allowed
        r1 = rate_limited_client.post("/api/v1/phishing/scan", json=payload)
        assert r1.status_code == 200

        # Request 2: allowed
        r2 = rate_limited_client.post("/api/v1/phishing/scan", json=payload)
        assert r2.status_code == 200

        # Request 3: throttled
        r3 = rate_limited_client.post("/api/v1/phishing/scan", json=payload)
        assert r3.status_code == 429
        data = r3.get_json()
        assert data["status_code"] == 429


class TestWSGIEntrypoints:
    """Verifies that production WSGI entrypoints are importable and functional."""

    def test_backend_wsgi_import(self, monkeypatch, tmp_path):
        """backend/wsgi.py must import cleanly in production mode when required env vars are present."""
        import sys
        monkeypatch.setenv("APP_ENV", "production")
        monkeypatch.setenv("SECRET_KEY", secrets.token_hex(32))
        monkeypatch.setenv("RATELIMIT_STORAGE_URI", "redis://127.0.0.1:6379/0")
        monkeypatch.setenv("IDGUARD_STORAGE_DIR", str(tmp_path))
        monkeypatch.delitem(sys.modules, "wsgi", raising=False)

        import wsgi as root_wsgi
        assert root_wsgi.app is not None
        assert hasattr(root_wsgi.app, "wsgi_app")
        assert root_wsgi.app.config["ENV"] == "production"

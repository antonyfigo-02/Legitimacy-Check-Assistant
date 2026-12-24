import os
from pathlib import Path
from typing import Optional
from dotenv import load_dotenv

# Base directory for the backend
BASE_DIR = Path(__file__).resolve().parent.parent

# Load .env file from backend root or project root with override=True
load_dotenv(BASE_DIR / ".env", override=True)
load_dotenv(BASE_DIR.parent / ".env", override=True)

# Known insecure default secret keys that MUST NOT be used in production
INSECURE_SECRET_FALLBACKS = {
    "dev-insecure-key-change-in-production",
    "change-this-to-a-secure-random-32-byte-hex-string",
    "replace-with-a-secure-random-32-byte-hex-string",
    "your_secure_db_password",
    "your_secret_key_here",
    "secret",
    "password",
    "",
}


class Config:
    """Base application configuration."""

    SERVICE_NAME = "idguard-api"
    VERSION = "1.0.0"
    SECRET_KEY = os.getenv("SECRET_KEY", "dev-insecure-key-change-in-production")

    # Environment (prefers explicit APP_ENV over deprecated FLASK_ENV)
    ENV = os.getenv("APP_ENV", os.getenv("FLASK_ENV", "development")).lower()
    DEBUG = False
    TESTING = False

    # Server configuration
    HOST = os.getenv("FLASK_HOST", "127.0.0.1")
    PORT = int(os.getenv("PORT", os.getenv("FLASK_PORT", 5000)))

    # Database configuration (MySQL 8)
    DB_HOST = os.getenv("DB_HOST", "127.0.0.1")
    DB_PORT = int(os.getenv("DB_PORT", 3306))
    DB_NAME = os.getenv("DB_NAME", "idguard_db")
    DB_USER = os.getenv("DB_USER", "idguard_user")
    DB_PASSWORD = os.getenv("DB_PASSWORD", "")

    # CORS configuration
    CORS_ORIGINS = [
        origin.strip()
        for origin in os.getenv(
            "CORS_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173"
        ).split(",")
        if origin.strip()
    ]

    # Reverse Proxy / HTTPS Gateway Configuration (ProxyFix)
    # Disabled by default unless explicitly enabled via USE_PROXYFIX=true
    USE_PROXYFIX = os.getenv("USE_PROXYFIX", "false").lower() in ("true", "1", "yes")
    PROXYFIX_X_FOR = int(os.getenv("PROXYFIX_X_FOR", "1"))
    PROXYFIX_X_PROTO = int(os.getenv("PROXYFIX_X_PROTO", "1"))
    PROXYFIX_X_HOST = int(os.getenv("PROXYFIX_X_HOST", "0"))
    PROXYFIX_X_PORT = int(os.getenv("PROXYFIX_X_PORT", "1"))
    PROXYFIX_X_PREFIX = int(os.getenv("PROXYFIX_X_PREFIX", "0"))

    # Configurable Storage Roots (Persisted via Docker volume / Railway mount)
    DEFAULT_STORAGE_ROOT = BASE_DIR / "storage"
    STORAGE_ROOT = Path(os.getenv("IDGUARD_STORAGE_DIR", str(DEFAULT_STORAGE_ROOT))).resolve()
    DOCUMENTS_STORAGE_DIR = STORAGE_ROOT / "documents"
    EVIDENCE_STORAGE_DIR = STORAGE_ROOT / "evidence_vault"
    REPORTS_STORAGE_DIR = STORAGE_ROOT / "reports"
    DEEPFAKE_TEMP_STORAGE_DIR = STORAGE_ROOT / "deepfake_temp"

    # Rate Limiting Configuration (Abuse Prevention)
    RATELIMIT_ENABLED = os.getenv("RATELIMIT_ENABLED", "true").lower() in ("true", "1", "yes")
    RATELIMIT_STORAGE_URI = os.getenv("RATELIMIT_STORAGE_URI", "memory://")
    RATELIMIT_DEFAULT = os.getenv("RATELIMIT_DEFAULT", "200 per day;50 per hour")
    RATELIMIT_AUTH_LOGIN = os.getenv("RATELIMIT_AUTH_LOGIN", "10 per minute")
    RATELIMIT_AUTH_REGISTER = os.getenv("RATELIMIT_AUTH_REGISTER", "5 per hour")
    RATELIMIT_PHISHING_SCAN = os.getenv("RATELIMIT_PHISHING_SCAN", "30 per minute")

    # OCR Configuration
    TESSERACT_CMD = os.getenv("TESSERACT_CMD", r"C:\Program Files\Tesseract-OCR\tesseract.exe")

    # Face Biometrics Configuration (YuNet & SFace)
    MODELS_DIR = Path(__file__).resolve().parent / "models" / "weights"
    YUNET_MODEL_PATH = str(MODELS_DIR / "face_detection_yunet_2023mar.onnx")
    SFACE_MODEL_PATH = str(MODELS_DIR / "face_recognition_sface_2021dec.onnx")
    FACE_MATCH_THRESHOLD = float(os.getenv("FACE_MATCH_THRESHOLD", "0.363"))

    # Deepfake Detection Configuration (ViT ONNX & Forensic Analyzers)
    DEEPFAKE_MODEL_PATH = str(MODELS_DIR / "deepfake_detector_vit_v2_quantized.onnx")
    DEEPFAKE_MAX_IMAGE_SIZE_BYTES = int(os.getenv("DEEPFAKE_MAX_IMAGE_SIZE_BYTES", str(10 * 1024 * 1024)))
    DEEPFAKE_MAX_VIDEO_SIZE_BYTES = int(os.getenv("DEEPFAKE_MAX_VIDEO_SIZE_BYTES", str(50 * 1024 * 1024)))
    DEEPFAKE_MAX_VIDEO_DURATION_SEC = int(os.getenv("DEEPFAKE_MAX_VIDEO_DURATION_SEC", "60"))
    DEEPFAKE_MAX_SAMPLED_FRAMES = int(os.getenv("DEEPFAKE_MAX_SAMPLED_FRAMES", "25"))
    DEEPFAKE_HIGH_THRESHOLD = float(os.getenv("DEEPFAKE_HIGH_THRESHOLD", "0.70"))
    DEEPFAKE_MEDIUM_THRESHOLD = float(os.getenv("DEEPFAKE_MEDIUM_THRESHOLD", "0.40"))

    # Module 05: Identity Exposure & Breach Intelligence Configuration
    HIBP_API_KEY = os.getenv("HIBP_API_KEY", "")
    HIBP_API_BASE_URL = os.getenv("HIBP_API_BASE_URL", "https://haveibeenpwned.com/api/v3")
    IDENTITY_FINGERPRINT_SALT = os.getenv("IDENTITY_FINGERPRINT_SALT", "idguard_identity_salt_v1")
    IDENTITY_DEMO_MODE = os.getenv("IDENTITY_DEMO_MODE", "true").lower() in ("true", "1", "yes")

    # Module 06: Payment Fraud Detection & Transaction Velocity Configuration
    PAYMENT_MAX_BATCH_SIZE = int(os.getenv("PAYMENT_MAX_BATCH_SIZE", "500"))
    PAYMENT_HIGH_RISK_THRESHOLD = float(os.getenv("PAYMENT_HIGH_RISK_THRESHOLD", "60.0"))
    PAYMENT_CRITICAL_RISK_THRESHOLD = float(os.getenv("PAYMENT_CRITICAL_RISK_THRESHOLD", "85.0"))
    PAYMENT_MEDIUM_RISK_THRESHOLD = float(os.getenv("PAYMENT_MEDIUM_RISK_THRESHOLD", "30.0"))
    PAYMENT_VELOCITY_WINDOW_MINUTES = int(os.getenv("PAYMENT_VELOCITY_WINDOW_MINUTES", "10"))
    PAYMENT_VELOCITY_THRESHOLD = int(os.getenv("PAYMENT_VELOCITY_THRESHOLD", "3"))
    PAYMENT_SUPPORTED_CURRENCIES = [
        c.strip().upper()
        for c in os.getenv(
            "PAYMENT_SUPPORTED_CURRENCIES",
            "USD,EUR,GBP,CAD,AUD,JPY,INR,SGD,CHF,AED,NZD"
        ).split(",")
        if c.strip()
    ]

    # Module 07: Account Security Monitoring & Device Token Configuration
    ACCOUNT_SECURITY_RETENTION_DAYS = int(os.getenv("ACCOUNT_SECURITY_RETENTION_DAYS", "90"))
    DEVICE_ID_COOKIE_NAME = "idguard_device_id"
    DEVICE_ID_MAX_AGE_DAYS = int(os.getenv("DEVICE_ID_MAX_AGE_DAYS", "90"))
    DEVICE_FINGERPRINT_SALT = os.getenv("DEVICE_FINGERPRINT_SALT", "idguard_device_salt_secret_2026")

    def __init__(self):
        storage_dir = os.getenv("IDGUARD_STORAGE_DIR")
        if storage_dir:
            self.STORAGE_ROOT = Path(storage_dir).resolve()
            self.DOCUMENTS_STORAGE_DIR = self.STORAGE_ROOT / "documents"
            self.EVIDENCE_STORAGE_DIR = self.STORAGE_ROOT / "evidence_vault"
            self.REPORTS_STORAGE_DIR = self.STORAGE_ROOT / "reports"
            self.DEEPFAKE_TEMP_STORAGE_DIR = self.STORAGE_ROOT / "deepfake_temp"


def get_storage_root() -> Path:
    """Returns active storage root directory from active Flask app config, environment, or default."""
    from flask import current_app
    try:
        if current_app:
            return Path(current_app.config.get("STORAGE_ROOT", Config.STORAGE_ROOT))
    except Exception:
        pass
    env_dir = os.getenv("IDGUARD_STORAGE_DIR")
    if env_dir:
        return Path(env_dir).resolve()
    return Config.STORAGE_ROOT


def ensure_storage_directories(storage_root: Optional[Path] = None):
    """
    Ensures all storage subdirectories exist and verifies write permissions.
    Raises PermissionError if the target storage location cannot be written to.
    """
    root = storage_root or get_storage_root()
    subdirs = [
        root / "documents",
        root / "evidence_vault",
        root / "reports",
        root / "deepfake_temp"
    ]
    for d in subdirs:
        d.mkdir(parents=True, exist_ok=True)

    # Verify write access with canary test
    canary = root / ".canary_write_test"
    try:
        canary.write_text("ok", encoding="utf-8")
        canary.unlink(missing_ok=True)
    except Exception as e:
        raise PermissionError(
            f"STORAGE ACCESS ERROR: Storage root '{root}' is not writable by current process: {e}"
        )


class DevelopmentConfig(Config):
    """Development environment configuration."""

    DEBUG = True


class TestingConfig(Config):
    """Testing environment configuration."""

    ENV = "testing"
    TESTING = True
    DEBUG = True
    DB_NAME = os.getenv("TEST_DB_NAME", "idguard_test_db")
    RATELIMIT_ENABLED = False

    def __init__(self):
        super().__init__()
        self.RATELIMIT_ENABLED = os.getenv("TEST_ENABLE_RATELIMIT", "false").lower() in ("true", "1", "yes")
        if os.getenv("RATELIMIT_AUTH_LOGIN"):
            self.RATELIMIT_AUTH_LOGIN = os.getenv("RATELIMIT_AUTH_LOGIN")
        if os.getenv("RATELIMIT_AUTH_REGISTER"):
            self.RATELIMIT_AUTH_REGISTER = os.getenv("RATELIMIT_AUTH_REGISTER")
        if os.getenv("RATELIMIT_PHISHING_SCAN"):
            self.RATELIMIT_PHISHING_SCAN = os.getenv("RATELIMIT_PHISHING_SCAN")


class ProductionConfig(Config):
    """Production environment configuration with strict security enforcement."""

    ENV = "production"
    DEBUG = False
    TESTING = False

    def __init__(self):
        super().__init__()
        # 1. Enforce strong, non-default SECRET_KEY
        secret = os.getenv("SECRET_KEY", "").strip()
        lower_secret = secret.lower()
        is_known_insecure = (
            secret in INSECURE_SECRET_FALLBACKS
            or "change-in-production" in lower_secret
            or "change-me" in lower_secret
            or "your-secret" in lower_secret
            or "dev-secret" in lower_secret
            or "insecure" in lower_secret
        )
        if not secret or is_known_insecure or len(secret) < 16:
            raise RuntimeError(
                "PRODUCTION CONFIGURATION ERROR: SECRET_KEY environment variable is missing, "
                "too short (<16 chars), or set to an insecure default. A secure random secret "
                "is mandatory in production."
            )
        self.SECRET_KEY = secret

        # 2. Enforce shared rate-limit storage (in-memory prohibited in multi-worker production)
        rate_storage = os.getenv("RATELIMIT_STORAGE_URI", "").strip()
        if not rate_storage or rate_storage.lower() == "memory://" or rate_storage.lower().startswith("memory:"):
            raise RuntimeError(
                "PRODUCTION CONFIGURATION ERROR: RATELIMIT_STORAGE_URI is unset, empty, or set to 'memory://'. "
                "In-memory rate-limit storage is prohibited in production multi-worker environments. "
                "A shared storage backend URI (e.g. redis://[[username]:password@]host[:port][/database] "
                "or rediss:// for TLS) is mandatory via the RATELIMIT_STORAGE_URI environment variable."
            )
        valid_schemes = ("redis://", "rediss://", "memcached://")
        if not any(rate_storage.lower().startswith(s) for s in valid_schemes):
            raise RuntimeError(
                f"PRODUCTION CONFIGURATION ERROR: Unsupported RATELIMIT_STORAGE_URI scheme in '{rate_storage}'. "
                f"Supported schemes: {', '.join(valid_schemes)}."
            )
        self.RATELIMIT_STORAGE_URI = rate_storage

        # 3. Dynamic reverse-proxy configuration (disabled by default unless explicitly configured)
        self.USE_PROXYFIX = os.getenv("USE_PROXYFIX", "false").lower() in ("true", "1", "yes")
        self.PROXYFIX_X_FOR = int(os.getenv("PROXYFIX_X_FOR", "1"))
        self.PROXYFIX_X_PROTO = int(os.getenv("PROXYFIX_X_PROTO", "1"))
        self.PROXYFIX_X_HOST = int(os.getenv("PROXYFIX_X_HOST", "0"))
        self.PROXYFIX_X_PORT = int(os.getenv("PROXYFIX_X_PORT", "1"))
        self.PROXYFIX_X_PREFIX = int(os.getenv("PROXYFIX_X_PREFIX", "0"))

        # 4. Storage directory root
        storage_dir = os.getenv("IDGUARD_STORAGE_DIR")
        if storage_dir:
            self.STORAGE_ROOT = Path(storage_dir).resolve()
            self.DOCUMENTS_STORAGE_DIR = self.STORAGE_ROOT / "documents"
            self.EVIDENCE_STORAGE_DIR = self.STORAGE_ROOT / "evidence_vault"
            self.REPORTS_STORAGE_DIR = self.STORAGE_ROOT / "reports"
            self.DEEPFAKE_TEMP_STORAGE_DIR = self.STORAGE_ROOT / "deepfake_temp"


config_by_name = {
    "development": DevelopmentConfig,
    "testing": TestingConfig,
    "production": ProductionConfig,
}

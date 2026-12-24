"""
IDGuard Rate Limiting Extension
Protects public unauthenticated endpoints (login, register, phishing scan) against abuse.
Uses Flask-Limiter with configurable storage backend (in-memory for dev/test, Redis/DB for production).
"""
import os
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

limiter = Limiter(
    key_func=get_remote_address,
    default_limits=[os.getenv("RATELIMIT_DEFAULT", "200 per day;50 per hour")],
    storage_uri=os.getenv("RATELIMIT_STORAGE_URI", "memory://"),
    strategy="fixed-window",
    headers_enabled=True,
)


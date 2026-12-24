"""
IDGuard Privacy-Conscious Device Detection
Extracts coarse browser, operating system, and device category metadata from User-Agent.
Computes a server-side keyed pseudonymous device fingerprint without invasive client probing.
Zero canvas, audio, font, or GPU fingerprinting.
"""
import hmac
import hashlib
import re
import os
from typing import Dict, Optional, Tuple

DEVICE_SALT = os.getenv("DEVICE_FINGERPRINT_SALT", "idguard_device_salt_secret_2026")


def parse_coarse_user_agent(user_agent_str: Optional[str]) -> Dict[str, str]:
    """
    Parses coarse, privacy-respecting client metadata from User-Agent string.
    Returns:
        - browser_family (e.g. 'Google Chrome', 'Mozilla Firefox', 'Apple Safari', 'Microsoft Edge')
        - browser_version_family (e.g. '124.x')
        - os_family (e.g. 'Windows', 'macOS', 'Linux', 'iOS', 'Android')
        - device_category ('desktop', 'mobile', 'tablet')
    """
    if not user_agent_str or not user_agent_str.strip():
        return {
            "browser_family": "Unknown Browser",
            "browser_version_family": "Unknown",
            "os_family": "Unknown OS",
            "device_category": "desktop"
        }

    ua = user_agent_str.strip()
    ua_lower = ua.lower()

    # 1. Device Category
    device_category = "desktop"
    if "tablet" in ua_lower or "ipad" in ua_lower:
        device_category = "tablet"
    elif "mobi" in ua_lower or "android" in ua_lower or "iphone" in ua_lower:
        device_category = "mobile"

    # 2. Operating System Family (check iOS / Android before macOS because iOS UAs contain 'like Mac OS X')
    os_family = "Unknown OS"
    if "iphone" in ua_lower or "ipad" in ua_lower or "ipod" in ua_lower:
        os_family = "iOS"
    elif "android" in ua_lower:
        os_family = "Android"
    elif "windows" in ua_lower:
        os_family = "Windows"
    elif "macintosh" in ua_lower or "mac os" in ua_lower:
        os_family = "macOS"
    elif "linux" in ua_lower:
        os_family = "Linux"
    elif "cros" in ua_lower:
        os_family = "ChromeOS"

    # 3. Browser Family and Version Family
    browser_family = "Unknown Browser"
    browser_version_family = "Unknown"

    # Ordering matters because Edge, Opera, Chrome share tokens
    if "edg/" in ua_lower or "edge/" in ua_lower:
        browser_family = "Microsoft Edge"
        m = re.search(r'edg[e]?/(\d+)', ua_lower)
        if m:
            browser_version_family = f"{m.group(1)}.x"
    elif "opr/" in ua_lower or "opera" in ua_lower:
        browser_family = "Opera"
        m = re.search(r'opr/(\d+)', ua_lower)
        if m:
            browser_version_family = f"{m.group(1)}.x"
    elif "brave" in ua_lower:
        browser_family = "Brave"
        m = re.search(r'chrome/(\d+)', ua_lower)
        if m:
            browser_version_family = f"{m.group(1)}.x"
    elif "chrome/" in ua_lower and "safari" in ua_lower:
        browser_family = "Google Chrome"
        m = re.search(r'chrome/(\d+)', ua_lower)
        if m:
            browser_version_family = f"{m.group(1)}.x"
    elif "firefox/" in ua_lower:
        browser_family = "Mozilla Firefox"
        m = re.search(r'firefox/(\d+)', ua_lower)
        if m:
            browser_version_family = f"{m.group(1)}.x"
    elif "safari/" in ua_lower and "chrome" not in ua_lower:
        browser_family = "Apple Safari"
        m = re.search(r'version/(\d+)', ua_lower)
        if m:
            browser_version_family = f"{m.group(1)}.x"

    return {
        "browser_family": browser_family,
        "browser_version_family": browser_version_family,
        "os_family": os_family,
        "device_category": device_category
    }


def compute_device_fingerprint(
    user_id: Optional[int],
    browser_family: str,
    os_family: str,
    device_category: str
) -> str:
    """
    Computes a server-side keyed pseudonymous browser-profile fingerprint.
    
    IMPORTANT ARCHITECTURAL SEMANTICS (Milestone 12.1 Audit):
    - This hash is derived strictly from coarse User-Agent metadata (browser family,
      OS family, device category) and user scoping.
    - It is a BROWSER-PROFILE FINGERPRINT, NOT A UNIQUE PHYSICAL HARDWARE IDENTIFIER.
    - Multiple distinct physical devices running the same OS and browser will produce
      identical profile hashes (expected collisions).
    - Updating a browser (e.g. major version release) or upgrading an OS may change
      or alter the extracted profile.
    - This profile hash MUST NOT be represented as proof of a specific physical device,
      nor used as an authentication credential.
    """
    scope = f"{user_id or 0}:{browser_family}:{os_family}:{device_category}"
    return hmac.new(
        DEVICE_SALT.encode("utf-8"),
        scope.encode("utf-8"),
        hashlib.sha256
    ).hexdigest()


# Explicit semantic alias distinguishing browser profile from physical device
compute_browser_profile_fingerprint = compute_device_fingerprint


# -----------------------------------------------------------------------------
# First-Party Cryptographically Random Device Identifier Tokens
# -----------------------------------------------------------------------------

DEVICE_ID_COOKIE_NAME = "idguard_device_id"
DEVICE_ID_MAX_AGE_DAYS = 90
DEVICE_ID_MAX_AGE_SECONDS = DEVICE_ID_MAX_AGE_DAYS * 24 * 60 * 60


def generate_first_party_device_id() -> str:
    """
    Generates a cryptographically secure, random first-party device identifier.
    Contains at least 128 bits of entropy (256-bit token via secrets.token_urlsafe(32)).
    Issued only to authenticated clients via HttpOnly, Secure, SameSite=Lax cookies.
    """
    import secrets
    return secrets.token_urlsafe(32)


def hash_device_identifier(raw_device_id: str) -> str:
    """
    Computes the server-side cryptographic hash (SHA-256) of a device identifier cookie.
    Only the hash is persisted in MySQL user_device_identifiers; raw tokens are never stored.
    """
    if not raw_device_id:
        return ""
    return hashlib.sha256(raw_device_id.strip().encode("utf-8")).hexdigest()


def compute_identity_correlation_hash(identifier: str) -> str:
    """
    Computes a keyed HMAC-SHA256 of a normalized login identifier (e.g. email)
    for correlation of failed attempts across unknown accounts.
    Prevents account enumeration while keeping audit correlation possible.
    Never exposed in public or user-facing API responses.
    """
    if not identifier:
        return ""
    norm = identifier.strip().lower()
    return hmac.new(
        DEVICE_SALT.encode("utf-8"),
        norm.encode("utf-8"),
        hashlib.sha256
    ).hexdigest()



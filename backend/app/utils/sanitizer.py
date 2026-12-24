"""
IDGuard Input Sanitizer & Defanging Utilities
Provides secure defanging of malicious URLs and privacy-preserving PII redaction
to prevent drive-by downloads or unnecessary storage of private message content.
"""
import re
import hashlib
from typing import Tuple


def compute_sha256(content: str) -> str:
    """Computes standard lowercase SHA-256 hex digest of string content."""
    return hashlib.sha256(content.encode("utf-8", errors="replace")).hexdigest()


def defang_url(url: str) -> str:
    """
    Transforms active URLs into inert, non-executable strings for safe display.
    Examples:
        'http://example.com' -> 'hxxp://example[.]com'
        'https://192.168.1.1/login' -> 'hxxps://192[.]168[.]1[.]1/login'
    """
    if not url:
        return ""
        
    defanged = url.strip()
    # Replace protocols
    defanged = re.sub(r'^https://', 'hxxps://', defanged, flags=re.IGNORECASE)
    defanged = re.sub(r'^http://', 'hxxp://', defanged, flags=re.IGNORECASE)
    defanged = re.sub(r'^ftp://', 'fxp://', defanged, flags=re.IGNORECASE)
    
    # Bracket dots in the host/domain portion
    parts = defanged.split('/', 3)
    if len(parts) >= 3:
        host_part = parts[2].replace('.', '[.]')
        defanged = f"{parts[0]}//{host_part}" + (('/' + parts[3]) if len(parts) > 3 else '')
    else:
        defanged = defanged.replace('.', '[.]')
        
    return defanged


def redact_pii(text: str) -> str:
    """
    Redacts credit card numbers, phone numbers, and SSNs from message text
    before database persistence to comply with privacy mandates.
    """
    if not text:
        return ""
        
    # Redact credit card numbers (13-19 digits with optional hyphens/spaces)
    cc_pattern = r'\b(?:\d{4}[ -]?){3}(?:\d{1,4})\b'
    redacted = re.sub(cc_pattern, '[REDACTED_PAYMENT_CARD]', text)
    
    # Redact US/International phone numbers
    phone_pattern = r'\b(?:\+?\d{1,3}[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}\b'
    redacted = re.sub(phone_pattern, '[REDACTED_PHONE]', redacted)
    
    # Redact SSN pattern
    ssn_pattern = r'\b\d{3}-\d{2}-\d{4}\b'
    redacted = re.sub(ssn_pattern, '[REDACTED_SSN]', redacted)
    
    return redacted


def sanitize_message_for_storage(text: str, max_chars: int = 150) -> str:
    """
    Creates a privacy-safe truncated snippet of message content for database storage.
    Ensures personal content is redacted and bounded.
    """
    if not text:
        return ""
    
    clean = redact_pii(text.strip())
    if len(clean) > max_chars:
        return clean[:max_chars] + "... [TRUNCATED_FOR_PRIVACY]"
    return clean


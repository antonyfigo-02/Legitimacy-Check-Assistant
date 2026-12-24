"""
IDGuard Explainable Phishing & Deceptive Content Analysis Engine
Implements deterministic, rule-based heuristics for inspecting URLs, SMS messages,
and email content without making unverified claims of machine learning models.
"""
import re
import ipaddress
import math
from urllib.parse import urlparse, parse_qs
from typing import Dict, Any, List, Optional
from ..utils.sanitizer import defang_url, compute_sha256, sanitize_message_for_storage

# Known high-abuse or commonly abused TLDs in phishing campaigns
SUSPICIOUS_TLDS = {
    "top", "xyz", "fit", "work", "click", "gq", "cf", "tk", "ml", "ga", 
    "buzz", "rest", "support", "online", "site", "live", "space", "monster",
    "cam", "link", "bid", "loan", "stream", "date", "racing", "win"
}

# Known URL shorteners that conceal true destinations
URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "is.gd", "cutt.ly", "ow.ly", "buff.ly",
    "goo.gl", "rebrand.ly", "shorturl.at", "tiny.cc", "v.gd"
}

# Major targeted brands frequently spoofed in credential harvesting
TARGETED_BRANDS = {
    "paypal": ["paypal", "pay-pal", "paypal-security", "paypal-verify"],
    "apple": ["apple", "appleid", "icloud-verify", "apple-support"],
    "microsoft": ["microsoft", "office365", "ms-verify", "outlook-security"],
    "google": ["google", "gmail-security", "google-drive-share"],
    "amazon": ["amazon", "amazon-security", "prime-renewal"],
    "netflix": ["netflix", "netflix-billing", "netflix-update"],
    "chase": ["chase", "chase-security", "chasebank-verify"],
    "wells_fargo": ["wellsfargo", "wf-verify", "wellsfargosecure"],
    "bank_of_america": ["bankofamerica", "bofa-online", "bofa-verify"],
    "usps": ["usps", "usps-tracking", "postal-delivery-reschedule"],
    "dhl": ["dhl", "dhl-tracking", "dhl-package-fee"],
    "fedex": ["fedex", "fedex-delivery", "fedex-parcel-notice"]
}

# Legitimate primary domains for frequently spoofed organizations
OFFICIAL_BRAND_DOMAINS = {
    "paypal": {"paypal.com", "paypal.me"},
    "apple": {"apple.com", "icloud.com"},
    "microsoft": {"microsoft.com", "live.com", "office.com", "outlook.com"},
    "google": {"google.com", "gmail.com", "youtube.com"},
    "amazon": {"amazon.com", "amazon.co.uk", "primevideo.com"},
    "netflix": {"netflix.com"},
    "chase": {"chase.com"},
    "wells_fargo": {"wellsfargo.com"},
    "bank_of_america": {"bankofamerica.com"},
    "usps": {"usps.com"},
    "dhl": {"dhl.com"},
    "fedex": {"fedex.com"}
}

# Dangerous download extensions often bundled in drive-by phishing
DANGEROUS_EXTENSIONS = {
    ".exe", ".scr", ".bat", ".cmd", ".vbs", ".ps1", ".apk", ".iso", ".img", ".jar"
}

# Urgency / Coercive phrases indicating psychological manipulation
URGENCY_PATTERNS = [
    (r'\b(immediate(ly)? action required|urgent action required)\b', "Demands immediate action to bypass critical thinking", 20),
    (r'\b(account (has been )?(suspended|locked|restricted|terminated|frozen|disabled))\b', "Threatens account suspension or restriction", 25),
    (r'\b(within (24|12|48) hours?|today only|expires? in \d+ (hours?|minutes?))\b', "Imposes an artificial urgency deadline", 15),
    (r'\b(unauthorized (access|transaction|login|activity|charge) (detected|noticed))\b', "Fabricates an unauthorized security alert", 25),
    (r'\b(verify your (identity|account|details|billing|profile) (immediately|now))\b', "Urges immediate credential verification", 20),
    (r'\b(delivery (failed|suspended|problem)|package (held|reschedule|fee))\b', "Claims parcel delivery issue requiring immediate resolution", 18),
    (r'\b(tax refund|irs penalty|stimulus payment|unclaimed funds)\b', "Exploits government or tax refund claims", 22),
    (r'\b(final (warning|notice)|last notice)\b', "Uses coercive final notice phrasing", 15),
]

# Demands for sensitive personal / financial information
SENSITIVE_REQUEST_PATTERNS = [
    (r'\b(enter your (password|pin|otp|ssn|social security))\b', "Directly solicits passwords, PINs, or SSNs", 35),
    (r'\b(update (payment|credit card|debit card|billing) information)\b', "Requests payment or banking credentials", 25),
    (r'\b(one-time (password|pin|code)|verification code)\b', "Demands one-time authentication credentials", 30),
    (r'\b(crypto(currency)? wallet|seed phrase|private key)\b', "Solicits cryptographic private keys or recovery seeds", 35),
]

# Obfuscated homoglyphs (Cyrillic characters mimicking Latin letters)
HOMOGLYPH_MAP = {
    'а': 'a', 'с': 'c', 'е': 'e', 'о': 'o', 'р': 'p', 'х': 'x', 'у': 'y',
    'і': 'i', 'ј': 'j', 'ѕ': 's', 'ԁ': 'd', 'ԛ': 'q', 'ԝ': 'w'
}


def calculate_entropy(text: str) -> float:
    """Calculates Shannon entropy for string randomness detection."""
    if not text:
        return 0.0
    prob_dict = {}
    for char in text:
        prob_dict[char] = prob_dict.get(char, 0) + 1
    entropy = 0.0
    text_len = len(text)
    for count in prob_dict.values():
        p = count / text_len
        entropy -= p * math.log2(p)
    return entropy


def extract_urls(text: str) -> List[str]:
    """Extracts all HTTP/HTTPS and www URLs from message text."""
    url_pattern = r'(https?://[^\s<>"\',)]+|www\.[^\s<>"\',)]+)'
    matches = re.findall(url_pattern, text)
    clean_urls = []
    for m in matches:
        if m.startswith("www."):
            clean_urls.append("http://" + m)
        else:
            clean_urls.append(m)
    return clean_urls


class PhishingAnalysisResult:
    """Structured data container for explainable phishing findings."""

    def __init__(self, input_type: str, raw_input: str):
        self.input_type = input_type
        self.raw_input = raw_input
        self.sanitized_input = ""
        self.target_hash = compute_sha256(raw_input)
        self.risk_score: float = 0.0
        self.classification: str = "Safe"
        self.severity: str = "safe"
        self.threat_category: str = "Legitimate"
        self.explanation: str = "No malicious indicators detected."
        self.indicators: List[Dict[str, Any]] = []
        self.recommended_actions: List[str] = []

    def add_indicator(self, name: str, category: str, severity: str, impact: int, explanation: str):
        self.indicators.append({
            "name": name,
            "category": category,
            "severity": severity,
            "score_impact": impact,
            "explanation": explanation
        })
        self.risk_score += impact

    def finalize(self):
        # Clamp score between 0.00 and 100.00
        self.risk_score = min(100.0, max(0.0, float(self.risk_score)))
        
        # Determine classification and severity tiers
        if self.risk_score >= 80.0:
            self.classification = "Critical"
            self.severity = "critical"
        elif self.risk_score >= 55.0:
            self.classification = "High"
            self.severity = "critical"
        elif self.risk_score >= 25.0:
            self.classification = "Medium"
            self.severity = "warning"
        elif self.risk_score > 0.0:
            self.classification = "Low"
            self.severity = "info"
        else:
            self.classification = "Safe"
            self.severity = "safe"

        # Determine dominant threat category
        categories = [ind["category"] for ind in self.indicators]
        if "Credential Harvesting" in categories:
            self.threat_category = "Credential Harvester"
        elif "Brand Impersonation" in categories:
            self.threat_category = "Brand Impersonation"
        elif "Deceptive URL" in categories or "Domain Obfuscation" in categories:
            self.threat_category = "Deceptive URL"
        elif "Social Engineering" in categories:
            self.threat_category = "Social Engineering / Smishing"
        elif self.classification in ("High", "Critical"):
            self.threat_category = "High-Risk Threat"
        else:
            self.threat_category = "Legitimate"

        # Generate overarching explanation
        if not self.indicators:
            self.explanation = "Analysis completed. No suspicious domain artifacts, brand spoofing, or deceptive coercion patterns were detected."
        else:
            high_count = sum(1 for ind in self.indicators if ind["severity"] == "critical")
            self.explanation = (
                f"Identified {len(self.indicators)} threat indicators ({high_count} high-severity). "
                f"Primary risk stems from {self.threat_category.lower()} techniques."
            )

        # Standard safety recommendations based on severity
        if self.classification in ("High", "Critical"):
            self.recommended_actions.append("Do NOT click or open the link or attachment.")
            self.recommended_actions.append("Do NOT submit any credentials, phone numbers, or two-factor codes.")
            if self.input_type == "url":
                self.recommended_actions.append("Navigate to the legitimate service by manually typing its official bookmarked URL.")
            else:
                self.recommended_actions.append("Report this message as spam/smishing to your cellular provider (forward to 7726) or email spam filter.")
            self.recommended_actions.append("If credentials were submitted previously, reset your password and invalidate active sessions immediately.")
        elif self.classification == "Medium":
            self.recommended_actions.append("Exercise caution. Verify the sender's identity through an independent, trusted channel.")
            self.recommended_actions.append("Inspect the exact registered domain name before interacting.")
        else:
            self.recommended_actions.append("No immediate threats found. Continue observing basic cybersecurity hygiene.")

    def to_dict(self) -> Dict[str, Any]:
        return {
            "target_hash": self.target_hash,
            "input_type": self.input_type,
            "sanitized_input": self.sanitized_input,
            "risk_score": round(self.risk_score, 1),
            "classification": self.classification,
            "severity": self.severity,
            "threat_category": self.threat_category,
            "explanation": self.explanation,
            "indicators": self.indicators,
            "recommended_actions": self.recommended_actions
        }


def analyze_url_structure(url: str, result: PhishingAnalysisResult):
    """
    Performs deterministic inspection of URL structure, hostname, TLD,
    Punycode, IP addresses, open redirects, and brand spoofing.
    """
    url_trimmed = url.strip()
    if not url_trimmed:
        return

    # Check for empty or malformed protocol
    parsed = urlparse(url_trimmed)
    if not parsed.scheme:
        # Prepend scheme for parser normalization
        url_normalized = "http://" + url_trimmed
        parsed = urlparse(url_normalized)
    else:
        url_normalized = url_trimmed

    netloc = parsed.netloc.lower()
    path = parsed.path.lower()
    query = parsed.query.lower()

    # 1. IP-Based Hostname Detection
    host_only = netloc.split(':')[0]
    is_ip = False
    try:
        ipaddress.ip_address(host_only)
        is_ip = True
        result.add_indicator(
            name="IP-Based Hostname",
            category="Deceptive URL",
            severity="critical",
            impact=40,
            explanation=f"URL uses a numeric IP address ('{host_only}') instead of a registered domain name to circumvent reputation blocklists."
        )
    except ValueError:
        pass

    # 2. Punycode & Homoglyph Attacks
    if "xn--" in netloc:
        result.add_indicator(
            name="Punycode Internationalized Domain (IDN)",
            category="Domain Obfuscation",
            severity="critical",
            impact=35,
            explanation="Domain utilizes Punycode encoding ('xn--') which is frequently employed in homograph attacks to impersonate legitimate domains."
        )
    else:
        # Check for mixed Cyrillic homoglyphs in hostname
        found_homoglyphs = [char for char in host_only if char in HOMOGLYPH_MAP]
        if found_homoglyphs:
            result.add_indicator(
                name="Homoglyph Spoofing Characters",
                category="Domain Obfuscation",
                severity="critical",
                impact=35,
                explanation=f"Hostname contains foreign alphabet characters ({', '.join(set(found_homoglyphs))}) that visually mimic Latin letters."
            )

    # 3. Credentials / '@' Symbol in URL Authority
    if '@' in url_normalized.split('?')[0]:
        result.add_indicator(
            name="Deceptive UserInfo Authority (@)",
            category="Deceptive URL",
            severity="critical",
            impact=35,
            explanation="URL contains an '@' symbol in the authority segment, tricking browsers into authenticating against a spoofed destination host."
        )

    # 4. URL Shortener Concealment
    for shortener in URL_SHORTENERS:
        if host_only == shortener or host_only.endswith("." + shortener):
            result.add_indicator(
                name="Known URL Shortener",
                category="Deceptive URL",
                severity="warning",
                impact=15,
                explanation=f"URL uses shortening service '{shortener}' to mask the actual destination server."
            )
            break

    # 5. Suspicious High-Abuse TLD
    domain_parts = host_only.split('.')
    if len(domain_parts) >= 2:
        tld = domain_parts[-1]
        if tld in SUSPICIOUS_TLDS:
            result.add_indicator(
                name=f"High-Abuse TLD (.{tld})",
                category="Domain Reputation",
                severity="warning",
                impact=20,
                explanation=f"The top-level domain '.{tld}' exhibits high historical correlation with disposable phishing campaigns."
            )

    # 6. Excessive Subdomain Depth
    # e.g. login.verification.chase.account.update.evil.com
    if len(domain_parts) >= 5 and not is_ip:
        result.add_indicator(
            name="Excessive Subdomain Nesting",
            category="Domain Obfuscation",
            severity="warning",
            impact=18,
            explanation=f"Domain has {len(domain_parts)} nested levels, a common tactic used to camouflage malicious root domains on mobile viewports."
        )

    # 7. Targeted Brand Impersonation in Hostname or Path
    root_domain = ".".join(domain_parts[-2:]) if len(domain_parts) >= 2 else host_only
    for brand_key, brand_variants in TARGETED_BRANDS.items():
        legit_domains = OFFICIAL_BRAND_DOMAINS.get(brand_key, set())
        is_genuine = root_domain in legit_domains or any(host_only.endswith("." + ld) for ld in legit_domains)
        if not is_genuine:
            # Check if brand appears in hostname or path
            spoofed_in_host = any(v in host_only for v in brand_variants)
            spoofed_in_path = any(v in path for v in brand_variants)
            
            if spoofed_in_host or spoofed_in_path:
                location = "hostname" if spoofed_in_host else "URL path"
                result.add_indicator(
                    name=f"Brand Impersonation ({brand_key.replace('_', ' ').title()})",
                    category="Brand Impersonation",
                    severity="critical",
                    impact=35,
                    explanation=f"URL incorporates brand keyword '{brand_key}' in the {location}, while the registered host is '{root_domain}'."
                )
                break

    # 8. Open Redirect Parameters
    if query:
        parsed_query = parse_qs(query)
        redirect_keys = ["url", "redirect", "next", "return_to", "dest", "target", "link", "r"]
        for rk in redirect_keys:
            if rk in parsed_query:
                param_val = parsed_query[rk][0]
                if param_val.startswith("http://") or param_val.startswith("https://"):
                    result.add_indicator(
                        name="Potential Open Redirect Vector",
                        category="Deceptive URL",
                        severity="warning",
                        impact=20,
                        explanation=f"URL includes redirect parameter '{rk}' pointing to an external destination ('{defang_url(param_val)}')."
                    )
                    break

    # 9. Dangerous Download Extension
    for ext in DANGEROUS_EXTENSIONS:
        if path.endswith(ext):
            result.add_indicator(
                name=f"Dangerous Executable Download ({ext})",
                category="Payload Risk",
                severity="critical",
                impact=40,
                explanation=f"URL directly delivers an executable file format ({ext}) which presents immediate malware execution hazard."
            )
            break

    # 10. Shannon Entropy of Hostname & Path
    if len(host_only) > 15:
        ent = calculate_entropy(host_only)
        if ent > 3.9:
            result.add_indicator(
                name="High Hostname Entropy",
                category="Domain Obfuscation",
                severity="warning",
                impact=15,
                explanation=f"Hostname demonstrates elevated character randomness (entropy {ent:.2f}), indicative of algorithmically generated domain names (DGA)."
            )


def analyze_message_content(text: str, result: PhishingAnalysisResult):
    """
    Performs linguistic and structural analysis of SMS and Email content,
    checking for urgency manipulation, credential demands, and embedded links.
    """
    text_clean = text.strip()
    if not text_clean:
        return

    # 1. Psychological Urgency / Coercion Indicators
    for pattern, explanation, impact in URGENCY_PATTERNS:
        if re.search(pattern, text_clean, re.IGNORECASE):
            result.add_indicator(
                name="Urgent / Coercive Language",
                category="Social Engineering",
                severity="warning" if impact < 25 else "critical",
                impact=impact,
                explanation=explanation
            )
            break

    # 2. Demands for Credentials or Sensitive Data
    for pattern, explanation, impact in SENSITIVE_REQUEST_PATTERNS:
        if re.search(pattern, text_clean, re.IGNORECASE):
            result.add_indicator(
                name="Credential / PIN Harvesting Pattern",
                category="Credential Harvesting",
                severity="critical",
                impact=impact,
                explanation=explanation
            )
            break

    # 3. Brand Impersonation in Text
    for brand_key, brand_variants in TARGETED_BRANDS.items():
        for variant in brand_variants:
            if re.search(r'\b' + re.escape(variant) + r'\b', text_clean, re.IGNORECASE):
                result.add_indicator(
                    name=f"Brand Reference ({brand_key.replace('_', ' ').title()})",
                    category="Brand Impersonation",
                    severity="info",
                    impact=5,
                    explanation=f"Message explicitly references high-value brand '{brand_key.title()}'."
                )
                break

    # 4. Embedded URL Extraction & Deep Scan
    embedded_urls = extract_urls(text_clean)
    if embedded_urls:
        result.add_indicator(
            name=f"Contains Embedded Link ({len(embedded_urls)} found)",
            category="Deceptive URL",
            severity="info",
            impact=10,
            explanation=f"Message directs recipient to external link: {defang_url(embedded_urls[0])}"
        )
        # Deeply inspect first embedded URL
        analyze_url_structure(embedded_urls[0], result)


def scan_phishing(input_type: str, content: str) -> PhishingAnalysisResult:
    """
    Main entry point for explainable phishing detection.
    Validates input type and executes targeted analysis pipeline.
    """
    valid_types = {"url", "sms", "email", "qr_code"}
    if input_type not in valid_types:
        raise ValueError(f"Invalid input_type '{input_type}'. Must be one of {valid_types}")

    trimmed = content.strip() if content else ""
    result = PhishingAnalysisResult(input_type, trimmed)

    if not trimmed:
        result.classification = "Inconclusive"
        result.severity = "info"
        result.risk_score = 0.0
        result.threat_category = "Inconclusive"
        result.sanitized_input = "[EMPTY_INPUT]"
        result.explanation = "Input is empty or contains only whitespace. No evaluation possible."
        return result

    if input_type in ("url", "qr_code"):
        result.sanitized_input = defang_url(trimmed)
        analyze_url_structure(trimmed, result)
    else:
        # SMS or Email
        result.sanitized_input = sanitize_message_for_storage(trimmed)
        analyze_message_content(trimmed, result)

    result.finalize()
    return result

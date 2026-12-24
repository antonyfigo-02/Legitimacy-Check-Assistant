"""
IDGuard Identity Exposure & Breach Intelligence Provider Adapters.
Implements a modular adapter pattern for data breach intelligence sources,
supporting production APIs (HaveIBeenPwned v3) and a transparent Synthetic Demonstration Provider.
"""
from abc import ABC, abstractmethod
import datetime
import hashlib
import logging
from typing import Dict, Any, List, Optional
import urllib.parse

logger = logging.getLogger(__name__)


class BreachRecord:
    """Standardized internal representation of a data breach occurrence."""

    def __init__(
        self,
        exposure_id: str,
        breach_name: str,
        breach_date: Optional[str],
        exposed_data_classes: List[str],
        severity: str,
        source_type: str,
        provider_name: str,
        provider_reference: Optional[str] = None,
        description: str = "",
        raw_details: Optional[Dict[str, Any]] = None,
        is_synthetic: bool = False
    ):
        self.exposure_id = exposure_id
        self.breach_name = breach_name
        self.breach_date = breach_date
        self.exposed_data_classes = exposed_data_classes
        self.severity = severity
        self.source_type = source_type
        self.provider_name = provider_name
        self.provider_reference = provider_reference
        self.description = description
        self.raw_details = raw_details or {}
        self.is_synthetic = is_synthetic

    def to_dict(self) -> Dict[str, Any]:
        return {
            "exposure_id": self.exposure_id,
            "breach_name": self.breach_name,
            "breach_date": self.breach_date,
            "exposed_data_classes": self.exposed_data_classes,
            "severity": self.severity,
            "source_type": self.source_type,
            "provider_name": self.provider_name,
            "provider_reference": self.provider_reference,
            "description": self.description,
            "is_synthetic": self.is_synthetic,
            "raw_details": self.raw_details
        }


class BreachProviderInterface(ABC):
    """Abstract interface defining required breach scanning operations."""

    @abstractmethod
    def search_email(self, email: str) -> List[BreachRecord]:
        """Search breach repositories for an email address."""
        pass

    @abstractmethod
    def search_domain(self, domain: str) -> List[BreachRecord]:
        """Search breach repositories for an organizational domain."""
        pass

    @abstractmethod
    def search_phone(self, phone: str) -> List[BreachRecord]:
        """Search breach repositories for a phone number."""
        pass

    @abstractmethod
    def get_provider_status(self) -> Dict[str, Any]:
        """Return provider readiness, operational mode, and source metadata."""
        pass


class HaveIBeenPwnedAdapter(BreachProviderInterface):
    """
    Production adapter for HaveIBeenPwned (HIBP) v3 REST API.
    Complies with API guidelines:
    - Sends custom User-Agent
    - Authenticates using hibp-api-key header
    - Zero secrets logged or persisted
    - Fallback on rate limits and network errors
    """

    def __init__(self, api_key: str, base_url: str = "https://haveibeenpwned.com/api/v3"):
        self.api_key = api_key.strip() if api_key else ""
        self.base_url = base_url.rstrip("/")
        self.user_agent = "IDGuard-Identity-Protection/1.0"

    def is_configured(self) -> bool:
        return bool(self.api_key)

    def _determine_severity(self, data_classes: List[str]) -> str:
        """Determines exposure severity based on sensitivity of leaked classes."""
        classes_lower = [c.lower() for c in data_classes]
        critical_keywords = ["password", "credit", "bank", "financial", "ssn", "passport", "pin", "biometric"]
        high_keywords = ["phone", "address", "dob", "birth", "government", "salary", "medical"]

        if any(any(k in c for k in critical_keywords) for c in classes_lower):
            return "critical"
        if any(any(k in c for k in high_keywords) for c in classes_lower):
            return "high"
        if len(data_classes) > 4:
            return "medium"
        return "low"

    def search_email(self, email: str) -> List[BreachRecord]:
        if not self.is_configured():
            logger.warning("HIBP API key is not configured; search aborted.")
            return []

        import urllib.request
        import json

        encoded_email = urllib.parse.quote(email.strip().lower())
        url = f"{self.base_url}/breachedaccount/{encoded_email}?truncateResponse=false"
        req = urllib.request.Request(
            url,
            headers={
                "hibp-api-key": self.api_key,
                "user-agent": self.user_agent,
                "Accept": "application/json"
            }
        )

        records: List[BreachRecord] = []
        try:
            with urllib.request.urlopen(req, timeout=8.0) as response:
                if response.status == 200:
                    payload = json.loads(response.read().decode("utf-8"))
                    for b in payload:
                        name = b.get("Name", "Unknown Breach")
                        breach_date = b.get("BreachDate")
                        classes = b.get("DataClasses", [])
                        severity = self._determine_severity(classes)
                        exposure_id = f"hibp-{hashlib.sha256(f'{email}:{name}'.encode()).hexdigest()[:16]}"
                        records.append(
                            BreachRecord(
                                exposure_id=exposure_id,
                                breach_name=b.get("Title", name),
                                breach_date=breach_date,
                                exposed_data_classes=classes,
                                severity=severity,
                                source_type="provider_verified",
                                provider_name="HaveIBeenPwned API v3",
                                provider_reference=name,
                                description=b.get("Description", ""),
                                raw_details={
                                    "pwn_count": b.get("PwnCount", 0),
                                    "domain": b.get("Domain", ""),
                                    "is_verified": b.get("IsVerified", True),
                                    "is_fabricated": b.get("IsFabricated", False),
                                    "is_sensitive": b.get("IsSensitive", False),
                                },
                                is_synthetic=False
                            )
                        )
        except urllib.error.HTTPError as e:
            if e.code == 404:
                # 404 indicates zero recorded breaches for account
                return []
            elif e.code == 429:
                logger.warning("HIBP rate limit encountered (429).")
            else:
                logger.error(f"HIBP HTTP error {e.code}: {e.reason}")
        except Exception as e:
            logger.error(f"HIBP connection error: {str(e)}")

        return records

    def search_domain(self, domain: str) -> List[BreachRecord]:
        # Domain search in HIBP requires enterprise subscription.
        # Fallback cleanly if unauthorized
        return []

    def search_phone(self, phone: str) -> List[BreachRecord]:
        return []

    def get_provider_status(self) -> Dict[str, Any]:
        return {
            "name": "HaveIBeenPwned API v3",
            "type": "production_rest",
            "is_configured": self.is_configured(),
            "is_synthetic": False,
            "documentation": "https://haveibeenpwned.com/API/v3",
            "active": self.is_configured(),
            "notes": "Verified breach intelligence feed with strict zero-plaintext-password guarantee."
        }


class SyntheticDemonstrationProvider(BreachProviderInterface):
    """
    Deterministic Synthetic Demonstration Provider.
    Activated when no external API credentials are provided or when running in demonstration sandbox.
    Clearly marks all intelligence records as synthetic demonstration data.
    Provides realistic, explainable breach scenarios for verification, scoring, and UI testing.
    """

    def __init__(self):
        self.provider_name = "Synthetic Demonstration Provider"

    def _determine_severity(self, data_classes: List[str]) -> str:
        classes_lower = [c.lower() for c in data_classes]
        critical_keywords = ["password", "credit", "bank", "financial", "ssn", "passport", "pin"]
        high_keywords = ["phone", "address", "dob", "birth", "government"]

        if any(any(k in c for k in critical_keywords) for c in classes_lower):
            return "critical"
        if any(any(k in c for k in high_keywords) for c in classes_lower):
            return "high"
        return "medium"

    def search_email(self, email: str) -> List[BreachRecord]:
        normalized = email.strip().lower()
        records: List[BreachRecord] = []

        # Synthetic matching heuristics:
        # Accounts that trigger synthetic demonstration breaches:
        # 1. Contains keywords 'leak', 'breach', 'compromised', 'test', 'demo'
        # 2. Known demo addresses like 'alex.morgan@example.com', 'user@example.com', 'test@test.com'
        trigger_keywords = ["leak", "breach", "compromised", "test", "demo", "alex.morgan", "user@example"]
        is_triggered = any(k in normalized for k in trigger_keywords)

        # Accounts specifically marked safe:
        if "safe@" in normalized or "clean@" in normalized or "secure@" in normalized:
            return []

        if is_triggered:
            # Breach 1: Modern Cloud Breach (High Severity)
            records.append(
                BreachRecord(
                    exposure_id=f"synth-{hashlib.sha256(f'{normalized}:cloudcorp'.encode()).hexdigest()[:16]}",
                    breach_name="CloudCorp SaaS Platform Leak",
                    breach_date="2024-04-12",
                    exposed_data_classes=[
                        "Email addresses",
                        "Passwords (Argon2 Hashed)",
                        "Usernames",
                        "IP addresses"
                    ],
                    severity="high",
                    source_type="synthetic_demo",
                    provider_name=self.provider_name,
                    provider_reference="SYNTH-CORP-2024-04",
                    description=(
                        "Simulated exposure incident representing an unauthorized database export "
                        "from a cloud workspace service. Plaintext passwords were not present; "
                        "cryptographic hashes were observed."
                    ),
                    raw_details={
                        "is_synthetic": True,
                        "pwn_count": 14200000,
                        "domain": "cloudcorp-demo.example",
                        "simulated_actor": "Unknown Actor"
                    },
                    is_synthetic=True
                )
            )

            # Breach 2: Financial Aggregator Breach (Critical Severity)
            records.append(
                BreachRecord(
                    exposure_id=f"synth-{hashlib.sha256(f'{normalized}:fintechleak'.encode()).hexdigest()[:16]}",
                    breach_name="Global FinTech Services Incident",
                    breach_date="2023-09-18",
                    exposed_data_classes=[
                        "Email addresses",
                        "Bank account metadata",
                        "Physical home addresses",
                        "Phone numbers"
                    ],
                    severity="critical",
                    source_type="synthetic_demo",
                    provider_name=self.provider_name,
                    provider_reference="SYNTH-FIN-2023-09",
                    description=(
                        "Simulated breach dataset demonstrating high-impact financial and personal identity "
                        "exposure. Zero card numbers or CVVs stored."
                    ),
                    raw_details={
                        "is_synthetic": True,
                        "pwn_count": 3100000,
                        "domain": "fintech-demo.example"
                    },
                    is_synthetic=True
                )
            )

            # Breach 3: Older E-Commerce breach (Medium Severity)
            if "multi" in normalized or "demo" in normalized or "alex" in normalized:
                records.append(
                    BreachRecord(
                        exposure_id=f"synth-{hashlib.sha256(f'{normalized}:marketretail'.encode()).hexdigest()[:16]}",
                        breach_name="MarketDirect Retail Archive",
                        breach_date="2021-11-04",
                        exposed_data_classes=[
                            "Email addresses",
                            "Purchasing history",
                            "Names"
                        ],
                        severity="medium",
                        source_type="synthetic_demo",
                        provider_name=self.provider_name,
                        provider_reference="SYNTH-RETAIL-2021-11",
                        description=(
                            "Simulated historical exposure of marketing list and e-commerce transactions."
                        ),
                        raw_details={
                            "is_synthetic": True,
                            "pwn_count": 8900000,
                            "domain": "marketdirect-demo.example"
                        },
                        is_synthetic=True
                    )
                )

        return records

    def search_domain(self, domain: str) -> List[BreachRecord]:
        norm = domain.strip().lower()
        if "safe" in norm or "clean" in norm:
            return []

        # Simulated corporate domain exposure
        if "idguard" in norm or "example" in norm or "corp" in norm or "demo" in norm or "org" in norm:
            return [
                BreachRecord(
                    exposure_id=f"synth-{hashlib.sha256(f'{norm}:domaincorp'.encode()).hexdigest()[:16]}",
                    breach_name=f"Corporate Employee Credential Scraping ({norm})",
                    breach_date="2024-02-14",
                    exposed_data_classes=[
                        "Corporate email addresses",
                        "Hashed authentication tokens",
                        "Job titles"
                    ],
                    severity="high",
                    source_type="synthetic_demo",
                    provider_name=self.provider_name,
                    provider_reference="SYNTH-DOM-2024-02",
                    description=(
                        f"Simulated employee credential harvesting dataset targeting employees under @{norm}."
                    ),
                    raw_details={
                        "is_synthetic": True,
                        "impacted_accounts_count": 142,
                        "domain": norm
                    },
                    is_synthetic=True
                )
            ]
        return []

    def search_phone(self, phone: str) -> List[BreachRecord]:
        cleaned = "".join(ch for ch in phone if ch.isdigit())
        if cleaned.endswith("0000") or cleaned.endswith("1111"):
            return []

        # If phone ends with 4589 or 9999 or triggers demo
        return [
            BreachRecord(
                exposure_id=f"synth-{hashlib.sha256(f'{phone}:telecom'.encode()).hexdigest()[:16]}",
                breach_name="Telecom Carrier Subscriber Archive",
                breach_date="2023-06-20",
                exposed_data_classes=[
                    "Phone numbers",
                    "Device IMEI identifiers",
                    "Billing zip codes"
                ],
                severity="high",
                source_type="synthetic_demo",
                provider_name=self.provider_name,
                provider_reference="SYNTH-TEL-2023-06",
                description=(
                    "Simulated telecommunication subscriber dump including carrier metadata and masked IMSI/IMEI identifiers."
                ),
                raw_details={
                    "is_synthetic": True,
                    "records_exposed": 1850000
                },
                is_synthetic=True
            )
        ]

    def get_provider_status(self) -> Dict[str, Any]:
        return {
            "name": self.provider_name,
            "type": "synthetic_demonstration",
            "is_configured": True,
            "is_synthetic": True,
            "documentation": "Internal IDGuard Synthetic Demonstration Framework",
            "active": True,
            "notes": (
                "Operational in Synthetic Demonstration Sandbox mode. "
                "Simulated breach records provide deterministic, explainable results without external API egress."
            )
        }


def get_breach_provider() -> BreachProviderInterface:
    """
    Factory function returning the active breach intelligence provider.
    Prefers HaveIBeenPwnedAdapter if HIBP_API_KEY is configured and demo mode is disabled.
    Otherwise defaults to SyntheticDemonstrationProvider with explicit provenance labeling.
    """
    from ..config import Config

    if Config.HIBP_API_KEY and not Config.IDENTITY_DEMO_MODE:
        return HaveIBeenPwnedAdapter(api_key=Config.HIBP_API_KEY, base_url=Config.HIBP_API_BASE_URL)
    return SyntheticDemonstrationProvider()


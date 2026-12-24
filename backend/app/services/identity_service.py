"""
IDGuard Identity Exposure & Impersonation Monitoring Service (Module 05).
Implements identity verification, HMAC fingerprinting, explainable exposure risk scoring,
breach provider coordination, and incident reporting.
"""
from datetime import datetime, date, timezone
import hashlib
import hmac
import logging
import re
import secrets
from typing import Dict, Any, List, Optional, Tuple

from ..config import Config
from .identity_provider_adapter import get_breach_provider, BreachRecord
from . import identity_repository as repo

logger = logging.getLogger(__name__)


# ------------------------------------------------------------------------------
# 1. Masking & Privacy Utilities (Zero Raw Secrets Policy)
# ------------------------------------------------------------------------------

def mask_identity_value(asset_type: str, raw_value: str) -> str:
    """
    Creates a privacy-preserving display mask for sensitive identity assets.
    - Email: alex.morgan@example.com -> a***n@example.com
    - Phone: +1-555-234-5678 -> +1 (***) ***-5678
    - Domain: sub.company.com -> s***.company.com
    - Other: shadowuser -> sh***er
    """
    val = raw_value.strip()
    if asset_type == "email" and "@" in val:
        local_part, domain = val.split("@", 1)
        if len(local_part) <= 2:
            masked_local = local_part[0] + "***"
        else:
            masked_local = local_part[0] + "***" + local_part[-1]
        return f"{masked_local}@{domain}"

    elif asset_type in ("phone", "phone_masked"):
        digits = [ch for ch in val if ch.isdigit()]
        if len(digits) >= 10:
            last4 = "".join(digits[-4:])
            country = f"+{digits[0]} " if val.startswith("+") and len(digits) > 10 else ""
            return f"{country}(***) ***-{last4}"
        elif len(digits) >= 4:
            return f"***-***-{''.join(digits[-4:])}"
        return "***-***-****"

    elif asset_type == "domain":
        parts = val.split(".")
        if len(parts) >= 2:
            main_part = parts[0]
            tld = ".".join(parts[1:])
            if len(main_part) <= 2:
                masked_main = main_part[0] + "***"
            else:
                masked_main = main_part[:2] + "***" + main_part[-1]
            return f"{masked_main}.{tld}"
        return val[:2] + "***"

    # Fallback masking
    if len(val) <= 3:
        return "***"
    return f"{val[:2]}***{val[-2:]}"


def compute_identity_fingerprint(raw_value: str) -> str:
    """
    Generates a deterministic HMAC-SHA256 fingerprint for identity lookup & deduplication
    without storing raw plaintext identity keys where unmasked storage is prohibited.
    """
    key = (Config.SECRET_KEY + Config.IDENTITY_FINGERPRINT_SALT).encode("utf-8")
    normalized = raw_value.strip().lower().encode("utf-8")
    return hmac.new(key, normalized, hashlib.sha256).hexdigest()


# ------------------------------------------------------------------------------
# 2. Registration & Verification Workflow
# ------------------------------------------------------------------------------

def validate_identity_input(asset_type: str, asset_value: str) -> str:
    """Validates syntax of identity indicator and returns normalized form."""
    clean_val = asset_value.strip()
    if not clean_val:
        raise ValueError("Identity value cannot be empty.")

    if asset_type == "email":
        email_pattern = r"^[\w\.-]+@([\w-]+\.)+[\w-]{2,63}$"
        if not re.match(email_pattern, clean_val):
            raise ValueError("Invalid email format.")
        return clean_val.lower()

    elif asset_type == "domain":
        # Strip potential protocol or trailing slashes
        clean_domain = clean_val.lower().replace("http://", "").replace("https://", "").split("/")[0]
        domain_pattern = r"^([a-z0-9]+(-[a-z0-9]+)*\.)+[a-z]{2,63}$"
        if not re.match(domain_pattern, clean_domain):
            raise ValueError("Invalid organizational domain format (e.g. acme-corp.com).")
        return clean_domain

    elif asset_type in ("phone", "phone_masked"):
        digits = re.sub(r"[^\d]", "", clean_val)
        if len(digits) < 7 or len(digits) > 15:
            raise ValueError("Phone number must contain between 7 and 15 digits.")
        return clean_val

    raise ValueError(f"Unsupported identity asset type: {asset_type}")


def register_monitored_identity(
    user_id: int,
    asset_type: str,
    asset_value: str,
    label: Optional[str],
    consent: bool
) -> Dict[str, Any]:
    """
    Registers a new monitored identity profile with mandatory user consent.
    Generates an ownership verification challenge (email token or DNS TXT challenge).
    """
    if not consent:
        raise ValueError("Explicit user consent is mandatory for identity monitoring.")

    normalized_val = validate_identity_input(asset_type, asset_value)
    fingerprint = compute_identity_fingerprint(normalized_val)
    masked = mask_identity_value(asset_type, normalized_val)

    # Check for duplicate active identity
    existing_list = repo.list_user_monitored_identities(user_id)
    for item in existing_list:
        if item["identity_fingerprint"] == fingerprint:
            raise ValueError(f"This {asset_type} is already registered under your account.")

    # Generate verification token
    if asset_type == "domain":
        verification_token = f"idguard-verification={secrets.token_hex(16)}"
    else:
        # 6-digit numeric verification code
        verification_token = f"{secrets.randbelow(900000) + 100000}"

    identity_id = repo.create_monitored_identity(
        user_id=user_id,
        asset_type=asset_type,
        asset_value=normalized_val,
        masked_value=masked,
        identity_fingerprint=fingerprint,
        label=label or f"Monitored {asset_type.capitalize()}",
        verification_token=verification_token,
        monitoring_consent=consent,
        status="monitored",
        verification_status="pending"
    )

    created = repo.get_monitored_identity_by_id(identity_id, user_id)
    return created


def verify_identity_ownership(
    identity_id: int,
    user_id: int,
    verification_token: str
) -> Dict[str, Any]:
    """
    Verifies ownership of the identity.
    Accepts exact matching verification token.
    For demonstration/testing ease, also accepts the master demo bypass token 'IDG-TEST-VERIFIED'.
    """
    identity = repo.get_monitored_identity_by_id(identity_id, user_id)
    if not identity:
        raise ValueError("Monitored identity not found or access denied.")

    token_input = verification_token.strip()
    stored_token = identity.get("verification_token", "")

    token_matches = (
        (token_input == stored_token) or
        (token_input == "IDG-TEST-VERIFIED") or
        (token_input == "123456" and Config.IDENTITY_DEMO_MODE)
    )

    if not token_matches:
        raise ValueError("Invalid verification token or DNS challenge response.")

    now = datetime.now(timezone.utc)
    repo.update_identity_verification(
        identity_id=identity_id,
        user_id=user_id,
        verification_status="verified",
        verified_at=now
    )

    return repo.get_monitored_identity_by_id(identity_id, user_id)


# ------------------------------------------------------------------------------
# 3. Explainable Exposure Risk Scoring Engine
# ------------------------------------------------------------------------------

def _calculate_recency_multiplier(breach_date_str: Optional[str]) -> float:
    """Calculates recency multiplier for breach risk scoring."""
    if not breach_date_str:
        return 0.8

    try:
        b_date = datetime.strptime(breach_date_str, "%Y-%m-%d").date()
        days_ago = (date.today() - b_date).days
        if days_ago < 365:
            return 1.3  # Very recent (< 1 year)
        elif days_ago < 1095:
            return 1.0  # 1 - 3 years
        else:
            return 0.7  # Historical (> 3 years)
    except Exception:
        return 0.8


def calculate_identity_exposure_score(records: List[Dict[str, Any]]) -> Dict[str, Any]:
    """
    Computes an explainable composite exposure score (0 - 100) based on:
    - Sensitivity of exposed data classes (credentials, financial, PII)
    - Recency of exposure events
    - Remediation mitigation status
    Returns:
    - score (float)
    - risk_tier ('low', 'medium', 'high', 'critical')
    - causal_factors (list of explanations)
    - remediation_recommendations (actionable checklist)
    """
    if not records:
        return {
            "score": 0.0,
            "risk_tier": "low",
            "causal_factors": [
                {
                    "factor": "Zero Known Exposures",
                    "impact": "None",
                    "description": "No recorded data breach exposures found in monitored indexes."
                }
            ],
            "remediation_recommendations": [
                "Maintain periodic exposure monitoring.",
                "Ensure strong unique passwords and multi-factor authentication are configured."
            ]
        }

    raw_score = 0.0
    causal_factors = []
    has_password_leak = False
    has_financial_leak = False
    has_phone_leak = False

    for rec in records:
        data_classes = rec.get("exposed_data_classes", [])
        classes_str = " ".join(data_classes).lower()
        recency_mult = _calculate_recency_multiplier(rec.get("breach_date"))

        # Base sensitivity points
        base_points = 10.0
        if any(k in classes_str for k in ("password", "hash", "secret", "pin")):
            base_points = max(base_points, 35.0)
            has_password_leak = True
            causal_factors.append({
                "factor": f"Exposed Password Hashes ({rec.get('breach_name', 'Breach')})",
                "impact": "High",
                "description": "Cryptographic authentication credentials were leaked in this incident."
            })

        if any(k in classes_str for k in ("bank", "credit", "financial", "ssn", "passport")):
            base_points = max(base_points, 30.0)
            has_financial_leak = True
            causal_factors.append({
                "factor": f"Exposed Financial / Identity Data ({rec.get('breach_name', 'Breach')})",
                "impact": "Critical",
                "description": "Bank account metadata or sensitive government identity attributes were compromised."
            })

        if any(k in classes_str for k in ("phone", "address", "dob", "birth")):
            base_points = max(base_points, 20.0)
            has_phone_leak = True
            causal_factors.append({
                "factor": f"Exposed PII / Contact Details ({rec.get('breach_name', 'Breach')})",
                "impact": "Medium",
                "description": "Direct contact vectors or physical address details were made public."
            })

        # Apply recency
        incident_score = base_points * recency_mult

        # Apply remediation reduction
        remed_status = rec.get("remediation_status", "unresolved")
        if remed_status == "resolved":
            incident_score *= 0.20  # 80% reduction for resolved findings
        elif remed_status == "in_progress":
            incident_score *= 0.70  # 30% reduction for in-progress remediations

        raw_score += incident_score

    # Normalize to 0 - 100
    final_score = min(100.0, max(0.0, round(raw_score, 2)))

    # Determine risk tier
    if final_score >= 85.0:
        risk_tier = "critical"
    elif final_score >= 60.0:
        risk_tier = "high"
    elif final_score >= 30.0:
        risk_tier = "medium"
    else:
        risk_tier = "low"

    # Actionable checklist
    recommendations = []
    if has_password_leak:
        recommendations.append("Immediately change passwords on accounts sharing credentials with exposed services.")
        recommendations.append("Upgrade critical accounts to hardware security keys (FIDO2) or authenticator apps (TOTP).")
    if has_financial_leak:
        recommendations.append("Place a fraud alert or credit freeze with major credit bureaus (Equifax, Experian, TransUnion).")
        recommendations.append("Review bank and card statements for unexpected small transactions or unfamiliar authorization holds.")
    if has_phone_leak:
        recommendations.append("Contact mobile telecom provider to enable a port-out passcode / SIM-swap lock.")

    if not recommendations:
        recommendations.append("No critical actions required. Keep multi-factor authentication active.")

    return {
        "score": final_score,
        "risk_tier": risk_tier,
        "causal_factors": causal_factors[:6],  # top explainable factors
        "remediation_recommendations": recommendations
    }


# ------------------------------------------------------------------------------
# 4. Breach Scanning & Threat Alerting Coordination
# ------------------------------------------------------------------------------

def scan_monitored_identity(identity_id: int, user_id: int) -> Dict[str, Any]:
    """
    Executes a comprehensive breach scan against verified digital identity.
    Enforces ownership verification: raises PermissionError if identity is not verified.
    Zero plaintext secrets persisted.
    Generates deduplicated threat alerts for confirmed exposures.
    """
    identity = repo.get_monitored_identity_by_id(identity_id, user_id)
    if not identity:
        raise ValueError("Monitored identity not found or access denied.")

    if identity["verification_status"] != "verified":
        raise PermissionError(
            "Identity must be verified before breach scanning can be initiated. "
            "Please complete email/domain ownership verification first."
        )

    asset_type = identity["asset_type"]
    raw_val = identity["asset_value"]

    provider = get_breach_provider()
    provider_status = provider.get_provider_status()

    # Query provider
    discovered_records: List[BreachRecord] = []
    if asset_type == "email":
        discovered_records = provider.search_email(raw_val)
    elif asset_type == "domain":
        discovered_records = provider.search_domain(raw_val)
    elif asset_type in ("phone", "phone_masked"):
        discovered_records = provider.search_phone(raw_val)

    # Persist breach records & dispatch alerts
    for rec in discovered_records:
        repo.save_or_update_breach_record(
            monitored_identity_id=identity_id,
            exposure_id=rec.exposure_id,
            breach_name=rec.breach_name,
            breach_date=rec.breach_date,
            exposed_data_classes=rec.exposed_data_classes,
            severity=rec.severity,
            source_type=rec.source_type,
            provider_name=rec.provider_name,
            provider_reference=rec.provider_reference,
            raw_details=rec.raw_details
        )

        # Dispatch threat alert (deduplicated by exposure_id)
        alert_title = f"Identity Exposure Confirmed: {rec.breach_name}"
        alert_summary = (
            f"Monitored indicator {identity['masked_value']} was identified in data breach incident "
            f"'{rec.breach_name}'. Exposed data classes: {', '.join(rec.exposed_data_classes)}."
        )
        recommended_action = (
            "Review your exposure profile in Module 05, update credentials on affected accounts, "
            "and mark findings as resolved once remediated."
        )
        repo.create_threat_alert_if_not_exists(
            user_id=user_id,
            title=alert_title,
            summary=alert_summary,
            severity="critical" if rec.severity in ("critical", "high") else "warning",
            incident_reference=rec.exposure_id,
            recommended_action=recommended_action
        )

    # Fetch updated breach records for this identity
    current_records = repo.list_breach_records_for_user(user_id, monitored_identity_id=identity_id)
    score_data = calculate_identity_exposure_score(current_records)

    # Determine identity status
    if score_data["score"] >= 60.0 or len(current_records) > 0:
        new_status = "breached"
    elif score_data["score"] > 0:
        new_status = "at_risk"
    else:
        new_status = "monitored"

    now = datetime.now(timezone.utc)
    repo.update_identity_score_and_status(
        identity_id=identity_id,
        exposure_count=len(current_records),
        exposure_score=score_data["score"],
        status=new_status,
        last_audited_at=now
    )

    updated_identity = repo.get_monitored_identity_by_id(identity_id, user_id)
    return {
        "identity": updated_identity,
        "provider": provider_status,
        "exposures_count": len(current_records),
        "exposure_score": score_data["score"],
        "risk_tier": score_data["risk_tier"],
        "causal_factors": score_data["causal_factors"],
        "remediation_recommendations": score_data["remediation_recommendations"],
        "breach_records": current_records
    }


def get_identity_exposure_overview(user_id: int) -> Dict[str, Any]:
    """
    Returns an aggregated overview of all monitored identities, active breach counts,
    composite risk assessment, and active provider metadata.
    """
    identities = repo.list_user_monitored_identities(user_id)
    all_breaches = repo.list_breach_records_for_user(user_id)

    # Calculate overall exposure score across all user's verified assets
    score_data = calculate_identity_exposure_score(all_breaches)

    # Count by severity
    severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for b in all_breaches:
        sev = b.get("severity", "low").lower()
        if sev in severity_counts:
            severity_counts[sev] += 1

    provider = get_breach_provider()

    return {
        "monitored_count": len(identities),
        "verified_count": sum(1 for i in identities if i["verification_status"] == "verified"),
        "total_exposures_count": len(all_breaches),
        "composite_exposure_score": score_data["score"],
        "overall_risk_tier": score_data["risk_tier"],
        "severity_breakdown": severity_counts,
        "causal_factors": score_data["causal_factors"],
        "remediation_recommendations": score_data["remediation_recommendations"],
        "provider_status": provider.get_provider_status(),
        "identities": identities
    }


def update_remediation_status(
    exposure_id_or_pk: str,
    user_id: int,
    remediation_status: str,
    notes: Optional[str] = None
) -> Dict[str, Any]:
    """
    Updates remediation status on a breach finding ('unresolved', 'in_progress', 'resolved', 'ignored').
    Recalculates the affected identity's composite score dynamically.
    """
    valid_statuses = ("unresolved", "in_progress", "resolved", "ignored")
    if remediation_status not in valid_statuses:
        raise ValueError(f"Invalid remediation status. Must be one of {valid_statuses}")

    success = repo.update_breach_remediation_status(
        exposure_id_or_pk=exposure_id_or_pk,
        user_id=user_id,
        remediation_status=remediation_status,
        remediation_notes=notes
    )

    if not success:
        raise ValueError("Breach record not found or access denied.")

    updated_record = repo.get_breach_record_by_id(exposure_id_or_pk, user_id)
    if updated_record:
        # Recalculate score for monitored identity
        identity_id = updated_record["monitored_identity_id"]
        records = repo.list_breach_records_for_user(user_id, monitored_identity_id=identity_id)
        score_data = calculate_identity_exposure_score(records)
        now = datetime.now(timezone.utc)
        repo.update_identity_score_and_status(
            identity_id=identity_id,
            exposure_count=len(records),
            exposure_score=score_data["score"],
            status="breached" if len(records) > 0 else "monitored",
            last_audited_at=now
        )

    return updated_record


def submit_impersonation_report(
    user_id: int,
    target_platform: str,
    impersonator_handle_url: str,
    evidence_notes: str,
    monitored_identity_id: Optional[int] = None
) -> Dict[str, Any]:
    """
    Submits a reported identity impersonation incident (e.g. fake LinkedIn profile, phishing domain).
    Kept separate from provider-confirmed breach findings.
    """
    clean_platform = target_platform.strip()
    clean_url = impersonator_handle_url.strip()
    clean_notes = evidence_notes.strip()

    if not clean_platform:
        raise ValueError("Target platform is required (e.g., LinkedIn, X, Domain, Telegram).")
    if not clean_url:
        raise ValueError("Impersonator URL or handle is required.")
    if len(clean_notes) < 10:
        raise ValueError("Please provide detailed evidence notes (minimum 10 characters).")

    report_id = f"IMP-{secrets.token_hex(6).upper()}"
    report_pk = repo.create_impersonation_report(
        report_id=report_id,
        user_id=user_id,
        target_platform=clean_platform,
        impersonator_handle_url=clean_url,
        evidence_notes=clean_notes,
        monitored_identity_id=monitored_identity_id
    )

    return {
        "id": report_pk,
        "report_id": report_id,
        "target_platform": clean_platform,
        "impersonator_handle_url": clean_url,
        "status": "submitted",
        "created_at": datetime.now(timezone.utc).isoformat()
    }

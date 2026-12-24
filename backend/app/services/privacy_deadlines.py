"""
IDGuard Privacy Statutory Deadline & Legal Enforceability Engine
Encapsulates jurisdiction-specific statutory deadlines, legal commencement schedules,
and extension mechanisms for DPDP Act 2023, GDPR, CCPA, and commercial directories.
"""
import calendar
from datetime import date, datetime, timedelta, timezone
from typing import Dict, Any, Optional

# Official Commencement Date for DPDP Act, 2023 Sections 11, 12, 13 & relevant Sec 6 provisions
# pursuant to Gazette Notification G.S.R. 843(E) and DPDP Rules, 2025.
DPDP_COMMENCEMENT_DATE: date = date(2027, 5, 13)

# Default deadline configuration table (can be overridden dynamically)
STATUTORY_DEADLINE_CONFIG: Dict[str, Dict[str, Any]] = {
    "IN_DPDP": {
        "grievance_max_days": 90,          # Rule 14(3): reasonable period not exceeding 90 days once commenced
        "general_reasonable_days": 30,     # Standard reasonable turnaround once commenced (no blanket 90-day statutory rule)
        "commencement_date": DPDP_COMMENCEMENT_DATE,
        "workflow_label": "Future DPDP Rights Preparation — Scheduled May 2027"
    },
    "EU_GDPR": {
        "base_months": 1,                  # Article 12(3): one calendar month
        "extension_months": 2,             # Article 12(3): up to two further months for complex requests
        "extension_notice_within_months": 1
    },
    "US_CCPA": {
        "base_days": 45,                   # Cal. Civ. Code § 1798.130(a)(2): 45 calendar days
        "extension_days": 45               # Additional 45 days extension where reasonably necessary
    },
    "GLOBAL": {
        "default_commercial_days": 14      # Commercial directory suppression standard (voluntary)
    }
}


def add_calendar_months(source_date: date, months: int) -> date:
    """
    Accurately computes a target date by adding calendar months,
    clamping to the last valid day of the target month (e.g., 31 Jan + 1 month = 28/29 Feb).
    """
    total_months = source_date.month - 1 + months
    target_year = source_date.year + (total_months // 12)
    target_month = (total_months % 12) + 1
    max_days = calendar.monthrange(target_year, target_month)[1]
    target_day = min(source_date.day, max_days)
    return date(target_year, target_month, target_day)


def check_dpdp_enforceability(eval_date: Optional[date] = None) -> Dict[str, Any]:
    """
    Verifies whether DPDP Act Sections 11, 12, 13 and Section 6 are currently enforceable
    based on official Gazette Notification G.S.R. 843(E).
    """
    if eval_date is None:
        eval_date = datetime.now(timezone.utc).date()

    is_enforceable = eval_date >= DPDP_COMMENCEMENT_DATE
    if is_enforceable:
        return {
            "is_currently_enforceable": True,
            "commencement_date": DPDP_COMMENCEMENT_DATE.isoformat(),
            "enforceability_status": "enforceable",
            "workflow_label": "DPDP Act, 2023 Statutory Rights Enforcement",
            "enforceability_note": "Statutory provisions in force under DPDP Act, 2023 and Rules, 2025."
        }
    else:
        return {
            "is_currently_enforceable": False,
            "commencement_date": DPDP_COMMENCEMENT_DATE.isoformat(),
            "enforceability_status": "future_preparation_scheduled",
            "workflow_label": "Future DPDP Rights Preparation — Scheduled May 2027",
            "enforceability_note": (
                "Advance preparation under DPDP Act, 2023. Sections 11, 12, 13 and relevant Section 6 "
                "provisions are scheduled for commencement on May 13, 2027, pursuant to G.S.R. 843(E). "
                "No statutory deadline is currently enforceable."
            )
        }


class DeadlineResult(dict):
    """Dictionary supporting attribute-style access for statutory deadline results."""
    def __getattr__(self, name: str) -> Any:
        if name == "days":
            return self.get("deadline_days")
        if name in ("due_date", "due_date_val"):
            val = self.get("due_date_val")
            if val is not None:
                return val
            raw = self.get("due_date")
            if raw is None:
                return None
            if isinstance(raw, str):
                return date.fromisoformat(raw)
            return raw
        if name in self:
            return self[name]
        raise AttributeError(f"'DeadlineResult' object has no attribute '{name}'")


def calculate_statutory_deadline(
    jurisdiction: str,
    request_type: str,
    request_date: Optional[date] = None,
    base_date: Optional[date] = None,
    is_extended: bool = False,
    extension_reason: Optional[str] = None,
    provider_override_days: Optional[int] = None
) -> DeadlineResult:
    """
    Dynamic statutory deadline engine. Evaluates legal jurisdiction, request type,
    calendar arithmetic, and extension criteria without unsupported hardcoded rules.
    Accepts request_date or base_date interchangeably.
    """
    target_date = base_date or request_date or datetime.now(timezone.utc).date()
    jurisdiction = (jurisdiction or "GLOBAL").upper()
    req_type = (request_type or "access").lower()

    # 1. DPDP Act, 2023 (India)
    if jurisdiction == "IN_DPDP":
        enforceability = check_dpdp_enforceability(target_date)
        is_enforceable = enforceability["is_currently_enforceable"]

        # IDGuard internal operational follow-up reminder (distinct from statutory due date)
        operational_follow_up_date = target_date + timedelta(days=30)
        operational_follow_up_days = 30

        if not is_enforceable:
            # Scheduled for commencement May 13, 2027 per G.S.R. 843(E)
            # NO ACTIVE STATUTORY COUNTDOWN PRIOR TO COMMENCEMENT.
            # Do NOT assign blanket 90 days to every Indian rights request.
            if req_type == "grievance":
                deadline_type = "dpdp_rule_14_3_grievance_90_days"
                deadline_desc = (
                    "DPDP Rule 14(3) sets a reasonable grievance-response period not exceeding 90 days "
                    "under the applicable grievance redressal mechanism upon scheduled commencement (13 May 2027). "
                    "No statutory countdown is active prior to commencement."
                )
                grievance_limit_days = 90
            else:
                deadline_type = "dpdp_advance_preparation_no_active_statutory_deadline"
                deadline_desc = (
                    "Advance rights preparation under DPDP Act, 2023. Sections 11, 12, 13 are scheduled for "
                    "commencement on May 13, 2027 under Notification G.S.R. 843(E). "
                    "No statutory deadline is currently enforceable."
                )
                grievance_limit_days = None

            return DeadlineResult({
                "jurisdiction": "IN_DPDP",
                "request_type": req_type,
                "request_date": target_date.isoformat(),
                "due_date": None,
                "due_date_val": None,
                "deadline_days": None,
                "statutory_deadline_type": deadline_type,
                "deadline_description": deadline_desc,
                "is_currently_enforceable": False,
                "commencement_date": enforceability["commencement_date"],
                "workflow_label": enforceability["workflow_label"],
                "enforceability_note": enforceability["enforceability_note"],
                "operational_follow_up_date": operational_follow_up_date.isoformat(),
                "operational_follow_up_days": operational_follow_up_days,
                "grievance_statutory_limit_days": grievance_limit_days,
                "is_extended": False,
                "extension_eligible": False,
                "extension_due_date": None,
                "extension_reason": None
            })
        else:
            # Post-commencement (eval_date >= 2027-05-13)
            if req_type == "grievance":
                # Rule 14(3): reasonable period not exceeding 90 days
                deadline_days = 90
                due_date = target_date + timedelta(days=deadline_days)
                deadline_type = "dpdp_rule_14_3_grievance_90_days"
                deadline_desc = "Reasonable grievance-response period not exceeding 90 days under DPDP Rule 14(3)."
            else:
                # Sections 11, 12: General rights requests - reasonable turnaround without blanket 90 days
                deadline_days = 30
                due_date = target_date + timedelta(days=deadline_days)
                deadline_type = "dpdp_section_11_12_reasonable_turnaround"
                deadline_desc = "Reasonable turnaround under DPDP Act, 2023 Section 11/12."

            return DeadlineResult({
                "jurisdiction": "IN_DPDP",
                "request_type": req_type,
                "request_date": target_date.isoformat(),
                "due_date": due_date.isoformat(),
                "due_date_val": due_date,
                "deadline_days": deadline_days,
                "statutory_deadline_type": deadline_type,
                "deadline_description": deadline_desc,
                "is_currently_enforceable": True,
                "commencement_date": enforceability["commencement_date"],
                "workflow_label": enforceability["workflow_label"],
                "enforceability_note": enforceability["enforceability_note"],
                "operational_follow_up_date": operational_follow_up_date.isoformat(),
                "operational_follow_up_days": operational_follow_up_days,
                "grievance_statutory_limit_days": 90 if req_type == "grievance" else None,
                "is_extended": False,
                "extension_eligible": False,
                "extension_due_date": None,
                "extension_reason": None
            })

    # 2. General Data Protection Regulation (EU GDPR)
    elif jurisdiction == "EU_GDPR":
        cfg = STATUTORY_DEADLINE_CONFIG["EU_GDPR"]
        base_due_date = add_calendar_months(target_date, cfg["base_months"])
        base_days = (base_due_date - target_date).days

        # Article 12(3) allows an extension of up to 2 further months for complex requests
        extended_due_date = add_calendar_months(target_date, cfg["base_months"] + cfg["extension_months"])
        extended_days = (extended_due_date - target_date).days

        if is_extended:
            due_date = extended_due_date
            deadline_days = extended_days
            deadline_type = "gdpr_article_12_3_extended_three_months"
            deadline_desc = "Three calendar months (one month base + two months extension for complex requests under GDPR Article 12(3))"
        else:
            due_date = base_due_date
            deadline_days = base_days
            deadline_type = "gdpr_article_12_3_one_month"
            deadline_desc = "One calendar month under GDPR Article 12(3)"

        return DeadlineResult({
            "jurisdiction": "EU_GDPR",
            "request_type": req_type,
            "request_date": target_date.isoformat(),
            "due_date": due_date.isoformat(),
            "due_date_val": due_date,
            "deadline_days": deadline_days,
            "statutory_deadline_type": deadline_type,
            "deadline_description": deadline_desc,
            "is_currently_enforceable": True,
            "commencement_date": "2018-05-25",
            "workflow_label": "GDPR Statutory Data Subject Request",
            "enforceability_note": "Legally enforceable under Regulation (EU) 2016/679 (GDPR).",
            "is_extended": is_extended,
            "extension_eligible": not is_extended,
            "extension_max_months": cfg["extension_months"],
            "extension_due_date": extended_due_date.isoformat(),
            "extension_reason": extension_reason if is_extended else None
        })

    # 3. California Consumer Privacy Act (US CCPA / CPRA)
    elif jurisdiction in ("US_CCPA", "US"):
        cfg = STATUTORY_DEADLINE_CONFIG["US_CCPA"]
        base_days = cfg["base_days"]
        base_due = target_date + timedelta(days=base_days)
        extended_due = target_date + timedelta(days=base_days + cfg["extension_days"])

        if is_extended:
            due_date = extended_due
            deadline_days = base_days + cfg["extension_days"]
            deadline_type = "ccpa_section_1798_130_extended_90_days"
            deadline_desc = "90 calendar days (45 days base + 45 days extension under CCPA § 1798.130(a)(2))"
        else:
            due_date = base_due
            deadline_days = base_days
            deadline_type = "ccpa_section_1798_130_45_days"
            deadline_desc = "45 calendar days under CCPA § 1798.130(a)(2)"

        return DeadlineResult({
            "jurisdiction": "US_CCPA",
            "request_type": req_type,
            "request_date": target_date.isoformat(),
            "due_date": due_date.isoformat(),
            "due_date_val": due_date,
            "deadline_days": deadline_days,
            "statutory_deadline_type": deadline_type,
            "deadline_description": deadline_desc,
            "is_currently_enforceable": True,
            "commencement_date": "2020-01-01",
            "workflow_label": "CCPA / CPRA Consumer Rights Request",
            "enforceability_note": "Legally enforceable under California Consumer Privacy Act (Cal. Civ. Code § 1798.100 et seq.).",
            "is_extended": is_extended,
            "extension_eligible": not is_extended,
            "extension_max_months": None,
            "extension_due_date": extended_due.isoformat(),
            "extension_reason": extension_reason if is_extended else None
        })

    # 4. Universal / Commercial Directory Opt-Outs
    else:
        days = provider_override_days or STATUTORY_DEADLINE_CONFIG["GLOBAL"]["default_commercial_days"]
        due_date = target_date + timedelta(days=days)
        deadline_type = "commercial_opt_out_standard"
        deadline_desc = f"{days} calendar days commercial turnaround standard"

        return DeadlineResult({
            "jurisdiction": "GLOBAL",
            "request_type": req_type,
            "request_date": target_date.isoformat(),
            "due_date": due_date.isoformat(),
            "due_date_val": due_date,
            "deadline_days": days,
            "statutory_deadline_type": deadline_type,
            "deadline_description": deadline_desc,
            "is_currently_enforceable": True,
            "commencement_date": None,
            "workflow_label": "Commercial Directory Opt-Out Demand",
            "enforceability_note": "Commercial directory suppression best-practice timeline (voluntary).",
            "is_extended": False,
            "extension_eligible": False,
            "extension_due_date": None,
            "extension_reason": None
        })


def validate_and_calculate_gdpr_extension(
    original_due_date: date,
    request_date: date,
    notification_date: date,
    extension_reason: str,
    requested_extension_months: int = 2
) -> Dict[str, Any]:
    """
    Validates and calculates GDPR Article 12(3) extension:
    - Reason: Must justify extension based on complexity and/or number/volume of requests.
    - Timing: Data subject must be notified within the initial one-month period (notification_date <= original_due_date).
    - Limit: Maximum 2 further calendar months from original due date (total 3 calendar months from request date).
    - Arithmetic: Exact calendar month calculation with month-end/leap-year clamping.
    """
    if not extension_reason or not str(extension_reason).strip():
        raise ValueError("GDPR Article 12(3) extension rejected: An extension reason is required.")

    clean_reason = str(extension_reason).strip().lower()
    qualifying_keywords = [
        "complex", "complexity", "volume", "voluminous", "numerous", "number of requests",
        "multi-system", "archive", "forensic", "joint controller", "disproportionate",
        "technical extraction", "search across systems"
    ]
    if len(clean_reason) < 8 or not any(kw in clean_reason for kw in qualifying_keywords):
        raise ValueError(
            "GDPR Article 12(3) extension rejected: The extension must be legally justified by the "
            "complexity and/or volume of requests. Generic administrative delays or backlog do not qualify."
        )

    # Validate notification timing: data subject MUST be notified within initial one month
    if notification_date > original_due_date:
        raise ValueError(
            f"GDPR Article 12(3) extension rejected: Data subject notification date ({notification_date.isoformat()}) "
            f"is after the initial one-month statutory deadline ({original_due_date.isoformat()}). "
            f"Under Article 12(3), notice of extension and reasons for delay must be given within one month of receipt."
        )

    # Clamping requested extension months to statutory ceiling of 2 further months
    months_to_extend = min(max(1, requested_extension_months), 2)
    new_due_date = add_calendar_months(original_due_date, months_to_extend)
    extension_days = (new_due_date - original_due_date).days

    return {
        "is_valid": True,
        "extension_due_date": new_due_date,
        "extension_months": months_to_extend,
        "extension_days": extension_days,
        "notification_within_initial_month": True,
        "statutory_basis": (
            f"GDPR Article 12(3) {months_to_extend}-month extension (validly notified on {notification_date.isoformat()})"
        )
    }


def calculate_extension_due_date(
    jurisdiction: str,
    original_due_date: date,
    extension_reason: str,
    request_date: Optional[date] = None,
    notification_date: Optional[date] = None,
    requested_months: int = 2
) -> Dict[str, Any]:
    """
    Computes extension due date under applicable statutory frameworks:
    - GDPR Article 12(3): extends by up to 2 calendar months from original due date (total 3 months).
      Validates grounds and ensures data subject was notified within the initial one month.
    - CCPA § 1798.130: extends by 45 additional calendar days.
    """
    jurisdiction = (jurisdiction or "EU_GDPR").upper()
    if jurisdiction == "EU_GDPR":
        req_date = request_date or add_calendar_months(original_due_date, -1)
        notif_date = notification_date or original_due_date
        return validate_and_calculate_gdpr_extension(
            original_due_date=original_due_date,
            request_date=req_date,
            notification_date=notif_date,
            extension_reason=extension_reason,
            requested_extension_months=requested_months
        )
    elif jurisdiction in ("US_CCPA", "US"):
        new_due = original_due_date + timedelta(days=45)
        return {
            "extension_due_date": new_due,
            "extension_months": 0,
            "extension_days": 45,
            "statutory_basis": "CCPA § 1798.130(a)(2) 45-day extension"
        }
    else:
        new_due = add_calendar_months(original_due_date, 1)
        days = (new_due - original_due_date).days
        return {
            "extension_due_date": new_due,
            "extension_months": 1,
            "extension_days": days,
            "statutory_basis": "Standard commercial extension"
        }

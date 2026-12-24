"""
Incident Service - Module 11 (Part A: Incident Management)
Business logic for incident lifecycles, alert grouping, evidence linkages, and investigation timelines.
"""
from typing import Dict, Any, List, Optional, Tuple
from datetime import datetime, timezone
from app.services.incident_repository import (
    create_incident,
    get_incident_by_id,
    list_user_incidents,
    update_incident_status,
    link_alert_to_incident,
    remove_alert_from_incident,
    add_incident_timeline_note
)
from app.services.alert_repository import get_alert_by_id


class IncidentService:
    """Core service managing security incident investigations and timeline reconstruction."""

    VALID_CATEGORIES = [
        "identity_impersonation",
        "credential_compromise",
        "phishing_related_account_threat",
        "suspected_document_fraud",
        "payment_fraud_investigation",
        "deepfake_investigation",
        "privacy_exposure",
        "multiple_related_security_events"
    ]

    VALID_STATUSES = [
        "open",
        "triaged",
        "investigating",
        "contained",
        "resolved",
        "false_positive"
    ]

    def create_incident(
        self,
        user_id: int,
        title: str,
        category: str,
        severity: str,
        description: Optional[str] = None,
        lead_analyst: str = "Identity & Access Operations",
        alert_ids: Optional[List[int]] = None,
        contributing_modules: Optional[List[str]] = None,
        evidence_references: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        """Creates a new security incident case file."""
        cat = category if category in self.VALID_CATEGORIES else "multiple_related_security_events"
        sev = severity.lower() if severity.lower() in ("critical", "warning", "info", "safe") else "warning"

        return create_incident(
            user_id=user_id,
            title=title.strip(),
            category=cat,
            severity=sev,
            description=description,
            lead_analyst=lead_analyst,
            alert_ids=alert_ids or [],
            contributing_modules=contributing_modules or [],
            evidence_references=evidence_references or {}
        )

    def open_incident_from_alert(
        self,
        alert_id_or_pk: Any,
        user_id: int,
        title: Optional[str] = None,
        category: Optional[str] = None
    ) -> Optional[Dict[str, Any]]:
        """Promotes an existing threat alert into a full incident investigation."""
        alert = get_alert_by_id(alert_id_or_pk, user_id)
        if not alert:
            return None

        # Derive category from alert module
        mod = alert.get("module_source")
        cat_map = {
            "document_verification": "suspected_document_fraud",
            "face_verification": "suspected_document_fraud",
            "deepfake_detection": "deepfake_investigation",
            "phishing_detection": "phishing_related_account_threat",
            "identity_exposure": "identity_impersonation" if "impersonation" in (alert.get("alert_category") or "") else "credential_compromise",
            "payment_fraud": "payment_fraud_investigation",
            "account_security": "credential_compromise",
            "privacy_protection": "privacy_exposure",
            "unified_risk": "multiple_related_security_events"
        }
        derived_cat = category or cat_map.get(mod, "multiple_related_security_events")
        inc_title = title or f"Investigation: {alert['title']}"

        return self.create_incident(
            user_id=user_id,
            title=inc_title,
            category=derived_cat,
            severity=alert["severity"],
            description=alert["summary"],
            alert_ids=[alert["id"]],
            contributing_modules=[mod] if mod else [],
            evidence_references=alert.get("evidence_references") or {}
        )

    def get_incident(self, incident_id_or_pk: Any, user_id: int) -> Optional[Dict[str, Any]]:
        """Retrieves complete incident dossier by PK or incident number."""
        return get_incident_by_id(incident_id_or_pk, user_id)

    def list_incidents(
        self,
        user_id: int,
        status: Optional[str] = None,
        severity: Optional[str] = None,
        category: Optional[str] = None,
        search: Optional[str] = None,
        page: int = 1,
        page_size: int = 25
    ) -> Dict[str, Any]:
        """Lists incidents with filtering and pagination."""
        offset = max(0, (page - 1) * page_size)
        items, total = list_user_incidents(
            user_id=user_id,
            status=status,
            severity=severity,
            category=category,
            search=search,
            limit=page_size,
            offset=offset
        )

        return {
            "incidents": items,
            "total": total,
            "page": page,
            "page_size": page_size,
            "total_pages": max(1, (total + page_size - 1) // page_size)
        }

    def update_status(
        self,
        incident_id_or_pk: Any,
        user_id: int,
        new_status: str,
        notes: Optional[str] = None,
        actor: str = "user"
    ) -> Optional[Dict[str, Any]]:
        """Updates incident status through valid lifecycle transitions."""
        inc = get_incident_by_id(incident_id_or_pk, user_id)
        if not inc:
            return None

        if new_status not in self.VALID_STATUSES:
            return None

        return update_incident_status(inc["id"], user_id, new_status, actor=actor, notes=notes)

    def add_alert_to_incident(
        self,
        incident_id_or_pk: Any,
        alert_id_or_pk: Any,
        user_id: int,
        relationship_type: str = "directly_linked_association",
        notes: Optional[str] = None,
        actor: str = "user"
    ) -> Optional[Dict[str, Any]]:
        """Associates an alert with an incident case file."""
        inc = get_incident_by_id(incident_id_or_pk, user_id)
        if not inc:
            return None

        alert = get_alert_by_id(alert_id_or_pk, user_id)
        if not alert:
            return None

        # Verify relationship_type
        rel_type = relationship_type if relationship_type in ("directly_linked_association", "temporal_association", "unverified") else "directly_linked_association"

        success = link_alert_to_incident(
            incident_pk=inc["id"],
            alert_pk=alert["id"],
            user_id=user_id,
            relationship_type=rel_type,
            notes=notes,
            actor=actor
        )
        if not success:
            return None

        return get_incident_by_id(inc["id"], user_id)

    def remove_alert_from_incident(
        self,
        incident_id_or_pk: Any,
        alert_id_or_pk: Any,
        user_id: int,
        reason: str,
        actor: str = "user"
    ) -> Optional[Dict[str, Any]]:
        """Removes an alert link from an incident with an audit trail."""
        inc = get_incident_by_id(incident_id_or_pk, user_id)
        if not inc:
            return None

        alert = get_alert_by_id(alert_id_or_pk, user_id)
        if not alert:
            return None

        success = remove_alert_from_incident(
            incident_pk=inc["id"],
            alert_pk=alert["id"],
            user_id=user_id,
            removal_reason=reason.strip() if reason else "Manually dissociated by user.",
            actor=actor
        )
        if not success:
            return None

        return get_incident_by_id(inc["id"], user_id)

    def add_investigation_note(
        self,
        incident_id_or_pk: Any,
        user_id: int,
        title: str,
        note: str,
        actor: str = "user"
    ) -> Optional[Dict[str, Any]]:
        """Appends an investigative note to the incident timeline."""
        inc = get_incident_by_id(incident_id_or_pk, user_id)
        if not inc:
            return None

        return add_incident_timeline_note(inc["id"], user_id, title, note, actor=actor)


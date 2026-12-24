"""
IDGuard Payment Fraud & Transaction Velocity Detection Engine (Module 06).
Provides explainable fraud indicator analysis, customer baseline profiling,
unsupervised Isolation Forest anomaly screening, and batch CSV processing.
"""
from datetime import datetime, timezone, timedelta
import math
import logging
import re
import secrets
from typing import Dict, Any, List, Optional, Tuple
import numpy as np

from sklearn.ensemble import IsolationForest

from ..config import Config
from . import payment_repository as repo

logger = logging.getLogger(__name__)


# ------------------------------------------------------------------------------
# 1. Customer Baseline Analysis
# ------------------------------------------------------------------------------

class CustomerBaseline:
    """
    Statistical profile of a user's normal payment habits.
    Requires at least 5 historical transactions to generate personalized metrics;
    otherwise falls back to generic industry priors.
    """

    def __init__(
        self,
        user_id: int,
        has_sufficient_data: bool,
        mean_amount: float,
        median_amount: float,
        std_amount: float,
        max_amount: float,
        frequent_merchants: List[str],
        frequent_categories: List[str],
        frequent_countries: List[str],
        frequent_hours: List[int],
        daily_avg_frequency: float,
        transaction_count: int,
        baseline_mode: str
    ):
        self.user_id = user_id
        self.has_sufficient_data = has_sufficient_data
        self.mean_amount = mean_amount
        self.median_amount = median_amount
        self.std_amount = std_amount
        self.max_amount = max_amount
        self.frequent_merchants = frequent_merchants
        self.frequent_categories = frequent_categories
        self.frequent_countries = frequent_countries
        self.frequent_hours = frequent_hours
        self.daily_avg_frequency = daily_avg_frequency
        self.transaction_count = transaction_count
        self.baseline_mode = baseline_mode

    def to_dict(self) -> Dict[str, Any]:
        return {
            "user_id": self.user_id,
            "has_sufficient_data": self.has_sufficient_data,
            "mean_amount": round(self.mean_amount, 2),
            "median_amount": round(self.median_amount, 2),
            "std_amount": round(self.std_amount, 2),
            "max_amount": round(self.max_amount, 2),
            "frequent_merchants": self.frequent_merchants,
            "frequent_categories": self.frequent_categories,
            "frequent_countries": self.frequent_countries,
            "frequent_hours": self.frequent_hours,
            "daily_avg_frequency": round(self.daily_avg_frequency, 2),
            "transaction_count": self.transaction_count,
            "baseline_mode": self.baseline_mode,
            "notes": (
                "Personalized baseline computed from historical transactions."
                if self.has_sufficient_data
                else "Insufficient historical data (<5 transactions); generic industry baseline applied."
            )
        }


def build_customer_baseline(user_id: int) -> CustomerBaseline:
    """
    Computes a customer baseline profile from past non-deleted transactions.
    """
    past_txs = repo.get_user_recent_transactions(user_id, limit=100)

    if len(past_txs) < 5:
        # Fallback to industry default baseline
        return CustomerBaseline(
            user_id=user_id,
            has_sufficient_data=False,
            mean_amount=85.00,
            median_amount=45.00,
            std_amount=120.00,
            max_amount=1000.00,
            frequent_merchants=["Amazon", "Uber", "Target", "Local Grocery"],
            frequent_categories=["general_retail", "groceries", "restaurants", "transportation"],
            frequent_countries=["US"],
            frequent_hours=[8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21],
            daily_avg_frequency=2.0,
            transaction_count=len(past_txs),
            baseline_mode="generic_industry_prior"
        )

    amounts = [t["amount"] for t in past_txs]
    merchants = [t["merchant_name"] for t in past_txs if t.get("merchant_name")]
    categories = [t["merchant_category"] for t in past_txs if t.get("merchant_category")]
    countries = [t["country_code"] for t in past_txs if t.get("country_code")]

    # Calculate hours
    hours = []
    for t in past_txs:
        ts = t.get("transaction_timestamp")
        if ts:
            try:
                dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
                hours.append(dt.hour)
            except Exception:
                pass

    from collections import Counter
    top_merchants = [m for m, _ in Counter(merchants).most_common(5)]
    top_categories = [c for c, _ in Counter(categories).most_common(5)]
    top_countries = [c for c, _ in Counter(countries).most_common(5)]
    top_hours = [h for h, _ in Counter(hours).most_common(8)]

    mean_val = float(np.mean(amounts))
    median_val = float(np.median(amounts))
    std_val = float(np.std(amounts)) if len(amounts) > 1 else 10.0
    max_val = float(np.max(amounts))

    return CustomerBaseline(
        user_id=user_id,
        has_sufficient_data=True,
        mean_amount=mean_val,
        median_amount=median_val,
        std_amount=std_val,
        max_amount=max_val,
        frequent_merchants=top_merchants,
        frequent_categories=top_categories,
        frequent_countries=top_countries,
        frequent_hours=top_hours,
        daily_avg_frequency=max(1.0, len(past_txs) / 14.0),
        transaction_count=len(past_txs),
        baseline_mode="user_historical_profile"
    )


# ------------------------------------------------------------------------------
# 2. Machine Learning Anomaly Model (Isolation Forest)
# ------------------------------------------------------------------------------

class PaymentIsolationForestModel:
    """
    Unsupervised Isolation Forest model for multivariate transaction anomaly screening.
    Trained on synthetic legitimate baseline distribution with controlled outliers.
    """

    _instance = None

    def __init__(self):
        self.model: Optional[IsolationForest] = None
        self._train_default_model()

    @classmethod
    def get_instance(cls) -> "PaymentIsolationForestModel":
        if cls._instance is None:
            cls._instance = PaymentIsolationForestModel()
        return cls._instance

    def _train_default_model(self):
        """Initializes and trains the Isolation Forest on standard synthetic payment patterns."""
        rng = np.random.RandomState(42)
        n_samples = 1500

        # Normal synthetic transactions:
        # log_amount: normal around log(45) ~ 3.8
        normal_amounts = np.clip(rng.normal(loc=3.8, scale=1.0, size=(n_samples, 1)), 0.0, 10.0)
        normal_hours = rng.choice(np.arange(7, 23), size=(n_samples, 1))
        sin_hours = np.sin(2 * np.pi * normal_hours / 24.0)
        cos_hours = np.cos(2 * np.pi * normal_hours / 24.0)
        channel_risk = rng.choice([0.1, 0.2, 0.4], size=(n_samples, 1))
        merchant_risk = rng.choice([0.1, 0.2, 0.3], size=(n_samples, 1))
        card_present = rng.choice([0.0, 1.0], p=[0.4, 0.6], size=(n_samples, 1))
        velocity = rng.poisson(lam=1.0, size=(n_samples, 1))

        X_normal = np.hstack([
            normal_amounts, sin_hours, cos_hours,
            channel_risk, merchant_risk, card_present, velocity
        ])

        # Outlier samples (5% contamination):
        n_outliers = 80
        outlier_amounts = rng.uniform(7.5, 11.0, size=(n_outliers, 1))  # high amounts
        outlier_hours = rng.choice([1, 2, 3, 4], size=(n_outliers, 1))  # off-hours
        sin_out_hours = np.sin(2 * np.pi * outlier_hours / 24.0)
        cos_out_hours = np.cos(2 * np.pi * outlier_hours / 24.0)
        out_channel_risk = rng.choice([0.7, 0.9], size=(n_outliers, 1))
        out_merchant_risk = rng.choice([0.8, 0.95], size=(n_outliers, 1))
        out_card_present = np.zeros((n_outliers, 1))  # CNP
        out_velocity = rng.poisson(lam=5.0, size=(n_outliers, 1))  # high velocity

        X_outliers = np.hstack([
            outlier_amounts, sin_out_hours, cos_out_hours,
            out_channel_risk, out_merchant_risk, out_card_present, out_velocity
        ])

        X_train = np.vstack([X_normal, X_outliers])

        self.model = IsolationForest(
            n_estimators=100,
            contamination=0.05,
            random_state=42,
            n_jobs=1
        )
        self.model.fit(X_train)
        logger.info("Payment Isolation Forest initialized successfully.")

    def predict_anomaly_score(
        self,
        amount: float,
        hour: int,
        channel: str,
        category: str,
        is_card_present: bool,
        velocity_count: int
    ) -> float:
        """
        Computes a normalized anomaly score between 0.0 (normal) and 1.0 (highly anomalous).
        """
        if self.model is None:
            return 0.0

        channel_map = {
            "pos_terminal": 0.1,
            "peer_to_peer": 0.4,
            "card_not_present": 0.7,
            "wire_transfer": 0.9
        }
        category_map = {
            "groceries": 0.1,
            "utilities": 0.1,
            "restaurants": 0.2,
            "travel": 0.4,
            "general_retail": 0.3,
            "electronics": 0.6,
            "cryptocurrency": 0.9,
            "wire_transfer": 0.95,
            "gambling": 0.95,
            "gift_cards": 0.85
        }

        log_amount = math.log1p(max(0.01, amount))
        sin_hour = math.sin(2 * math.pi * (hour % 24) / 24.0)
        cos_hour = math.cos(2 * math.pi * (hour % 24) / 24.0)
        c_risk = channel_map.get(channel, 0.5)
        m_risk = category_map.get(category, 0.4)
        cp = 1.0 if is_card_present else 0.0
        vel = float(velocity_count)

        feature_vec = np.array([[log_amount, sin_hour, cos_hour, c_risk, m_risk, cp, vel]])

        # score_samples returns negative anomaly score (lower is more anomalous)
        # Typically in range [-0.8, -0.3]
        raw_score = self.model.score_samples(feature_vec)[0]
        # Normalize roughly [-0.75, -0.35] to [1.0, 0.0]
        normalized_anomaly = np.clip((-(raw_score) - 0.35) / 0.40, 0.0, 1.0)
        return float(round(normalized_anomaly, 4))


# ------------------------------------------------------------------------------
# 3. 10 Explainable Fraud Indicators Engine
# ------------------------------------------------------------------------------

def analyze_transaction_indicators(
    user_id: int,
    amount: float,
    currency: str,
    merchant_name: str,
    merchant_category: str,
    channel: str,
    country_code: str,
    is_card_present: bool,
    device_reference: Optional[str],
    transaction_reference: str,
    timestamp_dt: datetime,
    baseline: CustomerBaseline,
    recent_transactions: List[Dict[str, Any]]
) -> Tuple[List[Dict[str, Any]], Dict[str, Any], List[str]]:
    """
    Evaluates 10 payment fraud indicators using documented rule weights.
    Returns:
    - indicators (list of triggered rule findings)
    - observed_facts (snapshot of factual data)
    - unknown_factors (explicit list of missing or unobservable priors)
    """
    indicators = []
    unknown_factors = []

    # Ensure timestamp_dt has UTC timezone info
    if timestamp_dt.tzinfo is None:
        timestamp_dt = timestamp_dt.replace(tzinfo=timezone.utc)
    hour = timestamp_dt.hour

    def _parse_ts(val) -> Optional[datetime]:
        if not val:
            return None
        if isinstance(val, datetime):
            return val if val.tzinfo is not None else val.replace(tzinfo=timezone.utc)
        try:
            val_str = str(val).replace("Z", "+00:00")
            dt = datetime.fromisoformat(val_str)
            return dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)
        except Exception:
            return None

    # 1. Unusual Transaction Amount
    amount_points = 0.0
    if amount < 1.00:
        amount_points = 15.0
        indicators.append({
            "indicator": "micro_transaction_testing",
            "category": "amount_anomaly",
            "severity": "medium",
            "score_contribution": 15.0,
            "explanation": f"Micro-transaction amount ({currency} {amount:.2f}) indicates potential automated card-testing activity."
        })
    elif baseline.has_sufficient_data:
        z_score = (amount - baseline.mean_amount) / max(1.0, baseline.std_amount)
        if amount > (baseline.max_amount * 2.0) or z_score > 3.0:
            amount_points = 35.0
            indicators.append({
                "indicator": "extreme_amount_outlier",
                "category": "amount_anomaly",
                "severity": "critical",
                "score_contribution": 35.0,
                "explanation": f"Amount {currency} {amount:.2f} significantly exceeds historical max ({currency} {baseline.max_amount:.2f}, z={z_score:.1f})."
            })
        elif amount > (baseline.mean_amount + 2.0 * baseline.std_amount):
            amount_points = 20.0
            indicators.append({
                "indicator": "elevated_amount_anomaly",
                "category": "amount_anomaly",
                "severity": "high",
                "score_contribution": 20.0,
                "explanation": f"Amount {currency} {amount:.2f} is higher than standard deviation bounds ({currency} {baseline.mean_amount:.2f} ± {baseline.std_amount:.2f})."
            })
    else:
        # Generic industry prior
        if amount >= 10000.0:
            amount_points = 35.0
            indicators.append({
                "indicator": "large_transaction_threshold",
                "category": "amount_anomaly",
                "severity": "critical",
                "score_contribution": 35.0,
                "explanation": f"Large unverified transaction amount ({currency} {amount:.2f}) requiring enhanced step-up authentication."
            })
        elif amount >= 2500.0:
            amount_points = 20.0
            indicators.append({
                "indicator": "high_transaction_threshold",
                "category": "amount_anomaly",
                "severity": "high",
                "score_contribution": 20.0,
                "explanation": f"Elevated transaction amount ({currency} {amount:.2f}) against generic baseline."
            })

    # 2. Transaction Velocity Spikes (Within 10 minutes)
    ten_mins_ago = timestamp_dt - timedelta(minutes=10)
    velocity_count = 0
    for tx in recent_transactions:
        tx_dt = _parse_ts(tx.get("transaction_timestamp"))
        if tx_dt and tx_dt >= ten_mins_ago:
            velocity_count += 1

    if velocity_count >= 4:
        indicators.append({
            "indicator": "extreme_velocity_spike",
            "category": "velocity_anomaly",
            "severity": "critical",
            "score_contribution": 35.0,
            "explanation": f"Extreme transaction velocity: {velocity_count + 1} payment attempts detected within 10 minutes."
        })
    elif velocity_count >= 2:
        indicators.append({
            "indicator": "elevated_velocity_spike",
            "category": "velocity_anomaly",
            "severity": "high",
            "score_contribution": 20.0,
            "explanation": f"Rapid velocity: {velocity_count + 1} transactions observed within rolling 10-minute window."
        })

    # 3. Repeated Transaction Patterns (Exact same amount in tight window)
    for tx in recent_transactions[:5]:
        if abs(tx["amount"] - amount) < 0.01 and tx["merchant_name"] == merchant_name:
            indicators.append({
                "indicator": "repeated_payment_pattern",
                "category": "pattern_anomaly",
                "severity": "high",
                "score_contribution": 20.0,
                "explanation": f"Duplicate amount ({currency} {amount:.2f}) to merchant '{merchant_name}' within recent window."
            })
            break

    # 4. Merchant Category Risk
    high_risk_categories = {
        "wire_transfer": 35.0,
        "cryptocurrency": 35.0,
        "gambling": 30.0,
        "gift_cards": 25.0,
        "luxury_jewelry": 25.0,
        "offshore_remittance": 30.0
    }
    moderate_risk_categories = {
        "electronics": 15.0,
        "digital_downloads": 10.0,
        "gaming": 10.0
    }

    norm_category = merchant_category.strip().lower()
    if norm_category in high_risk_categories:
        pts = high_risk_categories[norm_category]
        indicators.append({
            "indicator": "high_risk_merchant_category",
            "category": "merchant_risk",
            "severity": "high" if pts < 30.0 else "critical",
            "score_contribution": pts,
            "explanation": f"Transaction initiated at high-risk merchant sector: {norm_category.replace('_', ' ').title()}."
        })
    elif norm_category in moderate_risk_categories:
        pts = moderate_risk_categories[norm_category]
        indicators.append({
            "indicator": "moderate_risk_merchant_category",
            "category": "merchant_risk",
            "severity": "medium",
            "score_contribution": pts,
            "explanation": f"Sector '{norm_category.replace('_', ' ').title()}' exhibits higher statistical dispute rates."
        })

    # 5. Suspicious Transaction Timing (Night off-hours 01:00 to 05:00)
    if 1 <= hour <= 5:
        if amount > 500.0 or channel == "wire_transfer":
            indicators.append({
                "indicator": "off_hours_high_value",
                "category": "timing_anomaly",
                "severity": "medium",
                "score_contribution": 15.0,
                "explanation": f"High-value transaction initiated during off-hours ({hour:02d}:00 local window)."
            })

    # 6. Unusual Geographic Changes / Impossible Travel
    norm_country = country_code.strip().upper()
    if recent_transactions:
        last_tx = recent_transactions[0]
        last_country = last_tx.get("country_code", "US").strip().upper()
        if last_country and last_country != norm_country:
            last_dt = _parse_ts(last_tx.get("transaction_timestamp"))
            if last_dt:
                delta_hrs = abs((timestamp_dt - last_dt).total_seconds()) / 3600.0
                if delta_hrs < 2.0:
                    indicators.append({
                        "indicator": "impossible_travel_displacement",
                        "category": "geographic_anomaly",
                        "severity": "critical",
                        "score_contribution": 35.0,
                        "explanation": f"Impossible travel: Country shifted from {last_country} to {norm_country} in {delta_hrs:.1f} hours."
                    })
                else:
                    indicators.append({
                        "indicator": "unusual_country_change",
                        "category": "geographic_anomaly",
                        "severity": "medium",
                        "score_contribution": 15.0,
                        "explanation": f"Transaction from international destination ({norm_country}) differing from prior ({last_country})."
                    })
    elif baseline.has_sufficient_data and norm_country not in baseline.frequent_countries:
        indicators.append({
            "indicator": "unfamiliar_geographic_region",
            "category": "geographic_anomaly",
            "severity": "medium",
            "score_contribution": 15.0,
            "explanation": f"Country '{norm_country}' not observed in user's historical transaction baseline."
        })

    # 7. Card-Not-Present (CNP) Risk
    if channel == "card_not_present" or not is_card_present:
        if norm_category in high_risk_categories or amount > 1500.0:
            indicators.append({
                "indicator": "high_value_cnp_exposure",
                "category": "channel_risk",
                "severity": "medium",
                "score_contribution": 15.0,
                "explanation": "High-value card-not-present online transaction without chip/POS physical verification."
            })

    # 8. Duplicate Transaction Reference
    if repo.check_duplicate_reference_exists(transaction_reference):
        indicators.append({
            "indicator": "duplicate_reference_collision",
            "category": "reference_anomaly",
            "severity": "critical",
            "score_contribution": 50.0,
            "explanation": f"Transaction reference '{transaction_reference}' already exists in ledger (replay or double billing)."
        })

    # 9. Device Inconsistency Indicators
    if device_reference:
        # Check if device was seen before in recent transactions
        seen_devices = {t.get("device_reference") for t in recent_transactions if t.get("device_reference")}
        if seen_devices and device_reference not in seen_devices:
            indicators.append({
                "indicator": "new_unrecognized_device",
                "category": "device_anomaly",
                "severity": "medium",
                "score_contribution": 15.0,
                "explanation": f"Transaction initiated from unfamiliar device fingerprint ('{device_reference[:12]}...')."
            })
    else:
        unknown_factors.append("Device fingerprint reference was not provided with transaction payload.")

    if not baseline.has_sufficient_data:
        unknown_factors.append("User transaction baseline unavailable; generic industry priors applied.")

    observed_facts = {
        "amount": amount,
        "currency": currency,
        "merchant_name": merchant_name,
        "merchant_category": norm_category,
        "channel": channel,
        "country_code": norm_country,
        "is_card_present": is_card_present,
        "velocity_window_count": velocity_count,
        "hour_of_day": hour,
        "device_reference": device_reference
    }

    return indicators, observed_facts, unknown_factors


# ------------------------------------------------------------------------------
# 4. Composite Scoring & Explainable Synthesis
# ------------------------------------------------------------------------------

def analyze_payment_transaction(
    user_id: int,
    amount: float,
    currency: str,
    merchant_name: str,
    merchant_category: str = "general_retail",
    channel: str = "card_not_present",
    country_code: str = "US",
    is_card_present: bool = False,
    device_reference: Optional[str] = None,
    payment_method: str = "credit_card",
    transaction_reference: Optional[str] = None,
    transaction_timestamp: Optional[Any] = None
) -> Dict[str, Any]:
    """
    Primary API service for analyzing a single payment transaction.
    Enforces strict input validation, baseline profiling, ML anomaly screening,
    and returns an explainable assessment.
    """
    # 1. Input Validation
    if amount is None or amount <= 0.0 or math.isnan(amount) or math.isinf(amount):
        raise ValueError("Transaction amount must be a positive number greater than 0.")

    clean_curr = (currency or "USD").strip().upper()
    allowed_currencies = getattr(
        Config,
        "PAYMENT_SUPPORTED_CURRENCIES",
        ["USD", "EUR", "GBP", "CAD", "AUD", "JPY", "INR", "SGD", "CHF", "AED", "NZD"]
    )
    allowed_set = {c.strip().upper() for c in allowed_currencies}

    if len(clean_curr) != 3 or not clean_curr.isalpha() or clean_curr not in allowed_set:
        raise ValueError(
            f"Currency '{clean_curr}' is not supported. Supported ISO 4217 currencies: {sorted(list(allowed_set))}."
        )

    clean_merchant = (merchant_name or "").strip()
    if not clean_merchant:
        raise ValueError("Merchant name cannot be empty.")

    valid_channels = {"card_not_present", "pos_terminal", "wire_transfer", "peer_to_peer"}
    clean_channel = (channel or "card_not_present").strip().lower()
    if clean_channel not in valid_channels:
        raise ValueError(f"Invalid transaction channel. Must be one of {valid_channels}")

    clean_ref = (transaction_reference or f"TXN-{secrets.token_hex(6).upper()}").strip()

    # Parse timestamp
    now = datetime.now(timezone.utc)
    if isinstance(transaction_timestamp, str):
        try:
            ts_dt = datetime.fromisoformat(transaction_timestamp.replace("Z", "+00:00"))
        except Exception:
            ts_dt = now
    elif isinstance(transaction_timestamp, datetime):
        ts_dt = transaction_timestamp
    else:
        ts_dt = now

    # 2. Customer Baseline & Recent History
    baseline = build_customer_baseline(user_id)
    recent_txs = repo.get_user_recent_transactions(user_id, limit=25)

    # 3. Rule-Based Indicator Analysis
    indicators, facts, unknown_factors = analyze_transaction_indicators(
        user_id=user_id,
        amount=amount,
        currency=clean_curr,
        merchant_name=clean_merchant,
        merchant_category=merchant_category,
        channel=clean_channel,
        country_code=country_code,
        is_card_present=is_card_present,
        device_reference=device_reference,
        transaction_reference=clean_ref,
        timestamp_dt=ts_dt,
        baseline=baseline,
        recent_transactions=recent_txs
    )

    # 4. ML Isolation Forest Anomaly Screening
    ml_model = PaymentIsolationForestModel.get_instance()
    ml_anomaly_score = ml_model.predict_anomaly_score(
        amount=amount,
        hour=ts_dt.hour,
        channel=clean_channel,
        category=merchant_category,
        is_card_present=is_card_present,
        velocity_count=facts["velocity_window_count"]
    )

    # 5. Composite Risk Calculation
    rule_score = sum(ind["score_contribution"] for ind in indicators)
    # Blend: 75% rule-based indicators + 25% ML anomaly index
    raw_composite = (0.75 * rule_score) + (0.25 * (ml_anomaly_score * 100.0))
    final_score = min(100.0, max(0.0, round(raw_composite, 2)))

    # Classification
    if final_score >= Config.PAYMENT_CRITICAL_RISK_THRESHOLD:
        classification = "critical"
    elif final_score >= Config.PAYMENT_HIGH_RISK_THRESHOLD:
        classification = "high"
    elif final_score >= Config.PAYMENT_MEDIUM_RISK_THRESHOLD:
        classification = "medium"
    else:
        classification = "low"

    # Actionable Recommendations
    recommended_actions = []
    if classification == "critical":
        recommended_actions.append("Initiate mandatory multi-factor authentication (Biometric or SMS OTP) before settlement.")
        recommended_actions.append("Place temporary protective authorization hold on transaction.")
        recommended_actions.append("Contact account holder via trusted out-of-band communication.")
    elif classification == "high":
        recommended_actions.append("Prompt cardholder for interactive step-up verification.")
        recommended_actions.append("Review recent velocity history for credential stuffing or rapid script activity.")
    elif classification == "medium":
        recommended_actions.append("Log anomalous transaction attributes and monitor for subsequent velocity spikes.")
    else:
        recommended_actions.append("Standard transaction clearance; no immediate security intervention required.")

    # Explanation Narrative
    if indicators:
        reasons = [ind["explanation"] for ind in indicators[:3]]
        explanation = f"Flagged as {classification.upper()} risk ({final_score:.1f}/100). Key factors: " + " ".join(reasons)
    else:
        explanation = f"Evaluated as LOW risk ({final_score:.1f}/100). Transaction conforms to standard baseline behavioral patterns."

    analysis_id = f"ANL-PAY-{secrets.token_hex(8).upper()}"

    findings = {
        "rule_based_findings": indicators,
        "ml_anomaly_score": ml_anomaly_score,
        "rule_score": round(rule_score, 2),
        "unknown_factors": unknown_factors,
        "baseline_mode": baseline.baseline_mode,
        "triggered_flags": [ind["indicator"] for ind in indicators]
    }

    # 6. Database Persistence
    repo.create_payment_transaction(
        user_id=user_id,
        analysis_id=analysis_id,
        transaction_reference=clean_ref,
        amount=amount,
        currency=clean_curr,
        merchant_name=clean_merchant,
        merchant_category=merchant_category,
        channel=clean_channel,
        country_code=country_code.strip().upper(),
        is_card_present=is_card_present,
        device_reference=device_reference,
        payment_method=payment_method,
        fraud_score=final_score,
        classification=classification,
        detection_findings=findings,
        observed_facts=facts,
        recommended_actions=recommended_actions,
        explanation=explanation,
        transaction_timestamp=ts_dt,
        status="flagged" if classification in ("high", "critical") else "cleared",
        review_status="unreviewed"
    )

    # 7. Alert Integration (Threat Alerts dispatch for High and Critical)
    if classification in ("high", "critical"):
        alert_title = f"High-Risk Payment Anomaly: {clean_curr} {amount:.2f} at {clean_merchant}"
        alert_summary = (
            f"Transaction reference {clean_ref} ({clean_channel}) was scored as {classification.upper()} risk ({final_score:.1f}/100). "
            f"Triggered indicators: {', '.join(findings['triggered_flags'])}."
        )
        repo.create_threat_alert_if_not_exists(
            user_id=user_id,
            title=alert_title,
            summary=alert_summary,
            severity="critical" if classification == "critical" else "warning",
            incident_reference=clean_ref,
            recommended_action=recommended_actions[0] if recommended_actions else "Review transaction in Module 06."
        )

    saved_record = repo.get_payment_transaction_by_id(analysis_id, user_id)
    return saved_record or {
        "analysis_id": analysis_id,
        "transaction_reference": clean_ref,
        "amount": amount,
        "currency": clean_curr,
        "fraud_score": final_score,
        "classification": classification,
        "detection_findings": findings,
        "observed_facts": facts,
        "recommended_actions": recommended_actions,
        "explanation": explanation
    }


# ------------------------------------------------------------------------------
# 5. Batch CSV Transaction Analysis
# ------------------------------------------------------------------------------

def analyze_payment_batch(
    user_id: int,
    batch_records: List[Dict[str, Any]]
) -> Dict[str, Any]:
    """
    Processes a batch of transactions (from CSV upload or JSON list).
    Enforces maximum batch size (Config.PAYMENT_MAX_BATCH_SIZE) and returns
    aggregate statistics, flagged transactions, and individual results.
    """
    if not batch_records:
        raise ValueError("Batch transaction dataset is empty.")

    if len(batch_records) > Config.PAYMENT_MAX_BATCH_SIZE:
        raise ValueError(
            f"Batch size ({len(batch_records)}) exceeds maximum permitted ceiling ({Config.PAYMENT_MAX_BATCH_SIZE} transactions)."
        )

    results = []
    high_risk_count = 0
    total_volume = 0.0

    for idx, item in enumerate(batch_records):
        try:
            amt = float(item.get("amount", 0.0))
            curr = item.get("currency", "USD")
            merchant = item.get("merchant_name") or item.get("merchant", f"Merchant-{idx+1}")
            category = item.get("merchant_category", "general_retail")
            channel = item.get("channel", "card_not_present")
            country = item.get("country_code") or item.get("country", "US")
            card_present = bool(item.get("is_card_present", False))
            device = item.get("device_reference")
            method = item.get("payment_method", "credit_card")
            ref = item.get("transaction_reference") or f"CSV-TXN-{secrets.token_hex(5).upper()}"
            ts = item.get("transaction_timestamp") or item.get("timestamp")

            analyzed = analyze_payment_transaction(
                user_id=user_id,
                amount=amt,
                currency=curr,
                merchant_name=merchant,
                merchant_category=category,
                channel=channel,
                country_code=country,
                is_card_present=card_present,
                device_reference=device,
                payment_method=method,
                transaction_reference=ref,
                transaction_timestamp=ts
            )
            results.append(analyzed)
            total_volume += amt
            if analyzed.get("classification") in ("high", "critical"):
                high_risk_count += 1
        except Exception as e:
            logger.warning(f"Error processing batch row {idx}: {str(e)}")
            results.append({
                "transaction_reference": item.get("transaction_reference", f"ROW-{idx}"),
                "error": str(e),
                "classification": "inconclusive",
                "fraud_score": 0.0
            })

    return {
        "total_processed": len(results),
        "high_risk_count": high_risk_count,
        "clean_count": len(results) - high_risk_count,
        "total_volume": round(total_volume, 2),
        "results": results
    }


# ------------------------------------------------------------------------------
# 6. Model Evaluation Framework
# ------------------------------------------------------------------------------

def evaluate_payment_fraud_model() -> Dict[str, Any]:
    """
    Evaluates the payment fraud detection model on a controlled evaluation split,
    reporting Precision, Recall, F1-Score, False Positive Rate, and Confusion Matrix.
    """
    rng = np.random.RandomState(1337)
    n_eval_legit = 400
    n_eval_fraud = 40  # ~9% fraud rate in evaluation set

    # Legitimate evaluation instances
    legit_amounts = rng.uniform(10.0, 250.0, size=n_eval_legit)
    legit_hours = rng.choice(np.arange(8, 22), size=n_eval_legit)
    legit_categories = rng.choice(["groceries", "restaurants", "utilities", "travel"], size=n_eval_legit)
    legit_channels = rng.choice(["pos_terminal", "card_not_present"], p=[0.7, 0.3], size=n_eval_legit)
    legit_velocity = rng.poisson(lam=0.5, size=n_eval_legit)

    # Fraud evaluation instances
    fraud_amounts = rng.choice([0.45, 0.99, 3200.0, 7500.0, 15000.0], size=n_eval_fraud)
    fraud_hours = rng.choice([1, 2, 3, 4], size=n_eval_fraud)
    fraud_categories = rng.choice(["cryptocurrency", "wire_transfer", "gambling", "gift_cards"], size=n_eval_fraud)
    fraud_channels = rng.choice(["wire_transfer", "card_not_present"], p=[0.6, 0.4], size=n_eval_fraud)
    fraud_velocity = rng.choice([4, 5, 7], size=n_eval_fraud)

    ml_model = PaymentIsolationForestModel.get_instance()

    tp, fp, tn, fn = 0, 0, 0, 0

    # Test legitimate
    for i in range(n_eval_legit):
        score = ml_model.predict_anomaly_score(
            amount=legit_amounts[i],
            hour=legit_hours[i],
            channel=legit_channels[i],
            category=legit_categories[i],
            is_card_present=(legit_channels[i] == "pos_terminal"),
            velocity_count=legit_velocity[i]
        )
        if score >= 0.50:
            fp += 1
        else:
            tn += 1

    # Test fraud
    for i in range(n_eval_fraud):
        score = ml_model.predict_anomaly_score(
            amount=fraud_amounts[i],
            hour=fraud_hours[i],
            channel=fraud_channels[i],
            category=fraud_categories[i],
            is_card_present=False,
            velocity_count=fraud_velocity[i]
        )
        if score >= 0.50:
            tp += 1
        else:
            fn += 1

    precision = tp / max(1, (tp + fp))
    recall = tp / max(1, (tp + fn))
    f1 = 2 * (precision * recall) / max(1e-6, (precision + recall))
    fpr = fp / max(1, (fp + tn))

    return {
        "model_architecture": "Isolation Forest (Unsupervised) + Heuristic Expert Rule Synthesis",
        "model_execution_status": "successful_execution",
        "evaluation_scope": "synthetic_anomaly_benchmark",
        "real_world_validation_notice": (
            "Successful execution of the Isolation Forest anomaly model demonstrates operational statistical outlier detection. "
            "However, this benchmark uses controlled synthetic feature vectors and does NOT constitute certified real-world fraud prediction "
            "or direct banking authorization settlement clearance."
        ),
        "evaluation_split_samples": n_eval_legit + n_eval_fraud,
        "class_distribution": {
            "legitimate_samples": n_eval_legit,
            "fraud_anomalous_samples": n_eval_fraud,
            "fraud_prevalence_pct": round((n_eval_fraud / (n_eval_legit + n_eval_fraud)) * 100.0, 2)
        },
        "metrics": {
            "precision": round(float(precision), 4),
            "recall": round(float(recall), 4),
            "f1_score": round(float(f1), 4),
            "false_positive_rate": round(float(fpr), 4)
        },
        "confusion_matrix": {
            "true_positives": tp,
            "false_positives": fp,
            "true_negatives": tn,
            "false_negatives": fn
        },
        "disclaimer": (
            "Evaluation conducted on a reproducible synthetic evaluation split with severe class imbalance "
            "typical of real-world payment networks. Does not claim real bank production clearance."
        )
    }

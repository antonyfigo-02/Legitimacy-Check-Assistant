"""
IDGuard Payment Fraud & Transaction Velocity API Blueprint (Module 06).
Provides authenticated RESTful endpoints for manual transaction entry,
CSV batch ingestion, historical dossier auditing, review workflows, and reports.
"""
import csv
import io
import logging
from flask import Blueprint, request, jsonify, g, make_response

from ..services.payment_fraud_detector import (
    analyze_payment_transaction,
    analyze_payment_batch,
    build_customer_baseline,
    evaluate_payment_fraud_model
)
from ..services import payment_repository as repo
from ..services.auth_service import record_audit_log
from ..utils.security import login_required, csrf_protect, get_client_ip
from ..config import Config

logger = logging.getLogger(__name__)

payments_bp = Blueprint("payments", __name__, url_prefix="/v1/payments")


# ------------------------------------------------------------------------------
# 1. Single Transaction Analysis
# ------------------------------------------------------------------------------

@payments_bp.route("/analyze", methods=["POST"])
@login_required
@csrf_protect
def analyze_single_transaction():
    """
    Submits a single transaction for real-time explainable fraud analysis.
    Evaluates 10 indicators, ML anomaly score, and customer baseline.
    """
    user_id = g.current_user["id"]
    data = request.get_json(silent=True) or {}

    try:
        amount_raw = data.get("amount")
        if amount_raw is None:
            return jsonify({
                "status": "error",
                "error": "Validation Error",
                "message": "Transaction amount is required."
            }), 400

        try:
            amount = float(amount_raw)
        except (ValueError, TypeError):
            return jsonify({
                "status": "error",
                "error": "Validation Error",
                "message": "Amount must be a valid numeric figure."
            }), 400

        currency = str(data.get("currency", "USD")).strip().upper()
        merchant_name = str(data.get("merchant_name") or data.get("merchant") or "").strip()
        merchant_category = str(data.get("merchant_category", "general_retail")).strip()
        channel = str(data.get("channel", "card_not_present")).strip()
        country_code = str(data.get("country_code") or data.get("country") or "US").strip().upper()
        is_card_present = bool(data.get("is_card_present", False))
        device_reference = data.get("device_reference")
        payment_method = str(data.get("payment_method", "credit_card")).strip()
        transaction_reference = data.get("transaction_reference")
        transaction_timestamp = data.get("transaction_timestamp") or data.get("timestamp")

        result = analyze_payment_transaction(
            user_id=user_id,
            amount=amount,
            currency=currency,
            merchant_name=merchant_name,
            merchant_category=merchant_category,
            channel=channel,
            country_code=country_code,
            is_card_present=is_card_present,
            device_reference=device_reference,
            payment_method=payment_method,
            transaction_reference=transaction_reference,
            transaction_timestamp=transaction_timestamp
        )

        record_audit_log(
            user_id,
            "PAYMENT_TRANSACTION_ANALYZED",
            "payment_transaction",
            resource_id=result.get("id"),
            ip_address=get_client_ip(request),
            details={
                "analysis_id": result.get("analysis_id"),
                "reference": result.get("transaction_reference"),
                "fraud_score": result.get("fraud_score"),
                "classification": result.get("classification")
            }
        )

        return jsonify({
            "status": "success",
            "message": f"Transaction evaluated: {result['classification'].upper()} risk ({result['fraud_score']:.1f}/100).",
            "data": result
        }), 201

    except ValueError as e:
        return jsonify({
            "status": "error",
            "error": "Validation Error",
            "message": str(e)
        }), 400
    except Exception as e:
        logger.error(f"Error analyzing payment transaction: {str(e)}", exc_info=True)
        return jsonify({
            "status": "error",
            "error": "Server Error",
            "message": "Payment fraud analysis encountered an unexpected processing error."
        }), 500


# ------------------------------------------------------------------------------
# 2. Batch Analysis (JSON List or CSV Upload)
# ------------------------------------------------------------------------------

@payments_bp.route("/analyze-batch", methods=["POST"])
@login_required
@csrf_protect
def analyze_batch():
    """
    Submits a batch of transactions via JSON array or multipart CSV file.
    Validates CSV schema, parses rows, and returns aggregated batch screening results.
    """
    user_id = g.current_user["id"]
    batch_records: List[Dict[str, Any]] = []

    # Handle multipart CSV upload
    if "file" in request.files or "csv_file" in request.files:
        upload_file = request.files.get("file") or request.files.get("csv_file")
        if not upload_file or upload_file.filename == "":
            return jsonify({
                "status": "error",
                "error": "Validation Error",
                "message": "No CSV file provided."
            }), 400

        try:
            content = upload_file.read().decode("utf-8-sig")
            if not content.strip():
                return jsonify({
                    "status": "error",
                    "error": "Validation Error",
                    "message": "Uploaded CSV file is empty."
                }), 400

            reader = csv.DictReader(io.StringIO(content))
            headers = [h.strip().lower() for h in (reader.fieldnames or [])]

            # Require essential headers
            if "amount" not in headers:
                return jsonify({
                    "status": "error",
                    "error": "CSV Schema Error",
                    "message": "CSV header is missing the required 'amount' column."
                }), 400

            for row in reader:
                # Clean keys
                clean_row = {k.strip().lower(): v.strip() for k, v in row.items() if k}
                batch_records.append(clean_row)

        except UnicodeDecodeError:
            return jsonify({
                "status": "error",
                "error": "File Error",
                "message": "Invalid text encoding. Please upload UTF-8 encoded CSV."
            }), 400
        except Exception as e:
            return jsonify({
                "status": "error",
                "error": "CSV Parsing Error",
                "message": f"Malformed CSV structure: {str(e)}"
            }), 400

    else:
        # Handle JSON array
        json_data = request.get_json(silent=True) or {}
        batch_records = json_data.get("transactions", [])
        if not isinstance(batch_records, list):
            return jsonify({
                "status": "error",
                "error": "Validation Error",
                "message": "JSON body must contain a 'transactions' array."
            }), 400

    try:
        batch_summary = analyze_payment_batch(user_id=user_id, batch_records=batch_records)

        record_audit_log(
            user_id,
            "PAYMENT_BATCH_ANALYZED",
            "payment_batch",
            ip_address=get_client_ip(request),
            details={
                "total_processed": batch_summary["total_processed"],
                "high_risk_count": batch_summary["high_risk_count"]
            }
        )

        return jsonify({
            "status": "success",
            "message": f"Batch completed: {batch_summary['total_processed']} transactions processed ({batch_summary['high_risk_count']} high-risk flagged).",
            "data": batch_summary
        }), 200

    except ValueError as e:
        return jsonify({
            "status": "error",
            "error": "Validation Error",
            "message": str(e)
        }), 400
    except Exception as e:
        logger.error(f"Error in batch payment analysis: {str(e)}", exc_info=True)
        return jsonify({
            "status": "error",
            "error": "Server Error",
            "message": "Failed to process transaction batch."
        }), 500


# ------------------------------------------------------------------------------
# 3. Transaction History & Granular Dossier Retrieval
# ------------------------------------------------------------------------------

@payments_bp.route("/history", methods=["GET"])
@login_required
def get_transaction_history():
    """
    Retrieves chronological transaction history with optional filters (classification, channel, review_status).
    Also includes aggregate portfolio summary.
    """
    user_id = g.current_user["id"]
    classification = request.args.get("classification")
    channel = request.args.get("channel")
    review_status = request.args.get("review_status")
    limit = request.args.get("limit", 50, type=int)
    offset = request.args.get("offset", 0, type=int)

    transactions = repo.list_user_payment_transactions(
        user_id=user_id,
        classification=classification,
        channel=channel,
        review_status=review_status,
        limit=limit,
        offset=offset
    )
    summary = repo.get_user_transaction_summary(user_id)

    return jsonify({
        "status": "success",
        "data": {
            "summary": summary,
            "transactions": transactions,
            "count": len(transactions)
        }
    }), 200


@payments_bp.route("/<target_id>", methods=["GET"])
@login_required
def get_transaction_details(target_id: str):
    """Retrieves full details for a single transaction dossier."""
    user_id = g.current_user["id"]
    record = repo.get_payment_transaction_by_id(target_id, user_id)

    if not record:
        return jsonify({
            "status": "error",
            "error": "Not Found",
            "message": "Payment transaction dossier not found or access denied."
        }), 404

    return jsonify({
        "status": "success",
        "data": record
    }), 200


# ------------------------------------------------------------------------------
# 4. Review Workflow & Soft Deletion
# ------------------------------------------------------------------------------

@payments_bp.route("/<target_id>/review", methods=["PATCH"])
@login_required
@csrf_protect
def update_review_status(target_id: str):
    """
    Updates the review status ('flagged', 'cleared', 'escalated', 'unreviewed') on a transaction.
    """
    user_id = g.current_user["id"]
    data = request.get_json(silent=True) or {}
    new_status = data.get("review_status", "").strip().lower()
    notes = data.get("reviewer_notes") or data.get("notes")

    valid_statuses = {"flagged", "cleared", "escalated", "unreviewed"}
    if new_status not in valid_statuses:
        return jsonify({
            "status": "error",
            "error": "Validation Error",
            "message": f"Invalid review status. Must be one of {valid_statuses}."
        }), 400

    success = repo.update_transaction_review_status(
        analysis_id_or_pk=target_id,
        user_id=user_id,
        review_status=new_status,
        reviewer_notes=notes
    )

    if not success:
        return jsonify({
            "status": "error",
            "error": "Not Found",
            "message": "Transaction not found or access denied."
        }), 404

    record_audit_log(
        user_id,
        "PAYMENT_TRANSACTION_REVIEWED",
        "payment_transaction",
        ip_address=get_client_ip(request),
        details={"target_id": target_id, "review_status": new_status, "notes": notes}
    )

    updated_record = repo.get_payment_transaction_by_id(target_id, user_id)
    return jsonify({
        "status": "success",
        "message": f"Transaction marked as '{new_status}'.",
        "data": updated_record
    }), 200


@payments_bp.route("/<target_id>", methods=["DELETE"])
@login_required
@csrf_protect
def delete_transaction(target_id: str):
    """
    Soft deletes a payment transaction record (Right to Erasure).
    """
    user_id = g.current_user["id"]
    success = repo.soft_delete_payment_transaction(target_id, user_id)

    if not success:
        return jsonify({
            "status": "error",
            "error": "Not Found",
            "message": "Transaction not found or access denied."
        }), 404

    record_audit_log(
        user_id,
        "PAYMENT_TRANSACTION_DELETED",
        "payment_transaction",
        ip_address=get_client_ip(request),
        details={"target_id": target_id, "right_to_erasure": True}
    )

    return jsonify({
        "status": "success",
        "message": "Payment transaction record successfully removed."
    }), 200


# ------------------------------------------------------------------------------
# 5. Customer Baseline & Model Diagnostics
# ------------------------------------------------------------------------------

@payments_bp.route("/baseline", methods=["GET"])
@login_required
def get_customer_baseline():
    """Returns the statistical baseline and behavioral habits profile for the user."""
    user_id = g.current_user["id"]
    baseline = build_customer_baseline(user_id)
    return jsonify({
        "status": "success",
        "data": baseline.to_dict()
    }), 200


@payments_bp.route("/evaluation", methods=["GET"])
@login_required
def get_model_evaluation():
    """
    Returns reproducible evaluation metrics (Precision, Recall, F1, FPR, Confusion Matrix)
    for the Isolation Forest fraud detection engine.
    """
    eval_report = evaluate_payment_fraud_model()
    return jsonify({
        "status": "success",
        "data": eval_report
    }), 200


# ------------------------------------------------------------------------------
# 6. Exportable Reports
# ------------------------------------------------------------------------------

@payments_bp.route("/export", methods=["GET"])
@login_required
def export_transactions():
    """
    Exports the user's analyzed transactions as a downloadable CSV or JSON file.
    """
    user_id = g.current_user["id"]
    export_format = request.args.get("format", "csv").strip().lower()
    transactions = repo.list_user_payment_transactions(user_id=user_id, limit=200)

    if export_format == "json":
        response = make_response(jsonify(transactions))
        response.headers["Content-Disposition"] = f"attachment; filename=IDGuard_Transactions_{user_id}.json"
        response.headers["Content-Type"] = "application/json"
        return response

    # Default CSV
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow([
        "Analysis ID", "Transaction Ref", "Amount", "Currency",
        "Merchant", "Category", "Channel", "Country",
        "Risk Score", "Classification", "Review Status", "Timestamp"
    ])

    for tx in transactions:
        writer.writerow([
            tx.get("analysis_id", ""),
            tx.get("transaction_reference", ""),
            tx.get("amount", 0.0),
            tx.get("currency", "USD"),
            tx.get("merchant_name", ""),
            tx.get("merchant_category", ""),
            tx.get("channel", ""),
            tx.get("country_code", "US"),
            tx.get("fraud_score", 0.0),
            tx.get("classification", "low"),
            tx.get("review_status", "unreviewed"),
            tx.get("transaction_timestamp", "")
        ])

    csv_data = output.getvalue()
    response = make_response(csv_data)
    response.headers["Content-Disposition"] = f"attachment; filename=IDGuard_Transactions_{user_id}.csv"
    response.headers["Content-Type"] = "text/csv; charset=utf-8"
    return response


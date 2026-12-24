"""
Unit and Integration Tests for IDGuard Deepfake Technical Accuracy Audit (Milestone 08.1).
Formally verifies:
1. Model provenance, commit hashes, and removal of unsupported training dataset claims.
2. Analytical separation of model output, forensic heuristics, composite suspicion index, and provisional review classification.
3. Explicit "Frame-Sampled Video Screening" labeling and documented technical limitations.
4. Threshold labeling as "provisional screening thresholds" without unevidenced FAR claims.
5. Forensic heuristics designated as empirical observations with explicit limitations.
6. Reproducible evaluation framework executing precision, recall, F1, FPR, FNR, confusion matrix, and compression/resolution stress-tests.
7. Report terminology using "Forensic Report with SHA-256 Integrity Checksum" without digital signature claims.
"""
import os
import io
import pytest

from app.services.deepfake_service import check_deepfake_model_status
from app.services.deepfake_evaluation import (
    generate_benchmark_test_dataset,
    compute_binary_metrics,
    evaluate_dataset,
    run_full_deepfake_audit_evaluation
)
from test_deepfake import register_and_login, create_synthetic_image_bytes, create_synthetic_video_bytes


def test_audit_model_provenance_and_no_unsupported_dataset_claims(client):
    """Verifies that model status reports exact commit provenance and omits unsupported FaceForensics++ training claims."""
    res = client.get("/api/v1/deepfake/model-status")
    assert res.status_code == 200
    data = res.get_json()["data"]

    model = data["model"]
    assert "onnx-community" in model["provenance"]
    assert "prithivMLmods" in model["provenance"]
    assert model["sha256_match"] is True
    assert model["license"] == "Apache-2.0"
    assert model["input_resolution"] == "224x224"
    assert model["labels"] == {"0": "Realism", "1": "Deepfake"}

    # Must NOT claim FaceForensics++ as training data
    thresholds = data["thresholds"]
    assert thresholds["status"] == "provisional_screening_thresholds"
    assert "unsupported claims of FaceForensics++/Celeb-DF training removed" in thresholds["calibration_dataset"]


def test_audit_image_detection_four_level_separation(client):
    """Verifies that image analysis separates model output, heuristics, composite index, and provisional classification."""
    email = "audit_levels_user@idguard.local"
    csrf = register_and_login(client, email)

    img_bytes = create_synthetic_image_bytes()
    res = client.post(
        "/api/v1/deepfake/analyze",
        data={"media_file": (io.BytesIO(img_bytes), "audit_sample.jpg")},
        content_type="multipart/form-data",
        headers={"X-CSRF-Token": csrf}
    )
    assert res.status_code == 201
    data = res.get_json()["data"]
    findings = data["findings"]

    # Level 1: Model Output (Image Classifier with uncalibrated note)
    assert "model_output" in findings
    m_out = findings["model_output"]
    assert "raw_logits" in m_out
    assert "uncalibrated_note" in m_out
    assert "NOT mathematically calibrated posterior" in m_out["uncalibrated_note"]

    # Level 2: Forensic Heuristic Findings (with documented limitations)
    assert "forensic_heuristic_findings" in findings
    heuristics = findings["forensic_heuristic_findings"]
    assert "observation_limitation" in heuristics["spectral_frequency"]
    assert "observation_limitation" in heuristics["compression_ela"]
    assert "observation_limitation" in heuristics["boundary_consistency"]
    assert "observation_limitation" in heuristics["metadata_audit"]

    # Level 3: Composite Suspicion Index
    assert "composite_suspicion_index" in findings
    c_index = findings["composite_suspicion_index"]
    assert "weighting_formula" in c_index
    assert c_index["status"] == "provisional_screening_index"

    # Level 4: Provisional Review Classification
    assert "provisional_classification" in findings
    p_class = findings["provisional_classification"]
    assert p_class["status"] == "provisional_screening_thresholds"


def test_audit_frame_sampled_video_screening_label_and_limitations(client):
    """Verifies that video analysis is labeled 'Frame-Sampled Video Screening' with explicit technical limitations."""
    email = "audit_video_user@idguard.local"
    csrf = register_and_login(client, email)

    video_bytes = create_synthetic_video_bytes(num_frames=8, fps=10.0)
    res = client.post(
        "/api/v1/deepfake/analyze",
        data={"media_file": (io.BytesIO(video_bytes), "audit_clip.mp4")},
        content_type="multipart/form-data",
        headers={"X-CSRF-Token": csrf}
    )
    assert res.status_code == 201
    data = res.get_json()["data"]

    assert data["screening_method"] == "frame_sampled_video_screening"
    assert data["screening_label"] == "Frame-Sampled Video Screening"
    assert "video_screening_limitations" in data
    assert any("no 3D convolutions" in lim for lim in data["video_screening_limitations"])
    assert any("blinking cadence" in lim for lim in data["video_screening_limitations"])


def test_audit_evaluation_framework_metrics_and_splitting():
    """Verifies that the reproducible evaluation framework separates tuning and evaluation and computes standard metrics."""
    dataset = generate_benchmark_test_dataset(num_samples_per_class=6)
    tuning_set = [s for s in dataset if not s.is_evaluation_split]
    eval_set = [s for s in dataset if s.is_evaluation_split]

    assert len(tuning_set) > 0
    assert len(eval_set) > 0
    assert len(tuning_set) + len(eval_set) == len(dataset)

    # Compute binary metrics on dummy predictions
    metrics = compute_binary_metrics([1, 1, 0, 0], [1, 0, 0, 1])
    assert metrics["true_positives"] == 1
    assert metrics["false_negatives"] == 1
    assert metrics["true_negatives"] == 1
    assert metrics["false_positives"] == 1
    assert metrics["accuracy"] == 0.5
    assert metrics["precision"] == 0.5
    assert metrics["recall"] == 0.5
    assert metrics["f1_score"] == 0.5
    assert metrics["false_positive_rate"] == 0.5
    assert metrics["false_negative_rate"] == 0.5
    assert metrics["confusion_matrix"] == [[1, 1], [1, 1]]


def test_audit_evaluation_endpoint(client):
    """Verifies authenticated access to the reproducible evaluation audit endpoint."""
    email = "eval_endpoint_user@idguard.local"
    register_and_login(client, email)

    res = client.get("/api/v1/deepfake/evaluation")
    assert res.status_code == 200
    json_data = res.get_json()
    assert json_data["status"] == "success"
    data = json_data["data"]

    assert "dataset_metadata" in data
    assert "provisional_threshold_evaluation" in data
    assert "robustness_compression_variations" in data
    assert "robustness_resolution_variations" in data


def test_audit_evidence_report_terminology(client):
    """Verifies that downloaded report uses 'Forensic Report with SHA-256 Integrity Checksum' and disclaims digital signatures."""
    email = "audit_report_user@idguard.local"
    csrf = register_and_login(client, email)

    img_bytes = create_synthetic_image_bytes()
    res = client.post(
        "/api/v1/deepfake/analyze",
        data={"media_file": (io.BytesIO(img_bytes), "sample_report.jpg")},
        content_type="multipart/form-data",
        headers={"X-CSRF-Token": csrf}
    )
    assert res.status_code == 201
    analysis_id = res.get_json()["data"]["analysis_id"]

    rep_res = client.get(f"/api/v1/deepfake/{analysis_id}/report")
    assert rep_res.status_code == 200
    content = rep_res.get_data(as_text=True)

    assert "IDGUARD FORENSIC REPORT WITH SHA-256 INTEGRITY CHECKSUM" in content
    assert "This is NOT an asymmetric digital signature" in content
    assert "Provisional Screening Thresholds" in content
    assert "ANALYTICAL DECOUPLING & FORENSIC OBSERVATIONS" in content
    assert "MODEL OUTPUT (ViT Softmax Confidence — Uncalibrated Score)" in content

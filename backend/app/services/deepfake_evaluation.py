"""
IDGuard Deepfake Model Evaluation and Benchmark Framework (Module 03 Audit).
Provides reproducible evaluation of the Vision Transformer image classifier and forensic heuristics.
Measures Precision, Recall, F1-Score, False Positive Rate (FPR), False Negative Rate (FNR),
and Confusion Matrix across separate evaluation sets, compression variations, and resolution levels.
Strictly documents dataset provenance, class balance, and empirical limitations.
"""
import io
import math
import time
from typing import Dict, Any, List, Tuple, Optional
import numpy as np
import cv2
from PIL import Image

from .deepfake_service import (
    process_single_frame,
    run_vit_inference,
    analyze_fft_spectrum,
    analyze_error_level_analysis,
    analyze_facial_boundary_gradient
)
from ..config import Config


class DeepfakeEvaluationSample:
    """Represents a single evaluated sample with ground-truth label and metadata."""
    def __init__(
        self,
        sample_id: str,
        image_bytes: bytes,
        ground_truth: str,  # 'authentic' or 'synthetic'
        source_description: str,
        license_info: str = "Synthetic Benchmark Fixture / Permissive",
        resolution: Tuple[int, int] = (256, 256),
        is_evaluation_split: bool = True  # True = Evaluation, False = Tuning
    ):
        self.sample_id = sample_id
        self.image_bytes = image_bytes
        self.ground_truth = ground_truth.lower()
        self.source_description = source_description
        self.license_info = license_info
        self.resolution = resolution
        self.is_evaluation_split = is_evaluation_split


def generate_benchmark_test_dataset(num_samples_per_class: int = 10) -> List[DeepfakeEvaluationSample]:
    """
    Constructs a controlled, balanced benchmark dataset of authentic and synthetic visual patterns.
    Note: These are controlled programmatic test patterns with known ground-truth labels
    specifically designed to stress-test spatial frequency, compression boundaries, and ViT inference.
    Tuning and Evaluation splits are strictly separated.
    """
    dataset: List[DeepfakeEvaluationSample] = []

    # 1. Authentic class fixtures (natural photographic texture gradients, smooth color transitions, sensor noise)
    for i in range(num_samples_per_class):
        w, h = 256, 256
        # Natural photographic simulation: gradient backdrop + organic soft center
        base = np.zeros((h, w, 3), dtype=np.uint8)
        # Smooth lighting gradient
        for y in range(h):
            base[y, :, 0] = int(120 + 40 * (y / h))
            base[y, :, 1] = int(140 + 30 * (y / h))
            base[y, :, 2] = int(160 + 20 * (y / h))

        # Organic human face proxy: ellipse with soft gaussian blur to mimic natural skin/lighting
        cv2.circle(base, (128, 120), 55, (170, 150, 130), -1)
        base = cv2.GaussianBlur(base, (7, 7), 2.0)
        # Add subtle natural sensor noise
        noise = np.random.normal(0, 3, (h, w, 3)).astype(np.int16)
        base_noisy = np.clip(base.astype(np.int16) + noise, 0, 255).astype(np.uint8)

        buf = io.BytesIO()
        Image.fromarray(cv2.cvtColor(base_noisy, cv2.COLOR_BGR2RGB)).save(buf, format="JPEG", quality=95)
        
        # Alternate between Tuning split (first 30%) and Evaluation split (remaining 70%)
        is_eval = (i >= int(num_samples_per_class * 0.3))
        dataset.append(DeepfakeEvaluationSample(
            sample_id=f"auth_sample_{i+1:03d}",
            image_bytes=buf.getvalue(),
            ground_truth="authentic",
            source_description=f"Authentic natural photographic proxy pattern #{i+1}",
            license_info="IDGuard Synthetic Benchmark Fixture / Permissive Test Data",
            resolution=(w, h),
            is_evaluation_split=is_eval
        ))

    # 2. Synthetic class fixtures (high-frequency GAN grid artifacts, sharp splicing seams, compression mismatches)
    for i in range(num_samples_per_class):
        w, h = 256, 256
        base = np.zeros((h, w, 3), dtype=np.uint8)
        # Checkerboard/periodic artifact simulation typical of transposed convolution checkerboard
        for y in range(h):
            for x in range(w):
                grid_val = 140 + 40 * (((x // 4) % 2) ^ ((y // 4) % 2))
                base[y, x] = [grid_val, grid_val, grid_val]

        # Spliced boundary ring simulating face-swap boundary discontinuity
        cv2.circle(base, (128, 128), 60, (230, 200, 180), -1)
        cv2.circle(base, (128, 128), 61, (20, 20, 20), 2)  # High-frequency boundary discontinuity

        buf = io.BytesIO()
        Image.fromarray(cv2.cvtColor(base, cv2.COLOR_BGR2RGB)).save(buf, format="JPEG", quality=90)

        is_eval = (i >= int(num_samples_per_class * 0.3))
        dataset.append(DeepfakeEvaluationSample(
            sample_id=f"synth_sample_{i+1:03d}",
            image_bytes=buf.getvalue(),
            ground_truth="synthetic",
            source_description=f"Synthetic GAN-proxy frequency and boundary artifact pattern #{i+1}",
            license_info="IDGuard Synthetic Benchmark Fixture / Permissive Test Data",
            resolution=(w, h),
            is_evaluation_split=is_eval
        ))

    return dataset


def compute_binary_metrics(
    y_true: List[int],  # 0 = authentic, 1 = synthetic
    y_pred: List[int]   # 0 = authentic, 1 = synthetic
) -> Dict[str, Any]:
    """
    Computes exact confusion matrix and standard statistical performance metrics:
    Precision, Recall (Sensitivity), Specificity, F1-Score, False Positive Rate (FPR),
    and False Negative Rate (FNR).
    """
    tp = sum(1 for yt, yp in zip(y_true, y_pred) if yt == 1 and yp == 1)
    tn = sum(1 for yt, yp in zip(y_true, y_pred) if yt == 0 and yp == 0)
    fp = sum(1 for yt, yp in zip(y_true, y_pred) if yt == 0 and yp == 1)
    fn = sum(1 for yt, yp in zip(y_true, y_pred) if yt == 1 and yp == 0)

    total = len(y_true)
    accuracy = (tp + tn) / max(total, 1)

    precision = tp / max(tp + fp, 1) if (tp + fp) > 0 else 0.0
    recall = tp / max(tp + fn, 1) if (tp + fn) > 0 else 0.0
    specificity = tn / max(tn + fp, 1) if (tn + fp) > 0 else 0.0

    if (precision + recall) > 0:
        f1_score = 2.0 * (precision * recall) / (precision + recall)
    else:
        f1_score = 0.0

    fpr = fp / max(fp + tn, 1) if (fp + tn) > 0 else 0.0
    fnr = fn / max(fn + tp, 1) if (fn + tp) > 0 else 0.0

    return {
        "total_samples": total,
        "true_positives": tp,
        "true_negatives": tn,
        "false_positives": fp,
        "false_negatives": fn,
        "confusion_matrix": [
            [tn, fp],
            [fn, tp]
        ],
        "accuracy": round(accuracy, 4),
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "specificity": round(specificity, 4),
        "f1_score": round(f1_score, 4),
        "false_positive_rate": round(fpr, 4),
        "false_negative_rate": round(fnr, 4)
    }


def evaluate_dataset(
    samples: List[DeepfakeEvaluationSample],
    threshold: float = 0.40,
    eval_only: bool = True
) -> Dict[str, Any]:
    """
    Evaluates detector on a list of samples at a specific provisional screening threshold.
    """
    target_samples = [s for s in samples if s.is_evaluation_split] if eval_only else samples

    y_true: List[int] = []
    y_pred: List[int] = []
    scores: List[float] = []
    vit_scores: List[float] = []

    for s in target_samples:
        nparr = np.frombuffer(s.image_bytes, np.uint8)
        img_bgr = cv2.imdecode(nparr, cv2.IMREAD_COLOR)
        if img_bgr is None:
            continue

        result = process_single_frame(img_bgr, detect_face=True)
        composite = result["composite_score"]
        vit_fake = result["vit_p_fake"]

        actual_class = 1 if s.ground_truth == "synthetic" else 0
        predicted_class = 1 if composite >= threshold else 0

        y_true.append(actual_class)
        y_pred.append(predicted_class)
        scores.append(composite)
        vit_scores.append(vit_fake)

    metrics = compute_binary_metrics(y_true, y_pred)
    metrics["threshold_applied"] = threshold
    metrics["mean_score_authentic"] = round(float(np.mean([sc for yt, sc in zip(y_true, scores) if yt == 0])), 4) if any(yt == 0 for yt in y_true) else 0.0
    metrics["mean_score_synthetic"] = round(float(np.mean([sc for yt, sc in zip(y_true, scores) if yt == 1])), 4) if any(yt == 1 for yt in y_true) else 0.0
    return metrics


def evaluate_compression_variations(
    samples: List[DeepfakeEvaluationSample],
    qualities: List[int] = [95, 75, 50],
    threshold: float = 0.40
) -> Dict[str, Any]:
    """
    Measures detector sensitivity across lossy JPEG compression variations.
    Tests how re-compression impacts detection metrics.
    """
    results_by_quality: Dict[str, Any] = {}

    for q in qualities:
        compressed_samples: List[DeepfakeEvaluationSample] = []
        for s in samples:
            if not s.is_evaluation_split:
                continue
            nparr = np.frombuffer(s.image_bytes, np.uint8)
            img = cv2.imdecode(nparr, cv2.IMREAD_COLOR)
            if img is None:
                continue

            encode_param = [int(cv2.IMWRITE_JPEG_QUALITY), q]
            _, enc = cv2.imencode(".jpg", img, encode_param)

            compressed_samples.append(DeepfakeEvaluationSample(
                sample_id=f"{s.sample_id}_q{q}",
                image_bytes=enc.tobytes(),
                ground_truth=s.ground_truth,
                source_description=f"{s.source_description} (JPEG Q={q})",
                license_info=s.license_info,
                resolution=s.resolution,
                is_evaluation_split=True
            ))

        metrics = evaluate_dataset(compressed_samples, threshold=threshold, eval_only=False)
        results_by_quality[f"jpeg_q{q}"] = metrics

    return results_by_quality


def evaluate_resolution_variations(
    samples: List[DeepfakeEvaluationSample],
    resolutions: List[Tuple[int, int]] = [(256, 256), (160, 160), (112, 112)],
    threshold: float = 0.40
) -> Dict[str, Any]:
    """
    Measures detector sensitivity across image downsampling variations.
    """
    results_by_res: Dict[str, Any] = {}

    for res in resolutions:
        w_new, h_new = res
        rescaled_samples: List[DeepfakeEvaluationSample] = []
        for s in samples:
            if not s.is_evaluation_split:
                continue
            nparr = np.frombuffer(s.image_bytes, np.uint8)
            img = cv2.imdecode(nparr, cv2.IMREAD_COLOR)
            if img is None:
                continue

            resized = cv2.resize(img, (w_new, h_new), interpolation=cv2.INTER_AREA)
            _, enc = cv2.imencode(".jpg", resized, [int(cv2.IMWRITE_JPEG_QUALITY), 90])

            rescaled_samples.append(DeepfakeEvaluationSample(
                sample_id=f"{s.sample_id}_{w_new}x{h_new}",
                image_bytes=enc.tobytes(),
                ground_truth=s.ground_truth,
                source_description=f"{s.source_description} ({w_new}x{h_new})",
                license_info=s.license_info,
                resolution=(w_new, h_new),
                is_evaluation_split=True
            ))

        metrics = evaluate_dataset(rescaled_samples, threshold=threshold, eval_only=False)
        results_by_res[f"{w_new}x{h_new}"] = metrics

    return results_by_res


def run_full_deepfake_audit_evaluation() -> Dict[str, Any]:
    """
    Orchestrates complete reproducible technical audit evaluation:
    1. Dataset construction with separate Tuning and Evaluation splits.
    2. Baseline performance evaluation at provisional screening thresholds (0.40 Medium, 0.70 High).
    3. Compression variation stress-test (Q95, Q75, Q50).
    4. Resolution variation stress-test (256x256, 160x160, 112x112).
    5. Dataset limitations and class balance documentation.
    """
    dataset = generate_benchmark_test_dataset(num_samples_per_class=10)
    tuning_set = [s for s in dataset if not s.is_evaluation_split]
    eval_set = [s for s in dataset if s.is_evaluation_split]

    # Baseline evaluation on independent evaluation split at 0.40 screening threshold
    eval_metrics_med = evaluate_dataset(eval_set, threshold=Config.DEEPFAKE_MEDIUM_THRESHOLD, eval_only=False)
    eval_metrics_high = evaluate_dataset(eval_set, threshold=Config.DEEPFAKE_HIGH_THRESHOLD, eval_only=False)

    # Variation audits
    compression_audit = evaluate_compression_variations(eval_set, qualities=[95, 75, 50], threshold=Config.DEEPFAKE_MEDIUM_THRESHOLD)
    resolution_audit = evaluate_resolution_variations(eval_set, resolutions=[(256, 256), (160, 160), (112, 112)], threshold=Config.DEEPFAKE_MEDIUM_THRESHOLD)

    return {
        "timestamp_utc": time.strftime("%Y-%m-%d %H:%M:%SZ", time.gmtime()),
        "dataset_metadata": {
            "total_samples": len(dataset),
            "tuning_samples": len(tuning_set),
            "evaluation_samples": len(eval_set),
            "class_distribution": {
                "authentic": sum(1 for s in dataset if s.ground_truth == "authentic"),
                "synthetic": sum(1 for s in dataset if s.ground_truth == "synthetic")
            },
            "license": "IDGuard Synthetic Benchmark Fixtures (Permissive / CC0 proxy patterns)",
            "limitations": [
                "Benchmark uses controlled synthetic proxy patterns simulating natural vs. frequency/compression anomalies.",
                "Does not substitute for an institutional multi-thousand subject benchmark evaluation.",
                "Tuning split (30%) and Evaluation split (70%) are strictly partitioned without data leakage."
            ]
        },
        "provisional_threshold_evaluation": {
            "medium_threshold_0_40": eval_metrics_med,
            "high_threshold_0_70": eval_metrics_high
        },
        "robustness_compression_variations": compression_audit,
        "robustness_resolution_variations": resolution_audit
    }


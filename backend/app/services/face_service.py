"""
IDGuard Module 02: Biometric Face Verification Engine
Provides 1:1 facial comparison between an identity document portrait and an authenticated user's selfie.
Utilizes OpenCV YuNet (Face Detection & 5-point Alignment) and SFace (128-d Feature Embedding).
Strictly adheres to informed consent, ephemeral processing, metric decoupling, and ethical boundaries.
"""
import hashlib
import logging
import os
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Any, Tuple, Optional, List

import cv2
import numpy as np

logger = logging.getLogger("idguard.face")

# -----------------------------------------------------------------------------
# MODEL PROVENANCE & CALIBRATION SPECIFICATIONS
# -----------------------------------------------------------------------------
# YuNet Face Detector (OpenCV Zoo)
# Architecture: YuNet CNN with 5-point facial landmarks
# License: MIT / Apache 2.0 (commercial and academic permitted)
YUNET_FILENAME = "face_detection_yunet_2023mar.onnx"
YUNET_EXPECTED_SHA256 = "8f2383e4dd3cfbb4553ea8718107fc0423210dc964f9f4280604804ed2552fa4"
YUNET_VERSION = "2023mar"

# SFace Face Recognizer (OpenCV Zoo)
# Architecture: SphereFace-based 128-dimensional embedding model
# License: Apache 2.0 (commercial and academic permitted)
SFACE_FILENAME = "face_recognition_sface_2021dec.onnx"
SFACE_EXPECTED_SHA256 = "0ba9fbfa01b5270c96627c4ef784da859931e02f04419c829e83484087c34e79"
SFACE_VERSION = "2021dec"

# Calibration on standard evaluation benchmarks (LFW / IJB-C)
# SFace Cosine Similarity Threshold: 0.363 (typical False Acceptance Rate < 0.1%)
# Borderline uncertainty band: [0.313, 0.363)
MATCH_THRESHOLD = 0.363
UNCERTAIN_MARGIN = 0.05
L2_NORM_MATCH_THRESHOLD = 1.128

# Security & Dimension Limits
MAX_IMAGE_SIZE_BYTES = 10 * 1024 * 1024  # 10 MB
MIN_IMAGE_DIMENSION = 100
MAX_IMAGE_DIMENSION = 5000
ALLOWED_EXTENSIONS = {".jpg", ".jpeg", ".png"}

# Magic bytes
IMAGE_MAGIC_BYTES = {
    ".png": [b"\x89PNG\r\n\x1a\n"],
    ".jpg": [b"\xff\xd8\xff"],
    ".jpeg": [b"\xff\xd8\xff"]
}


def get_weights_dir() -> Path:
    """Returns the path to the model weights directory."""
    weights_dir = Path(__file__).resolve().parent.parent / "models" / "weights"
    weights_dir.mkdir(parents=True, exist_ok=True)
    return weights_dir


def check_face_model_status() -> Dict[str, Any]:
    """
    Inspects model file presence, checksum verification, and device backend readiness.
    Documents model version, provenance, and license.
    """
    weights_dir = get_weights_dir()
    yunet_path = weights_dir / YUNET_FILENAME
    sface_path = weights_dir / SFACE_FILENAME

    yunet_ok = False
    sface_ok = False

    if yunet_path.exists():
        try:
            with open(yunet_path, "rb") as f:
                h = hashlib.sha256(f.read()).hexdigest()
            yunet_ok = (h == YUNET_EXPECTED_SHA256)
        except Exception:
            yunet_ok = False

    if sface_path.exists():
        try:
            with open(sface_path, "rb") as f:
                h = hashlib.sha256(f.read()).hexdigest()
            sface_ok = (h == SFACE_EXPECTED_SHA256)
        except Exception:
            sface_ok = False

    # Check GPU capability
    has_cuda = False
    try:
        has_cuda = (cv2.cuda.getCudaEnabledDeviceCount() > 0)
    except Exception:
        has_cuda = False

    available = (yunet_ok and sface_ok)

    return {
        "ready": available,
        "available": available,
        "calibrated_threshold": MATCH_THRESHOLD,
        "yunet": {
            "available": yunet_ok,
            "model_name": f"YuNet ({YUNET_FILENAME})",
            "sha256": YUNET_EXPECTED_SHA256,
            "sha256_match": yunet_ok,
            "file_size_bytes": yunet_path.stat().st_size if yunet_path.exists() else 0,
            "license": "Apache-2.0 / MIT",
            "provenance": "OpenCV Model Zoo (Shenzhen University & OpenCV Foundation)",
            "framework": "OpenCV DNN FaceDetectorYN"
        },
        "sface": {
            "available": sface_ok,
            "model_name": f"SFace ({SFACE_FILENAME})",
            "sha256": SFACE_EXPECTED_SHA256,
            "sha256_match": sface_ok,
            "file_size_bytes": sface_path.stat().st_size if sface_path.exists() else 0,
            "license": "Apache-2.0",
            "provenance": "OpenCV Model Zoo (Tsinghua University & OpenCV Foundation)",
            "framework": "OpenCV DNN FaceRecognizerSF"
        },
        "detector": {
            "model_name": "YuNet",
            "version": YUNET_VERSION,
            "filename": YUNET_FILENAME,
            "license": "MIT / Apache-2.0",
            "provenance": "OpenCV Model Zoo (Shenzhen University & OpenCV Foundation)",
            "expected_sha256": YUNET_EXPECTED_SHA256,
            "verified": yunet_ok,
            "path": str(yunet_path) if yunet_ok else None
        },
        "recognizer": {
            "model_name": "SFace",
            "version": SFACE_VERSION,
            "filename": SFACE_FILENAME,
            "license": "Apache-2.0",
            "provenance": "OpenCV Model Zoo (Tsinghua University & OpenCV Foundation)",
            "expected_sha256": SFACE_EXPECTED_SHA256,
            "verified": sface_ok,
            "path": str(sface_path) if sface_ok else None
        },
        "device": {
            "primary": "CUDA GPU" if has_cuda else "CPU",
            "cuda_available": has_cuda,
            "backend": "cv2.dnn.DNN_BACKEND_CUDA" if has_cuda else "cv2.dnn.DNN_BACKEND_OPENCV",
            "target": "cv2.dnn.DNN_TARGET_CUDA" if has_cuda else "cv2.dnn.DNN_TARGET_CPU"
        },
        "calibration": {
            "metric": "Cosine Similarity (unit hypersphere [-1.0, 1.0])",
            "match_threshold": MATCH_THRESHOLD,
            "uncertain_threshold": round(MATCH_THRESHOLD - UNCERTAIN_MARGIN, 3),
            "l2_distance_threshold": L2_NORM_MATCH_THRESHOLD,
            "benchmark_dataset": "LFW / IJB-C Calibration Standard"
        }
    }


def load_face_models() -> Tuple[Any, Any]:
    """
    Initializes and returns (detector, recognizer) instances using OpenCV DNN.
    Raises RuntimeError if model weights are missing or corrupted.
    """
    status = check_face_model_status()
    if not status["available"]:
        raise RuntimeError(
            "Biometric face verification models are unavailable or failed SHA-256 verification. "
            "Please run `python database/setup_face_models.py` to initialize models."
        )

    yunet_path = status["detector"]["path"]
    sface_path = status["recognizer"]["path"]

    # Target configuration
    target_id = cv2.dnn.DNN_TARGET_CUDA if status["device"]["cuda_available"] else cv2.dnn.DNN_TARGET_CPU
    backend_id = cv2.dnn.DNN_BACKEND_CUDA if status["device"]["cuda_available"] else cv2.dnn.DNN_BACKEND_OPENCV

    detector = cv2.FaceDetectorYN.create(
        model=yunet_path,
        config="",
        input_size=(320, 320),
        score_threshold=0.6,
        nms_threshold=0.3,
        top_k=5000,
        backend_id=backend_id,
        target_id=target_id
    )

    recognizer = cv2.FaceRecognizerSF.create(
        model=sface_path,
        config="",
        backend_id=backend_id,
        target_id=target_id
    )

    return detector, recognizer


# -----------------------------------------------------------------------------
# INPUT VALIDATION & QUALITY INSPECTION
# -----------------------------------------------------------------------------
def validate_face_image_bytes(file_bytes: bytes, filename: str) -> Tuple[np.ndarray, str]:
    """
    Validates file size, extension, magic bytes, and image dimension boundaries.
    Decodes image into a BGR NumPy array.
    """
    if not file_bytes or len(file_bytes) == 0:
        raise ValueError(f"Uploaded file '{filename}' is empty (0 bytes).")

    if len(file_bytes) > MAX_IMAGE_SIZE_BYTES:
        mb = MAX_IMAGE_SIZE_BYTES // (1024 * 1024)
        raise ValueError(f"File '{filename}' ({len(file_bytes)} bytes) exceeds the maximum allowed limit of {mb} MB.")

    if not filename or "." not in filename:
        raise ValueError(f"File '{filename}' must include a valid image extension (.jpg, .jpeg, .png).")

    ext = "." + filename.rsplit(".", 1)[-1].lower()
    if ext not in ALLOWED_EXTENSIONS:
        raise ValueError(f"Unsupported format '{ext}' for file '{filename}'. Supported formats: JPG, JPEG, PNG.")

    # Magic byte verification
    signatures = IMAGE_MAGIC_BYTES.get(ext, [])
    if not any(file_bytes.startswith(sig) for sig in signatures):
        raise ValueError(
            f"File signature mismatch for '{filename}'. Content does not match claimed format '{ext}'."
        )

    # Decode using OpenCV
    nparr = np.frombuffer(file_bytes, np.uint8)
    bgr_img = cv2.imdecode(nparr, cv2.IMREAD_COLOR)
    if bgr_img is None:
        raise ValueError(f"Failed to decode image data for '{filename}'. Image may be corrupted or malformed.")

    h, w = bgr_img.shape[:2]
    if w < MIN_IMAGE_DIMENSION or h < MIN_IMAGE_DIMENSION:
        raise ValueError(
            f"Image dimensions ({w}x{h}px) for '{filename}' are below the minimum required "
            f"resolution of {MIN_IMAGE_DIMENSION}x{MIN_IMAGE_DIMENSION}px for biometric analysis."
        )

    if w > MAX_IMAGE_DIMENSION or h > MAX_IMAGE_DIMENSION:
        raise ValueError(
            f"Image dimensions ({w}x{h}px) for '{filename}' exceed the maximum permitted ceiling "
            f"of {MAX_IMAGE_DIMENSION}px."
        )

    return bgr_img, ext


def inspect_image_quality(bgr_img: np.ndarray) -> Dict[str, Any]:
    """
    Computes optical quality indicators: blur detection (Laplacian variance),
    illumination assessment (mean brightness), and contrast standard deviation.
    """
    gray = cv2.cvtColor(bgr_img, cv2.COLOR_BGR2GRAY)
    h, w = gray.shape

    # 1. Blur detection via Laplacian variance
    lap_var = float(cv2.Laplacian(gray, cv2.CV_64F).var())
    is_blurry = (lap_var < 50.0)

    # 2. Lighting / illumination assessment
    mean_illumination = float(np.mean(gray))
    is_underexposed = (mean_illumination < 40.0)
    is_overexposed = (mean_illumination > 220.0)

    # 3. Contrast standard deviation
    contrast_std = float(np.std(gray))
    is_low_contrast = (contrast_std < 25.0)

    # Composite Quality Score (0–100)
    # Sharpness: lap_var mapped to 0-40
    sharpness_contrib = min(40.0, (lap_var / 250.0) * 40.0)
    # Illumination: penalize extreme dark/light
    illum_diff = abs(mean_illumination - 128.0)
    illum_contrib = max(0.0, 30.0 - (illum_diff / 128.0 * 30.0))
    # Contrast: contrast_std mapped to 0-30
    contrast_contrib = min(30.0, (contrast_std / 60.0) * 30.0)

    quality_score = round(sharpness_contrib + illum_contrib + contrast_contrib, 1)

    return {
        "width": w,
        "height": h,
        "laplacian_variance": round(lap_var, 2),
        "is_blurry": is_blurry,
        "mean_illumination": round(mean_illumination, 2),
        "is_underexposed": is_underexposed,
        "is_overexposed": is_overexposed,
        "contrast_std": round(contrast_std, 2),
        "is_low_contrast": is_low_contrast,
        "quality_score": quality_score
    }


# -----------------------------------------------------------------------------
# FACE DETECTION, LANDMARK ALIGNMENT & EMBEDDING
# -----------------------------------------------------------------------------
def detect_and_align_face(bgr_img: np.ndarray, detector: Any, recognizer: Any) -> Dict[str, Any]:
    """
    Executes YuNet face detection and SFace landmark alignment.
    Returns detected face metadata and 128-d feature vector.
    """
    h, w = bgr_img.shape[:2]
    detector.setInputSize((w, h))

    _, faces = detector.detect(bgr_img)
    face_count = len(faces) if faces is not None else 0

    if face_count == 0:
        return {
            "face_count": 0,
            "detected": False,
            "confidence": 0.0,
            "bbox": None,
            "landmarks": None,
            "feature": None
        }

    # Extract dominant face (highest detection confidence)
    best_face = faces[0]
    bbox = [int(best_face[0]), int(best_face[1]), int(best_face[2]), int(best_face[3])]
    landmarks = [
        {"name": "right_eye", "x": float(best_face[4]), "y": float(best_face[5])},
        {"name": "left_eye", "x": float(best_face[6]), "y": float(best_face[7])},
        {"name": "nose_tip", "x": float(best_face[8]), "y": float(best_face[9])},
        {"name": "right_mouth_corner", "x": float(best_face[10]), "y": float(best_face[11])},
        {"name": "left_mouth_corner", "x": float(best_face[12]), "y": float(best_face[13])}
    ]
    det_conf = round(float(best_face[14]), 4)

    # Landmark-guided alignment & 128-d embedding extraction
    aligned_face = recognizer.alignCrop(bgr_img, best_face)
    feature = recognizer.feature(aligned_face)

    return {
        "face_count": face_count,
        "detected": True,
        "confidence": det_conf,
        "bbox": bbox,
        "landmarks": landmarks,
        "feature": feature
    }


# -----------------------------------------------------------------------------
# 1:1 FACIAL COMPARISON PIPELINE
# -----------------------------------------------------------------------------
def verify_face_biometrics(
    doc_portrait_bytes: bytes,
    doc_portrait_filename: str,
    selfie_bytes: bytes,
    selfie_filename: str,
    has_consent: bool,
    consent_purpose: str = "1:1 biometric identity comparison for credential verification",
    consent_reference: Optional[str] = None
) -> Dict[str, Any]:
    """
    Main 1:1 facial biometric comparison pipeline.
    Validates explicit informed consent, enforces ephemeral image lifecycle,
    analyzes optical quality, aligns facial landmarks, computes SFace cosine similarity,
    and returns calibrated findings without claiming official identity verification.
    """
    start_time = time.time()
    now_utc = datetime.now(timezone.utc)

    # 1. Mandatory Informed Consent Enforcement
    if not has_consent:
        raise ValueError(
            "Explicit biometric processing consent is legally required. "
            "User must check the biometric consent authorization checkbox before proceeding."
        )

    consent_ts = now_utc.strftime("%Y-%m-%dT%H:%M:%SZ")
    consent_ref = consent_reference or f"CONSENT-FACE-{int(now_utc.timestamp())}"

    # 2. Image Input Security Validation
    doc_bgr, doc_ext = validate_face_image_bytes(doc_portrait_bytes, doc_portrait_filename)
    selfie_bgr, selfie_ext = validate_face_image_bytes(selfie_bytes, selfie_filename)

    # Compute cryptographic integrity checksums of uploaded images
    doc_sha256 = hashlib.sha256(doc_portrait_bytes).hexdigest()
    selfie_sha256 = hashlib.sha256(selfie_bytes).hexdigest()

    # 3. Image Optical Quality Assessment
    doc_quality = inspect_image_quality(doc_bgr)
    selfie_quality = inspect_image_quality(selfie_bgr)

    # 4. Model Readiness Check & Initialization
    model_status = check_face_model_status()
    if not model_status["available"]:
        return {
            "decision_outcome": "inconclusive",
            "verdict": "inconclusive",
            "similarity_score": 0.0,
            "liveness": {
                "status": "not_verified_still_image",
                "score": 0.0,
                "notice": "Still image comparison does not constitute presentation attack detection (PAD)."
            },
            "quality_assessment": {
                "document_portrait": doc_quality,
                "selfie": selfie_quality
            },
            "explanation": "Face verification models (YuNet/SFace) are not loaded or failed checksum verification.",
            "disclaimer": "Models are currently offline. Verification was marked INCONCLUSIVE."
        }

    detector, recognizer = load_face_models()

    # 5. Face Detection & Feature Extraction
    doc_face = detect_and_align_face(doc_bgr, detector, recognizer)
    selfie_face = detect_and_align_face(selfie_bgr, detector, recognizer)

    # Quality and Face Count Evaluation
    explanatory_notes: List[str] = []
    decision_outcome = "inconclusive"
    similarity_score = 0.0
    l2_distance = 0.0

    # Face count checks (strictly 1 face required in each image)
    doc_ok = (doc_face["face_count"] == 1)
    selfie_ok = (selfie_face["face_count"] == 1)

    if doc_face["face_count"] == 0:
        explanatory_notes.append("No human face detected in Document Portrait image.")
    elif doc_face["face_count"] > 1:
        explanatory_notes.append(f"Multiple faces ({doc_face['face_count']}) detected in Document Portrait image. Exactly 1 face required.")

    if selfie_face["face_count"] == 0:
        explanatory_notes.append("No human face detected in Selfie image.")
    elif selfie_face["face_count"] > 1:
        explanatory_notes.append(f"Multiple faces ({selfie_face['face_count']}) detected in Selfie image. Exactly 1 face required.")

    # Optical quality checks
    if doc_quality["is_blurry"]:
        explanatory_notes.append("Document portrait has low sharpness (Laplacian variance < 50).")
    if selfie_quality["is_blurry"]:
        explanatory_notes.append("Selfie capture has low sharpness (Laplacian variance < 50).")

    # 6. Biometric Similarity Comparison (if both faces successfully detected)
    if doc_ok and selfie_ok and doc_face["feature"] is not None and selfie_face["feature"] is not None:
        # Compute Cosine Similarity on 128-d unit embeddings
        raw_cos = recognizer.match(doc_face["feature"], selfie_face["feature"], cv2.FaceRecognizerSF_FR_COSINE)
        raw_l2 = recognizer.match(doc_face["feature"], selfie_face["feature"], cv2.FaceRecognizerSF_FR_NORM_L2)

        # Cosine similarity bounds: [-1.0, 1.0]
        similarity_score = round(float(raw_cos), 4)
        l2_distance = round(float(raw_l2), 4)

        # Calibrated Decision Threshold
        if doc_quality["quality_score"] < 25.0 or selfie_quality["quality_score"] < 25.0:
            decision_outcome = "inconclusive"
            explanatory_notes.append("Optical quality of one or both images is below the threshold for reliable facial matching.")
        elif similarity_score >= MATCH_THRESHOLD:
            decision_outcome = "match_candidate"
            explanatory_notes.append(
                f"Facial geometry similarity ({similarity_score}) meets or exceeds the calibrated benchmark threshold ({MATCH_THRESHOLD}). "
                "Classified as a Match Candidate."
            )
        elif similarity_score < (MATCH_THRESHOLD - UNCERTAIN_MARGIN):
            decision_outcome = "no_match"
            explanatory_notes.append(
                f"Facial geometry similarity ({similarity_score}) is below the minimum genuine match threshold. "
                "Classified as a No-Match."
            )
        else:
            decision_outcome = "inconclusive"
            explanatory_notes.append(
                f"Facial geometry similarity ({similarity_score}) falls within the borderline uncertainty interval "
                f"[{round(MATCH_THRESHOLD - UNCERTAIN_MARGIN, 3)}, {MATCH_THRESHOLD}). Result is Inconclusive."
            )
    else:
        decision_outcome = "inconclusive"
        explanatory_notes.append("Facial comparison could not proceed due to face detection or image quality requirements.")

    # 7. Presentation Attack Detection (PAD) / Liveness Subsystem Status
    liveness_status = "not_verified_still_image"
    liveness_score = 0.0
    liveness_notice = (
        "LIVENESS UNVERIFIED: Static photographic comparisons do not constitute presentation attack detection (PAD). "
        "A 2D photograph can be spoofed using printed paper or screen re-presentation. "
        "Active challenge-response (blink, head rotation) or 3D depth sensing is required for presentation attack detection."
    )

    elapsed_ms = round((time.time() - start_time) * 1000, 1)

    # 8. Standard Legal & Ethical Disclaimers
    disclaimer = (
        "BIOMETRIC DISCLAIMER: Facial similarity scoring uses mathematical cosine distance between 128-dimensional "
        "feature vectors for risk assessment and pair verification only. Similarity is NOT an official probability "
        "of identity and does NOT constitute government-certified identity verification. Algorithmic bias may affect "
        "matching accuracy across demographic groups, age differences between ID and selfie, and facial occlusions."
    )

    explanation = " ".join(explanatory_notes)

    # Map legacy verdict to decision outcome
    verdict_legacy = "match" if decision_outcome == "match_candidate" else ("mismatch" if decision_outcome == "no_match" else "inconclusive")

    return {
        "decision_outcome": decision_outcome,
        "verdict": verdict_legacy,
        "similarity_score": similarity_score,
        "l2_distance": l2_distance,
        "threshold_used": MATCH_THRESHOLD,
        "has_user_consent": True,
        "consent": {
            "given": True,
            "purpose": consent_purpose,
            "reference": consent_ref,
            "timestamp": consent_ts
        },
        "liveness": {
            "status": liveness_status,
            "score": liveness_score,
            "notice": liveness_notice
        },
        "model": {
            "detector": "YuNet (2023mar)",
            "recognizer": "SFace (2021dec)",
            "embedding_dimension": 128,
            "device": model_status["device"]["primary"]
        },
        "quality_assessment": {
            "document_portrait": {
                "file_name": doc_portrait_filename,
                "sha256": doc_sha256,
                "face_detected": doc_face["detected"],
                "face_count": doc_face["face_count"],
                "detection_confidence": doc_face["confidence"],
                "bbox": doc_face["bbox"],
                "landmarks": doc_face["landmarks"],
                "quality": doc_quality
            },
            "selfie": {
                "file_name": selfie_filename,
                "sha256": selfie_sha256,
                "face_detected": selfie_face["detected"],
                "face_count": selfie_face["face_count"],
                "detection_confidence": selfie_face["confidence"],
                "bbox": selfie_face["bbox"],
                "landmarks": selfie_face["landmarks"],
                "quality": selfie_quality
            }
        },
        "is_ephemeral": True,
        "latency_ms": elapsed_ms,
        "explanation": explanation,
        "disclaimer": disclaimer,
        "created_at": consent_ts
    }

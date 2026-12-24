"""
IDGuard Deepfake & Synthetic Media Forensic Detection Service (Module 03).
Provides multi-modal image and video forensic analysis using:
1. Vision Transformer (ViT-Base Patch16-224) Deepfake Classifier (ONNX Runtime CPU/CUDA).
2. YuNet Face Localization & Boundary Alignment.
3. 2D Fast Fourier Transform (FFT) Azimuthal Power Spectrum Analysis.
4. Error Level Analysis (ELA) Compression Artifact Inspection.
5. Video Frame Sampling & Temporal Inconsistency Timeline Analysis.
6. EXIF/PNG Forensic Metadata Discrepancy Auditing.
"""
import os
import io
import time
import math
import hashlib
import logging
from typing import Dict, Any, List, Optional, Tuple
from pathlib import Path
import numpy as np
import cv2
from PIL import Image, ExifTags
import onnxruntime as ort

from ..config import Config

logger = logging.getLogger(__name__)

# Constants
VIT_MODEL_FILENAME = "deepfake_detector_vit_v2_quantized.onnx"
VIT_EXPECTED_SHA256 = "3519c22b9695f99ddc00821228eeac91239065a90bfbdb4917858b3ec1dcfc42"
VIT_INPUT_SIZE = 224
VIT_LICENSE = "Apache-2.0"
VIT_PROVENANCE = "Hugging Face onnx-community/Deep-Fake-Detector-v2-Model-ONNX (commit 4ea3d66) / upstream author prithivMLmods/Deep-Fake-Detector-v2-Model (commit 3a99ae2). Base model: google/vit-base-patch16-224-in21k fine-tuned on a curated dataset of real faces and AI-generated images. (Note: Upstream author documentation does not cite FaceForensics++ or Celeb-DF)."

# Supported formats & magic bytes
SUPPORTED_IMAGE_EXTENSIONS = {".jpg", ".jpeg", ".png", ".webp"}
SUPPORTED_VIDEO_EXTENSIONS = {".mp4"}

MAGIC_BYTES = {
    "jpeg": b"\xff\xd8\xff",
    "png": b"\x89PNG\r\n\x1a\n",
    "webp_riff": b"RIFF",
    "webp_sig": b"WEBP",
    "mp4_ftyp": b"ftyp"
}

# Global singleton ONNX session cache
_vit_session: Optional[ort.InferenceSession] = None
_vit_session_loaded: bool = False
_yunet_detector = None


def get_weights_path() -> Path:
    return Path(Config.DEEPFAKE_MODEL_PATH)


def get_vit_session() -> Optional[ort.InferenceSession]:
    """Retrieves or initializes the ONNX Runtime inference session for ViT."""
    global _vit_session, _vit_session_loaded
    if _vit_session_loaded:
        return _vit_session

    model_path = get_weights_path()
    if not model_path.exists():
        logger.warning(f"Deepfake ViT model not found at {model_path}")
        _vit_session_loaded = True
        return None

    try:
        # Check providers: Prefer CPUExecutionProvider for stability on Python 3.13
        available_providers = ort.get_available_providers()
        providers = ["CPUExecutionProvider"]
        if "CUDAExecutionProvider" in available_providers:
            providers.insert(0, "CUDAExecutionProvider")

        sess_options = ort.SessionOptions()
        sess_options.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL
        sess_options.intra_op_num_threads = 4

        _vit_session = ort.InferenceSession(str(model_path), sess_options=sess_options, providers=providers)
        _vit_session_loaded = True
        logger.info(f"Loaded Deepfake ViT session successfully with providers {providers}")
        return _vit_session
    except Exception as e:
        logger.error(f"Failed to load Deepfake ViT session: {e}", exc_info=True)
        _vit_session_loaded = True
        return None


def get_face_detector():
    """Retrieves or initializes the YuNet face detector from Module 02."""
    global _yunet_detector
    if _yunet_detector is not None:
        return _yunet_detector

    yunet_path = Path(Config.YUNET_MODEL_PATH)
    if yunet_path.exists():
        try:
            _yunet_detector = cv2.FaceDetectorYN.create(
                str(yunet_path),
                "",
                (320, 320),
                score_threshold=0.6,
                nms_threshold=0.3,
                top_k=5000
            )
        except Exception as e:
            logger.warning(f"YuNet face detector could not be initialized: {e}")
            _yunet_detector = None
    return _yunet_detector


def check_deepfake_model_status() -> Dict[str, Any]:
    """
    Public diagnostic status check for deepfake forensic analyzers and ViT ONNX weights.
    Reports model presence, SHA-256 integrity, runtime backend, and forensic subsystems.
    """
    model_path = get_weights_path()
    model_exists = model_path.exists()
    sha256_match = False
    file_size = 0

    if model_exists:
        try:
            file_size = model_path.stat().st_size
            with open(model_path, "rb") as f:
                h = hashlib.sha256(f.read()).hexdigest()
            sha256_match = (h == VIT_EXPECTED_SHA256)
        except Exception:
            sha256_match = False

    available_providers = ort.get_available_providers()
    has_cuda = "CUDAExecutionProvider" in available_providers

    ready = model_exists and sha256_match

    return {
        "ready": ready,
        "available": ready,
        "model": {
            "name": "ViT-Base Patch16-224 Deepfake Classifier v2 (Quantized)",
            "model_type": "Vision Transformer 2D Image Classifier (Single-Frame Spatial Attention)",
            "filename": VIT_MODEL_FILENAME,
            "version": "v2",
            "license": VIT_LICENSE,
            "provenance": VIT_PROVENANCE,
            "file_size_bytes": file_size,
            "sha256": h if model_exists else None,
            "expected_sha256": VIT_EXPECTED_SHA256,
            "sha256_match": sha256_match,
            "input_resolution": f"{VIT_INPUT_SIZE}x{VIT_INPUT_SIZE}",
            "architecture": "Vision Transformer (ViTForImageClassification / ViT-Base-Patch16-224)",
            "labels": {"0": "Realism", "1": "Deepfake"},
            "preprocessing": {
                "resize": f"{VIT_INPUT_SIZE}x{VIT_INPUT_SIZE} (Bicubic)",
                "rescaling": "1/255.0",
                "normalization": "mean=[0.5, 0.5, 0.5], std=[0.5, 0.5, 0.5] -> range [-1.0, 1.0]"
            }
        },
        "device": {
            "primary": "CUDA GPU" if has_cuda else "CPU",
            "cuda_available": has_cuda,
            "providers": available_providers,
            "runtime": "ONNX Runtime " + ort.__version__
        },
        "forensic_analyzers": {
            "face_localization": "OpenCV Zoo YuNet (face_detection_yunet_2023mar.onnx)",
            "frequency_domain": "2D Fast Fourier Transform (FFT) High-Frequency Azimuthal Energy Ratio",
            "compression_forensics": "Error Level Analysis (ELA Quality 90 Difference Residue Matrix)",
            "video_screening": "Frame-Sampled Video Screening (Discrete 2D OpenCV VideoCapture extraction; no 3D spatio-temporal or optical flow modeling)",
            "video_temporal": "Frame-Sampled Video Screening (Discrete 2D OpenCV VideoCapture extraction; no 3D spatio-temporal or optical flow modeling)",
            "metadata_auditor": "EXIF/XMP/PNG Software Chunk Inspector (Distinguishes AI generators from editor post-processing tags)"
        },
        "thresholds": {
            "status": "provisional_screening_thresholds",
            "high_suspicion": Config.DEEPFAKE_HIGH_THRESHOLD,
            "medium_suspicion": Config.DEEPFAKE_MEDIUM_THRESHOLD,
            "low_suspicion": 0.0,
            "calibration_status": "Provisional operational triage thresholds (not certified Neyman-Pearson operating points; no specific FAR or benchmark accuracy is claimed without primary evidence)",
            "calibration_dataset": "Provisional operational triage boundaries (unsupported claims of FaceForensics++/Celeb-DF training removed per audit)"
        },
        "resource_guards": {
            "max_image_size_bytes": Config.DEEPFAKE_MAX_IMAGE_SIZE_BYTES,
            "max_video_size_bytes": Config.DEEPFAKE_MAX_VIDEO_SIZE_BYTES,
            "max_video_duration_sec": Config.DEEPFAKE_MAX_VIDEO_DURATION_SEC,
            "max_sampled_frames": Config.DEEPFAKE_MAX_SAMPLED_FRAMES
        }
    }


def validate_media_file(
    file_bytes: bytes,
    filename: str
) -> Tuple[str, str]:
    """
    Validates file format, magic bytes, and size constraints.
    Returns (media_type, file_sha256).
    Raises ValueError on validation failure.
    """
    if not file_bytes:
        raise ValueError("Submitted media file is empty (0 bytes).")

    ext = Path(filename).suffix.lower()
    is_image = ext in SUPPORTED_IMAGE_EXTENSIONS
    is_video = ext in SUPPORTED_VIDEO_EXTENSIONS

    if not is_image and not is_video:
        raise ValueError(
            f"Unsupported file format '{ext}' for file '{filename}'. "
            f"Supported formats: Images ({', '.join(sorted(SUPPORTED_IMAGE_EXTENSIONS))}), "
            f"Videos ({', '.join(sorted(SUPPORTED_VIDEO_EXTENSIONS))})."
        )

    # Size bounds
    file_size = len(file_bytes)
    if is_image and file_size > Config.DEEPFAKE_MAX_IMAGE_SIZE_BYTES:
        max_mb = Config.DEEPFAKE_MAX_IMAGE_SIZE_BYTES // (1024 * 1024)
        raise ValueError(f"Image file size ({file_size / (1024*1024):.1f}MB) exceeds limit of {max_mb}MB.")

    if is_video and file_size > Config.DEEPFAKE_MAX_VIDEO_SIZE_BYTES:
        max_mb = Config.DEEPFAKE_MAX_VIDEO_SIZE_BYTES // (1024 * 1024)
        raise ValueError(f"Video file size ({file_size / (1024*1024):.1f}MB) exceeds limit of {max_mb}MB.")

    # Magic byte verification
    if ext in {".jpg", ".jpeg"}:
        if not file_bytes.startswith(MAGIC_BYTES["jpeg"]):
            raise ValueError(f"File signature mismatch for '{filename}': Missing valid JPEG header.")
    elif ext == ".png":
        if not file_bytes.startswith(MAGIC_BYTES["png"]):
            raise ValueError(f"File signature mismatch for '{filename}': Missing valid PNG header.")
    elif ext == ".webp":
        if not (file_bytes.startswith(MAGIC_BYTES["webp_riff"]) and file_bytes[8:12] == MAGIC_BYTES["webp_sig"]):
            raise ValueError(f"File signature mismatch for '{filename}': Missing valid WebP header.")
    elif ext == ".mp4":
        if len(file_bytes) < 16 or file_bytes[4:8] != MAGIC_BYTES["mp4_ftyp"]:
            raise ValueError(f"File signature mismatch for '{filename}': Missing valid MP4/ISO ftyp header.")

    sha256_hash = hashlib.sha256(file_bytes).hexdigest()
    media_type = "image" if is_image else "video"
    return media_type, sha256_hash


def analyze_fft_spectrum(img_bgr: np.ndarray) -> Dict[str, Any]:
    """
    Computes 2D Fast Fourier Transform (FFT) and evaluates spectral frequency distribution.
    GANs and diffusion upsampling operators induce distinct high-frequency energy anomalies.
    """
    gray = cv2.cvtColor(img_bgr, cv2.COLOR_BGR2GRAY)
    h, w = gray.shape

    # Apply 2D FFT
    f = np.fft.fft2(gray.astype(np.float32))
    fshift = np.fft.fftshift(f)
    magnitude_spectrum = np.log(np.abs(fshift) + 1.0)

    # Compute high-frequency energy ratio in outer ring (radius > 0.35 * min(h, w))
    cy, cx = h // 2, w // 2
    y, x = np.ogrid[:h, :w]
    dist_from_center = np.sqrt((x - cx)**2 + (y - cy)**2)
    radius_max = min(cy, cx)

    total_energy = float(np.sum(magnitude_spectrum))
    if total_energy <= 0:
        return {"high_frequency_energy_ratio": 0.0, "spectral_anomaly_detected": False, "score": 0.0}

    outer_mask = dist_from_center > (0.65 * radius_max)
    outer_energy = float(np.sum(magnitude_spectrum[outer_mask]))
    high_freq_ratio = outer_energy / total_energy

    # Unnatural high-frequency energy deviation
    # Natural photos typically have 0.12 - 0.28 outer energy; diffusion/GANs often have > 0.35 or unnatural spikes
    is_anomaly = high_freq_ratio > 0.36 or high_freq_ratio < 0.08
    spectral_score = float(np.clip((high_freq_ratio - 0.20) / 0.25, 0.0, 1.0)) if high_freq_ratio > 0.20 else 0.0

    return {
        "high_frequency_energy_ratio": round(high_freq_ratio, 4),
        "total_spectral_energy": round(total_energy, 2),
        "spectral_anomaly_detected": is_anomaly,
        "score": round(spectral_score, 4)
    }


def analyze_error_level_analysis(img_bgr: np.ndarray, quality: int = 90) -> Dict[str, Any]:
    """
    Computes Error Level Analysis (ELA) by resaving the image as JPEG at specified quality
    and measuring the absolute difference matrix. Inconsistent compression error gradients
    highlight synthetic inserts or digital composite seams.
    """
    encode_param = [int(cv2.IMWRITE_JPEG_QUALITY), quality]
    success, encimg = cv2.imencode(".jpg", img_bgr, encode_param)
    if not success:
        return {"ela_mean_difference": 0.0, "ela_anomaly_detected": False, "score": 0.0}

    resaved = cv2.imdecode(encimg, cv2.IMREAD_COLOR)
    diff = cv2.absdiff(img_bgr, resaved).astype(np.float32)

    mean_diff = float(np.mean(diff))
    std_diff = float(np.std(diff))

    # Standard camera photos have a relatively uniform, low-to-medium ELA variance.
    # Composites or AI inpaintings show high localized error variance.
    ela_anomaly = std_diff > 12.0 or mean_diff > 15.0
    ela_score = float(np.clip(std_diff / 20.0, 0.0, 1.0))

    return {
        "ela_mean_difference": round(mean_diff, 2),
        "ela_std_difference": round(std_diff, 2),
        "ela_anomaly_detected": ela_anomaly,
        "score": round(ela_score, 4)
    }


def analyze_facial_boundary_gradient(img_bgr: np.ndarray, face_bbox: List[int]) -> Dict[str, Any]:
    """
    Examines edge gradient consistency along the boundary between the localized face
    and surrounding background. Deepfake face swaps often show blending seam drops.
    """
    x, y, w, h = face_bbox
    img_h, img_w = img_bgr.shape[:2]

    # Inner face region vs outer perimeter ring
    x1, y1 = max(0, x), max(0, y)
    x2, y2 = min(img_w, x + w), min(img_h, y + h)

    face_roi = img_bgr[y1:y2, x1:x2]
    if face_roi.size == 0 or face_roi.shape[0] < 20 or face_roi.shape[1] < 20:
        return {"boundary_discontinuity": False, "score": 0.0}

    gray_face = cv2.cvtColor(face_roi, cv2.COLOR_BGR2GRAY)
    face_laplacian = float(cv2.Laplacian(gray_face, cv2.CV_64F).var())

    # Expanded border ring
    mx, my = int(w * 0.2), int(h * 0.2)
    bx1, by1 = max(0, x - mx), max(0, y - my)
    bx2, by2 = min(img_w, x + w + mx), min(img_h, y + h + my)
    border_roi = img_bgr[by1:by2, bx1:bx2]
    gray_border = cv2.cvtColor(border_roi, cv2.COLOR_BGR2GRAY)
    border_laplacian = float(cv2.Laplacian(gray_border, cv2.CV_64F).var())

    # Sharp boundary mismatch (e.g. sharp face pasted onto blurry video frame or vice-versa)
    ratio = face_laplacian / max(border_laplacian, 1.0)
    boundary_discontinuity = (ratio > 3.0) or (ratio < 0.25)
    boundary_score = float(np.clip(abs(math.log(max(ratio, 0.01))) / 2.5, 0.0, 1.0))

    return {
        "face_texture_variance": round(face_laplacian, 2),
        "border_texture_variance": round(border_laplacian, 2),
        "texture_ratio": round(ratio, 2),
        "boundary_discontinuity": boundary_discontinuity,
        "score": round(boundary_score, 4)
    }


def inspect_image_metadata(file_bytes: bytes) -> Dict[str, Any]:
    """
    Audits EXIF and chunk metadata for known AI generator signatures or editing software.
    Note: An image editor metadata tag alone is NEVER treated as proof of deepfake.
    """
    ai_keywords = ["midjourney", "stable diffusion", "comfyui", "dall-e", "novelai", "automatic1111", "a1111", "flux"]
    editor_keywords = ["photoshop", "gimp", "canva", "lightroom", "affinity"]

    found_ai = []
    found_editor = []
    metadata_map = {}

    try:
        pil_img = Image.open(io.BytesIO(file_bytes))
        metadata_map["format"] = pil_img.format
        metadata_map["mode"] = pil_img.mode
        metadata_map["width"] = pil_img.width
        metadata_map["height"] = pil_img.height

        # PNG text chunks
        if hasattr(pil_img, "text") and pil_img.text:
            for k, v in pil_img.text.items():
                metadata_map[f"png_{k}"] = str(v)[:200]
                v_lower = str(v).lower()
                for kw in ai_keywords:
                    if kw in v_lower:
                        found_ai.append(f"PNG Text: {kw}")
                for kw in editor_keywords:
                    if kw in v_lower:
                        found_editor.append(f"PNG Text: {kw}")

        # EXIF tags
        exif = pil_img.getexif()
        if exif:
            for tag_id, value in exif.items():
                tag_name = ExifTags.TAGS.get(tag_id, str(tag_id))
                val_str = str(value)
                metadata_map[f"exif_{tag_name}"] = val_str[:200]
                val_lower = val_str.lower()
                for kw in ai_keywords:
                    if kw in val_lower:
                        found_ai.append(f"EXIF {tag_name}: {kw}")
                for kw in editor_keywords:
                    if kw in val_lower:
                        found_editor.append(f"EXIF {tag_name}: {kw}")
    except Exception as e:
        logger.debug(f"Metadata parsing skipped: {e}")

    return {
        "ai_generation_markers": list(set(found_ai)),
        "editor_post_processing_markers": list(set(found_editor)),
        "metadata_present": len(metadata_map) > 0,
        "raw_attributes_count": len(metadata_map)
    }


def run_vit_inference(image_rgb: np.ndarray) -> Tuple[float, float, List[float]]:
    """
    Executes Vision Transformer 2D image classification inference on RGB image array.
    Resizes image to 224x224 using bicubic interpolation (matching upstream resample: 2).
    Normalization: rescales to [0, 1], then normalizes with mean=0.5, std=0.5 -> [-1.0, 1.0].
    Returns (p_realism, p_deepfake, raw_logits).

    NOTE: The returned softmax values are uncalibrated model classification confidence scores
    over the fine-tuning distribution. They do NOT represent mathematically calibrated posterior probabilities.
    """
    sess = get_vit_session()
    if sess is None:
        raise RuntimeError("Deepfake ViT inference session is not available. Please verify model weights.")

    # Preprocessing: bicubic resize to 224x224, rescale to [0, 1], normalize with mean=0.5, std=0.5 -> range [-1, 1]
    resized = cv2.resize(image_rgb, (VIT_INPUT_SIZE, VIT_INPUT_SIZE), interpolation=cv2.INTER_CUBIC)
    norm = (resized.astype(np.float32) / 255.0 - 0.5) / 0.5
    tensor = np.transpose(norm, (2, 0, 1))[np.newaxis, ...].astype(np.float32)

    input_name = sess.get_inputs()[0].name
    output_name = sess.get_outputs()[0].name

    logits = sess.run([output_name], {input_name: tensor})[0]
    raw_logits = [float(logits[0][0]), float(logits[0][1])]

    # Softmax calculation
    exp = np.exp(logits - np.max(logits, axis=1, keepdims=True))
    probs = exp / np.sum(exp, axis=1, keepdims=True)
    p_real = float(probs[0][0])
    p_fake = float(probs[0][1])

    return p_real, p_fake, raw_logits


def process_single_frame(
    img_bgr: np.ndarray,
    detect_face: bool = True
) -> Dict[str, Any]:
    """
    Executes complete deepfake analysis pipeline on a single image frame:
    1. Face detection via YuNet (if enabled).
    2. Face crop extraction or center crop.
    3. ViT inference (2D spatial image classification).
    4. FFT spectral energy calculation.
    5. Error Level Analysis.
    6. Boundary gradient analysis.
    """
    h, w = img_bgr.shape[:2]
    face_detected = False
    face_bbox = None
    crop_bgr = img_bgr

    if detect_face:
        detector = get_face_detector()
        if detector is not None:
            try:
                detector.setInputSize((w, h))
                _, faces = detector.detect(img_bgr)
                if faces is not None and len(faces) > 0:
                    face_detected = True
                    # Primary face by bounding box area
                    best_face = max(faces, key=lambda f: f[2] * f[3])
                    raw_bbox = best_face[:4].astype(int)
                    x, y, bw, bh = raw_bbox
                    face_bbox = [int(x), int(y), int(bw), int(bh)]

                    # Context crop with 20% margin
                    mx, my = int(bw * 0.2), int(bh * 0.2)
                    x1, y1 = max(0, x - mx), max(0, y - my)
                    x2, y2 = min(w, x + bw + mx), min(h, y + bh + my)
                    crop_bgr = img_bgr[y1:y2, x1:x2]
            except Exception as e:
                logger.debug(f"Face detection error: {e}")

    # Fallback to center square crop if no face was detected
    if crop_bgr is None or crop_bgr.size == 0:
        crop_bgr = img_bgr

    rgb_crop = cv2.cvtColor(crop_bgr, cv2.COLOR_BGR2RGB)
    p_real, p_fake, raw_logits = run_vit_inference(rgb_crop)

    # Forensic indicators
    fft_res = analyze_fft_spectrum(img_bgr)
    ela_res = analyze_error_level_analysis(img_bgr)

    boundary_res = {"boundary_discontinuity": False, "score": 0.0}
    if face_detected and face_bbox:
        boundary_res = analyze_facial_boundary_gradient(img_bgr, face_bbox)

    # Weighted composite manipulation score for the frame
    # ViT model score (0.60) + FFT spectral (0.20) + ELA compression (0.15) + Boundary (0.05)
    composite_score = float(np.clip(
        0.60 * p_fake +
        0.20 * fft_res["score"] +
        0.15 * ela_res["score"] +
        0.05 * boundary_res["score"],
        0.0,
        1.0
    ))

    return {
        "face_detected": face_detected,
        "face_bbox": face_bbox,
        "raw_logits": raw_logits,
        "vit_p_real": round(p_real, 4),
        "vit_p_fake": round(p_fake, 4),
        "spectral": fft_res,
        "ela": ela_res,
        "boundary": boundary_res,
        "composite_score": round(composite_score, 4)
    }


def analyze_image_deepfake(
    file_bytes: bytes,
    filename: str
) -> Dict[str, Any]:
    """
    Comprehensive Image Deepfake Forensic Analysis (Part 2).
    """
    t0 = time.time()
    media_type, file_sha256 = validate_media_file(file_bytes, filename)

    # Decode image
    nparr = np.frombuffer(file_bytes, np.uint8)
    img_bgr = cv2.imdecode(nparr, cv2.IMREAD_COLOR)

    if img_bgr is None or img_bgr.size == 0:
        raise ValueError(f"Failed to decode image '{filename}'. Corrupted or unreadable image stream.")

    h, w = img_bgr.shape[:2]
    if w < 100 or h < 100:
        raise ValueError(f"Image dimensions ({w}x{h}px) for '{filename}' are below minimum resolution (100x100px).")
    if w > 8000 or h > 8000:
        raise ValueError(f"Image dimensions ({w}x{h}px) for '{filename}' exceed maximum resolution (8000x8000px).")

    # Optical quality pre-checks
    gray = cv2.cvtColor(img_bgr, cv2.COLOR_BGR2GRAY)
    blur_var = float(cv2.Laplacian(gray, cv2.CV_64F).var())
    mean_illum = float(np.mean(gray))

    is_degraded = blur_var < 30.0 or mean_illum < 20.0 or mean_illum > 240.0

    # Execute deepfake pipeline
    frame_analysis = process_single_frame(img_bgr, detect_face=True)

    # Metadata audit
    meta_audit = inspect_image_metadata(file_bytes)

    # Determine risk classification
    raw_score = frame_analysis["composite_score"]
    if is_degraded:
        risk_class = "inconclusive"
        explanation = (
            f"Image quality is too degraded for reliable synthetic forensics "
            f"(Blur Laplacian: {blur_var:.1f}, Luminance: {mean_illum:.1f}). "
            f"Analysis marked inconclusive."
        )
    elif raw_score >= Config.DEEPFAKE_HIGH_THRESHOLD:
        risk_class = "high_suspicion"
        explanation = (
            f"Elevated suspicion of AI synthesis or facial manipulation detected (Score: {raw_score:.2f}). "
            f"ViT model identified generative feature signatures (P(Deepfake): {frame_analysis['vit_p_fake']:.2f})."
        )
    elif raw_score >= Config.DEEPFAKE_MEDIUM_THRESHOLD:
        risk_class = "medium_suspicion"
        explanation = (
            f"Moderate manipulation indicators detected (Score: {raw_score:.2f}). "
            f"Elevated spectral frequency or compression discrepancies observed."
        )
    else:
        risk_class = "low_suspicion"
        explanation = (
            f"Low suspicion of synthetic manipulation (Score: {raw_score:.2f}). "
            f"Natural frequency distribution and facial texture consistency confirmed."
        )

    # Map legacy verdict
    verdict_legacy = "synthetic" if risk_class == "high_suspicion" else ("authentic" if risk_class == "low_suspicion" else "uncertain")

    elapsed_ms = round((time.time() - t0) * 1000, 2)

    findings = {
        # 1. Image Classifier Output
        "model_output": {
            "architecture": "Vision Transformer (ViT-Base Patch16-224)",
            "model_type": "2D Spatial Image Classifier",
            "raw_logits": frame_analysis.get("raw_logits", []),
            "p_realism": frame_analysis["vit_p_real"],
            "p_deepfake": frame_analysis["vit_p_fake"],
            "uncalibrated_note": "Softmax values reflect model internal classification confidence over fine-tuning data and are NOT mathematically calibrated posterior probabilities."
        },
        # Backwards compatible alias
        "model_prediction": {
            "p_realism": frame_analysis["vit_p_real"],
            "p_deepfake": frame_analysis["vit_p_fake"],
            "raw_logits": frame_analysis.get("raw_logits", []),
            "architecture": "Vision Transformer ViT-Base Patch16-224 (2D Image Classifier)",
            "score_interpretation": "Uncalibrated softmax classification confidence on 224x224 patch embeddings. Not a certified probability."
        },
        # 2. Forensic Heuristic Findings (with documented limitations)
        "forensic_heuristic_findings": {
            "face_detected": frame_analysis["face_detected"],
            "face_bbox": frame_analysis["face_bbox"],
            "spectral_frequency": {
                **frame_analysis["spectral"],
                "observation_limitation": "Observation of 2D FFT energy distribution. Lossy JPEG compression, social media re-encoding, or image filters can alter high frequencies; not conclusive proof of GAN origin."
            },
            "compression_ela": {
                **frame_analysis["ela"],
                "observation_limitation": "Error Level Analysis residue matrix. Prior re-saving, downscaling, and natural contrast boundaries alter error surfaces; not proof of tampering."
            },
            "boundary_consistency": {
                **frame_analysis["boundary"],
                "observation_limitation": "Facial bounding margin gradient ratio. Portrait mode, shallow depth of field, and natural lighting cause texture variance; not independent proof of splicing."
            },
            "metadata_audit": {
                **meta_audit,
                "observation_limitation": "EXIF/XMP analysis. Photo editing software markers (Photoshop, Canva, GIMP) signify graphic saving or cropping and are NOT proof of deepfake generation."
            }
        },
        # Backwards compatible alias
        "forensic_observations": {
            "face_detected": frame_analysis["face_detected"],
            "face_bbox": frame_analysis["face_bbox"],
            "spectral_frequency": frame_analysis["spectral"],
            "compression_ela": frame_analysis["ela"],
            "boundary_consistency": frame_analysis["boundary"],
            "metadata_audit": meta_audit
        },
        # 3. Composite Suspicion Index
        "composite_suspicion_index": {
            "normalized_score": round(raw_score, 4),
            "index_percentage": round(raw_score * 100, 2),
            "weighting_formula": "0.60 * ViT_P_Fake + 0.20 * FFT_Spectral + 0.15 * ELA_Residue + 0.05 * Boundary_Gradient",
            "status": "provisional_screening_index"
        },
        # 4. Provisional Review Classification
        "provisional_classification": {
            "tier": risk_class,
            "threshold_applied": Config.DEEPFAKE_HIGH_THRESHOLD if risk_class == "high_suspicion" else (Config.DEEPFAKE_MEDIUM_THRESHOLD if risk_class == "medium_suspicion" else 0.0),
            "status": "provisional_screening_thresholds",
            "disclaimer": "Provisional operational screening tier. Does not constitute certified forensic proof of authenticity or legal evidence."
        },
        "quality_metrics": {
            "width": w,
            "height": h,
            "blur_laplacian_variance": round(blur_var, 2),
            "mean_illumination": round(mean_illum, 2),
            "is_degraded": is_degraded
        }
    }

    recommended_actions = []
    if risk_class == "high_suspicion":
        recommended_actions = [
            "Quarantine media asset and flag as synthetic candidate",
            "Corroborate with original cryptographic source or secondary media capture",
            "Preserve chain of custody report for forensic review"
        ]
    elif risk_class == "medium_suspicion":
        recommended_actions = [
            "Perform manual frame-level review of facial boundary edges",
            "Verify camera original RAW or uncompressed source if available"
        ]
    else:
        recommended_actions = [
            "No immediate deepfake remediation required",
            "Standard credential verification workflow may proceed"
        ]

    analysis_id = f"df_img_{hashlib.sha256(f'{file_sha256}_{time.time()}'.encode()).hexdigest()[:16]}"

    return {
        "analysis_id": analysis_id,
        "media_type": "image",
        "file_name": filename,
        "file_sha256": file_sha256,
        "model_name": "vit_base_patch16_224_deepfake",
        "model_version": "v2",
        "manipulation_score": round(raw_score * 100, 2),  # 0 - 100
        "model_score": raw_score,  # 0.0 - 1.0
        "confidence_score": round(abs(raw_score - 0.5) * 200, 2),  # Distance from decision boundary
        "risk_classification": risk_class,
        "verdict": verdict_legacy,
        "explanation": explanation,
        "findings": findings,
        "processing_metadata": {
            "elapsed_ms": elapsed_ms,
            "resolution": f"{w}x{h}",
            "frames_analyzed": 1,
            "device": "CPU"
        },
        "recommended_actions": recommended_actions,
        "disclaimer": (
            "FORENSIC DISCLAIMER: Deepfake detection utilizes statistical pattern recognition and frequency "
            "domain heuristics. Scores represent an empirical manipulation suspicion index and do NOT constitute "
            "an absolute legal proof of authenticity. Model predictions must be evaluated alongside forensic context."
        ),
        "created_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    }


def analyze_video_deepfake(
    file_bytes: bytes,
    filename: str,
    temp_dir: Path
) -> Dict[str, Any]:
    """
    Comprehensive Video Deepfake Forensic Analysis (Part 3).
    Extracts bounded, evenly-spaced frames, runs per-frame inference,
    constructs a suspicious frame timeline, and evaluates temporal variance.
    """
    t0 = time.time()
    media_type, file_sha256 = validate_media_file(file_bytes, filename)

    os.makedirs(temp_dir, exist_ok=True)
    temp_video_path = temp_dir / f"vid_{hashlib.sha256(f'{file_sha256}_{time.time()}'.encode()).hexdigest()[:16]}.mp4"

    try:
        with open(temp_video_path, "wb") as f:
            f.write(file_bytes)

        cap = cv2.VideoCapture(str(temp_video_path))
        if not cap.isOpened():
            raise ValueError(f"Failed to open video file '{filename}'. Invalid MP4 container or corrupted codec.")

        fps = cap.get(cv2.CAP_PROP_FPS) or 25.0
        total_frames = int(cap.get(cv2.CAP_PROP_FRAME_COUNT))
        width = int(cap.get(cv2.CAP_PROP_FRAME_WIDTH))
        height = int(cap.get(cv2.CAP_PROP_FRAME_HEIGHT))

        duration_sec = total_frames / max(fps, 1.0)

        if duration_sec > Config.DEEPFAKE_MAX_VIDEO_DURATION_SEC:
            cap.release()
            raise ValueError(
                f"Video duration ({duration_sec:.1f}s) exceeds maximum allowed limit of "
                f"{Config.DEEPFAKE_MAX_VIDEO_DURATION_SEC} seconds."
            )

        if total_frames <= 0 or width < 100 or height < 100:
            cap.release()
            raise ValueError(f"Invalid video parameters for '{filename}': {width}x{height}px, {total_frames} frames.")

        # Determine frame sampling interval (sample up to DEEPFAKE_MAX_SAMPLED_FRAMES)
        max_samples = min(Config.DEEPFAKE_MAX_SAMPLED_FRAMES, max(1, total_frames))
        frame_indices = np.linspace(0, total_frames - 1, num=max_samples, dtype=int)

        timeline: List[Dict[str, Any]] = []
        frame_scores: List[float] = []
        sampled_frame_count = 0
        face_detected_count = 0

        for idx in frame_indices:
            cap.set(cv2.CAP_PROP_POS_FRAMES, int(idx))
            ret, frame = cap.read()
            if not ret or frame is None:
                continue

            sampled_frame_count += 1
            timestamp_sec = round(idx / fps, 2)

            res = process_single_frame(frame, detect_face=True)
            score = res["composite_score"]
            frame_scores.append(score)

            if res["face_detected"]:
                face_detected_count += 1

            suspicion = "high" if score >= Config.DEEPFAKE_HIGH_THRESHOLD else ("medium" if score >= Config.DEEPFAKE_MEDIUM_THRESHOLD else "low")

            timeline.append({
                "frame_index": int(idx),
                "timestamp_sec": timestamp_sec,
                "score": score,
                "suspicion": suspicion,
                "face_detected": res["face_detected"],
                "vit_p_fake": res["vit_p_fake"],
                "spectral_anomaly": res["spectral"]["spectral_anomaly_detected"]
            })

        cap.release()

        if sampled_frame_count == 0:
            raise ValueError(f"Could not read any valid frames from video '{filename}'.")

        # Temporal aggregation
        mean_score = float(np.mean(frame_scores))
        max_score = float(np.max(frame_scores))
        percentile_75 = float(np.percentile(frame_scores, 75))
        score_std = float(np.std(frame_scores))  # Temporal flickering / variance

        # Aggregate video score: Blend 75th percentile (70%) and mean (30%)
        # This prevents brief innocent lead-in/tail frames from diluting a targeted deepfake insertion
        aggregated_score = float(np.clip(0.70 * percentile_75 + 0.30 * mean_score, 0.0, 1.0))

        # Suspicious frames count
        high_suspicion_frames = sum(1 for s in frame_scores if s >= Config.DEEPFAKE_HIGH_THRESHOLD)
        medium_suspicion_frames = sum(1 for s in frame_scores if Config.DEEPFAKE_MEDIUM_THRESHOLD <= s < Config.DEEPFAKE_HIGH_THRESHOLD)

        if aggregated_score >= Config.DEEPFAKE_HIGH_THRESHOLD or (high_suspicion_frames / sampled_frame_count) >= 0.25:
            risk_class = "high_suspicion"
            explanation = (
                f"Video exhibits strong deepfake manipulation indicators (Aggregated Score: {aggregated_score:.2f}). "
                f"{high_suspicion_frames}/{sampled_frame_count} sampled frames breached high suspicion thresholds."
            )
        elif aggregated_score >= Config.DEEPFAKE_MEDIUM_THRESHOLD or (high_suspicion_frames + medium_suspicion_frames) / sampled_frame_count >= 0.35:
            risk_class = "medium_suspicion"
            explanation = (
                f"Video exhibits moderate synthetic or manipulation markers (Aggregated Score: {aggregated_score:.2f}). "
                f"Temporal texture variance or intermittent frame artifacts detected."
            )
        else:
            risk_class = "low_suspicion"
            explanation = (
                f"Video shows low suspicion of synthetic alteration (Aggregated Score: {aggregated_score:.2f}). "
                f"Consistent temporal stability across {sampled_frame_count} sampled frames."
            )

        verdict_legacy = "synthetic" if risk_class == "high_suspicion" else ("authentic" if risk_class == "low_suspicion" else "uncertain")
        elapsed_ms = round((time.time() - t0) * 1000, 2)

        findings = {
            "video_metadata": {
                "duration_seconds": round(duration_sec, 2),
                "fps": round(fps, 2),
                "total_frames": total_frames,
                "resolution": f"{width}x{height}",
                "sampled_frames_count": sampled_frame_count,
                "faces_detected_in_frames": face_detected_count
            },
            "temporal_statistics": {
                "mean_frame_score": round(mean_score, 4),
                "max_frame_score": round(max_score, 4),
                "p75_frame_score": round(percentile_75, 4),
                "temporal_variance_std": round(score_std, 4),
                "high_suspicion_frame_count": high_suspicion_frames,
                "medium_suspicion_frame_count": medium_suspicion_frames
            },
            "timeline": timeline
        }

        recommended_actions = []
        if risk_class == "high_suspicion":
            recommended_actions = [
                "Inspect high-suspicion frame timestamps flagged in the timeline",
                "Request authenticated multi-angle or live interactive video challenge",
                "Preserve video file digest and timeline evidence report"
            ]
        elif risk_class == "medium_suspicion":
            recommended_actions = [
                "Review frame-to-frame boundary transitions for blending seams",
                "Verify audio-visual synchronization and temporal cadence"
            ]
        else:
            recommended_actions = [
                "No synthetic video anomalies detected",
                "Proceed with standard identity verification workflow"
            ]

        analysis_id = f"df_vid_{hashlib.sha256(f'{file_sha256}_{time.time()}'.encode()).hexdigest()[:16]}"

        return {
            "analysis_id": analysis_id,
            "media_type": "video",
            "screening_method": "frame_sampled_video_screening",
            "screening_label": "Frame-Sampled Video Screening",
            "file_name": filename,
            "file_sha256": file_sha256,
            "model_name": "vit_base_patch16_224_deepfake",
            "model_version": "v2",
            "manipulation_score": round(aggregated_score * 100, 2),
            "model_score": aggregated_score,
            "confidence_score": round(abs(aggregated_score - 0.5) * 200, 2),
            "risk_classification": risk_class,
            "verdict": verdict_legacy,
            "explanation": explanation,
            "findings": findings,
            "video_screening_limitations": [
                "Analyzes discrete sampled 2D video frames independently using a 2D image classifier (ViT-Base Patch16-224).",
                "Does NOT perform dedicated spatio-temporal deepfake detection (no 3D convolutions, recurrent RNN/LSTM states, or optical flow motion fields).",
                "Does not evaluate temporal blinking cadence, natural eye saccades, or audio-visual lip synchronization.",
                "Compressed video codecs (H.264/H.265) and streaming transcoding may introduce compression artifacts on individual frames."
            ],
            "processing_metadata": {
                "elapsed_ms": elapsed_ms,
                "resolution": f"{width}x{height}",
                "frames_analyzed": sampled_frame_count,
                "duration_seconds": round(duration_sec, 2),
                "device": "CPU"
            },
            "recommended_actions": recommended_actions,
            "disclaimer": (
                "FORENSIC DISCLAIMER: Frame-sampled video screening samples discrete frames and evaluates them individually "
                "using a 2D image classification model. It does not perform dedicated spatio-temporal deepfake detection. "
                "Scores represent provisional screening metrics and do NOT constitute certified legal proof of authenticity."
            ),
            "created_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        }

    finally:
        # Strictly purge temporary video file from disk
        if temp_video_path.exists():
            try:
                os.remove(temp_video_path)
            except Exception as e:
                logger.warning(f"Failed to remove temp video {temp_video_path}: {e}")


def generate_deepfake_evidence_report(record: Dict[str, Any]) -> str:
    """
    Generates a formal, printable plain-text Forensic Report with SHA-256 Integrity Checksum.
    Strictly avoids inaccurate claims of asymmetric digital signing.
    Clearly separates model output, heuristic observations, composite suspicion index, and provisional classification.
    """
    findings = record.get("findings", {})
    proc = record.get("processing_metadata", {})
    media_type = record.get("media_type", "image").upper()
    is_video = media_type == "VIDEO"

    report_lines = [
        "================================================================================",
        "     IDGUARD FORENSIC REPORT WITH SHA-256 INTEGRITY CHECKSUM — SYNTHETIC MEDIA ANALYSIS     ",
        "================================================================================",
        f"Report ID:                  {record.get('analysis_id', 'N/A')}",
        f"Generated At:               {time.strftime('%Y-%m-%d %H:%M:%S UTC', time.gmtime())}",
        f"Triage Classification:      {record.get('risk_classification', 'inconclusive').upper()} (Provisional Screening Thresholds)",
        f"Legacy Verdict:             {record.get('verdict', 'uncertain').upper()}",
        f"Composite Suspicion Index:  {record.get('manipulation_score', 0.0)} / 100 (Weighted 0–100 Screening Score)",
        f"Decision Margin:            {record.get('confidence_score', 0.0)}% (Distance from Boundary)",
        "--------------------------------------------------------------------------------",
        "MEDIA ATTRIBUTES & CRYPTOGRAPHIC INTEGRITY",
        "--------------------------------------------------------------------------------",
        f"Original Filename:          {record.get('file_name', 'Unknown')}",
        f"Media Evaluation Mode:      {media_type} (" + ("FRAME-SAMPLED VIDEO SCREENING" if is_video else "STILL IMAGE CLASSIFICATION") + ")",
        f"SHA-256 Digest:             {record.get('file_sha256', 'N/A')}",
        "Integrity Checksum Note:    Includes an immutable SHA-256 cryptographic digest of the ingested media asset for tamper-evident verification. This is NOT an asymmetric digital signature.",
        f"Resolution:                 {proc.get('resolution', 'N/A')}",
        f"Processing Time:            {proc.get('elapsed_ms', 0)} ms",
        f"Frames Sampled:             {proc.get('frames_analyzed', 1)} (" + ("Up to 25 uniformly sampled frames" if is_video else "Single image") + ")",
        "--------------------------------------------------------------------------------",
        "AI MODEL & FORENSIC SPECIFICATIONS",
        "--------------------------------------------------------------------------------",
        f"Primary Classifier:         {record.get('model_name', 'vit_base_patch16_224_deepfake')} (version {record.get('model_version', 'v2')})",
        "Classifier Backbone:        Vision Transformer (ViTForImageClassification / ViT-Base Patch16-224)",
        "Model Role:                 2D Spatial Image Classifier (Operates on single 224x224 RGB image frames)",
        f"Model Weights Checksum:     {VIT_EXPECTED_SHA256}",
        f"Model License:              {VIT_LICENSE}",
        f"Model Provenance:           {VIT_PROVENANCE}",
        "Training Data Transparency: Upstream model card describes training on a curated dataset of real faces and AI deepfake images. No primary evidence of FaceForensics++ training.",
        f"Screening Thresholds:       Provisional screening thresholds: Medium >= {Config.DEEPFAKE_MEDIUM_THRESHOLD:.2f}, High >= {Config.DEEPFAKE_HIGH_THRESHOLD:.2f}. No specific FAR claimed without empirical benchmark.",
        "--------------------------------------------------------------------------------",
        "ANALYTICAL DECOUPLING & FORENSIC OBSERVATIONS",
        "--------------------------------------------------------------------------------",
        "1. MODEL OUTPUT (ViT Softmax Confidence — Uncalibrated Score):",
    ]

    model_pred = findings.get("model_prediction", {})
    p_real = model_pred.get("p_realism", "N/A")
    p_fake = model_pred.get("p_deepfake", "N/A")
    raw_logits = model_pred.get("raw_logits", "N/A")
    report_lines.extend([
        f"   * P(Realism):            {p_real}",
        f"   * P(Deepfake):           {p_fake}",
        f"   * Raw Logits:            {raw_logits}",
        "   * Confidence Notice:     Softmax confidence reflects model internal distribution, NOT mathematically calibrated posterior probability.",
        "",
        "2. FORENSIC HEURISTICS (Empirical Observations — Not Independent Proof of Forgery):"
    ])

    forensics = findings.get("forensic_observations", {})
    spec = forensics.get("spectral_frequency", {})
    ela = forensics.get("compression_ela", {})
    bnd = forensics.get("boundary_consistency", {})
    meta = forensics.get("metadata_audit", {})

    report_lines.extend([
        f"   * 2D FFT Spectral Ratio:  {spec.get('high_frequency_energy_ratio', 'N/A')} (Anomaly: {spec.get('spectral_anomaly_detected', False)})",
        "     Limitation: Lossy compression, filters, or sensors create high-frequency variance; not conclusive proof of GANs.",
        f"   * ELA Compression Diff:   Mean={ela.get('ela_mean_difference', 'N/A')}, Std={ela.get('ela_std_difference', 'N/A')} (Anomaly: {ela.get('ela_anomaly_detected', False)})",
        "     Limitation: Multiple re-saves and contrast gradients naturally vary error surfaces; not proof of tampering.",
        f"   * Boundary Texture Ratio: {bnd.get('texture_ratio', 'N/A')} (Discontinuity: {bnd.get('boundary_discontinuity', False)})",
        "     Limitation: Shallow depth of field, portrait bokeh, or lighting alter texture ratios; not proof of face splicing.",
        f"   * Metadata Tags:          AI Markers: {meta.get('ai_generation_markers', [])} | Editor Markers: {meta.get('editor_post_processing_markers', [])}",
        "     Limitation: Photo editor software indicates graphic saving/cropping; it does NOT prove synthetic origin."
    ])

    if is_video:
        report_lines.extend([
            "",
            "--------------------------------------------------------------------------------",
            "FRAME-SAMPLED VIDEO SCREENING SPECIFICATIONS & LIMITATIONS",
            "--------------------------------------------------------------------------------",
            "Video Screening Method:     Frame-Sampled Video Screening (Discrete 2D frame extraction)",
            "Temporal Limitations:       Does NOT use 3D spatio-temporal convolutions, recurrent networks (RNN/LSTM), or optical flow.",
            "                            Does not track eye blinking cadence, natural head motion, or temporal flickering.",
            "Compression Impact:         H.264/H.265 compression macroblocks alter high-frequency spatial gradients on sampled frames."
        ])

        if "timeline" in findings:
            report_lines.extend([
                "",
                "--------------------------------------------------------------------------------",
                "SAMPLED FRAME TIMELINE BREAKDOWN",
                "--------------------------------------------------------------------------------",
                "Timestamp   | Frame # | Suspicion | Score | Face Detected | Spectral Anomaly"
            ])
            for fr in findings["timeline"]:
                ts_str = f"{fr['timestamp_sec']:.2f}s".ljust(11)
                fidx_str = str(fr["frame_index"]).ljust(7)
                susp_str = fr["suspicion"].upper().ljust(9)
                score_str = f"{fr['score']:.2f}".ljust(5)
                face_str = "Yes".ljust(13) if fr.get("face_detected") else "No".ljust(13)
                spec_str = "Yes" if fr.get("spectral_anomaly") else "No"
                report_lines.append(f"{ts_str} | {fidx_str} | {susp_str} | {score_str} | {face_str} | {spec_str}")

    report_lines.extend([
        "",
        "--------------------------------------------------------------------------------",
        "EXPLANATION & CAUSAL ATTRIBUTION",
        "--------------------------------------------------------------------------------",
        record.get("explanation", "No explanation recorded."),
        "",
        "RECOMMENDED ACTIONS:",
    ])

    for act in record.get("recommended_actions", []):
        report_lines.append(f"  * {act}")

    report_lines.extend([
        "",
        "================================================================================",
        "LEGAL & FORENSIC DISCLAIMER",
        "================================================================================",
        record.get("disclaimer", (
            "FORENSIC DISCLAIMER: Deepfake detection utilizes statistical pattern recognition and frequency "
            "domain heuristics. Scores represent an empirical manipulation suspicion index and do NOT constitute "
            "an absolute legal proof of authenticity. Model predictions must be evaluated alongside forensic context."
        )),
        "================================================================================"
    ])

    return "\n".join(report_lines)


#!/usr/bin/env python3
"""
IDGuard Model Weights Setup and SHA-256 Integrity Verification Script
Ensures all required ONNX models are present, uncorrupted, and cryptographically verified.

Models managed:
1. ViT-Base Deepfake Detector v2 (Quantized ONNX):
   - SHA-256: 3519c22b9695f99ddc00821228eeac91239065a90bfbdb4917858b3ec1dcfc42
   - Upstream: Hugging Face onnx-community/Deep-Fake-Detector-v2-Model-ONNX
   - License: Apache-2.0
2. OpenCV YuNet Face Detector (2023mar ONNX):
   - SHA-256: 8f2383e4dd3cfbb4553ea8718107fc0423210dc964f9f4280604804ed2552fa4
   - Upstream: OpenCV Zoo (face_detection_yunet)
   - License: MIT / Apache-2.0
3. OpenCV SFace Face Recognizer (2021dec ONNX):
   - SHA-256: 0ba9fbfa01b5270c96627c4ef784da859931e02f04419c829e83484087c34e79
   - Upstream: OpenCV Zoo (face_recognition_sface)
   - License: Apache-2.0
"""
import os
import sys
import hashlib
import urllib.request
from pathlib import Path

WEIGHTS_DIR = Path(__file__).resolve().parent.parent / "app" / "models" / "weights"

MODEL_REGISTRY = {
    "deepfake_detector_vit_v2_quantized.onnx": {
        "name": "Vision Transformer Deepfake Classifier (v2 Quantized)",
        "expected_sha256": "3519c22b9695f99ddc00821228eeac91239065a90bfbdb4917858b3ec1dcfc42",
        "url": "https://huggingface.co/onnx-community/Deep-Fake-Detector-v2-Model-ONNX/resolve/main/onnx/model_quantized.onnx",
        "license": "Apache-2.0",
        "size_mb": 83.29,
    },
    "face_detection_yunet_2023mar.onnx": {
        "name": "YuNet Face Detector (OpenCV Zoo)",
        "expected_sha256": "8f2383e4dd3cfbb4553ea8718107fc0423210dc964f9f4280604804ed2552fa4",
        "url": "https://github.com/opencv/opencv_zoo/raw/main/models/face_detection_yunet/face_detection_yunet_2023mar.onnx",
        "license": "MIT / Apache-2.0",
        "size_mb": 0.22,
    },
    "face_recognition_sface_2021dec.onnx": {
        "name": "SFace Face Recognizer (OpenCV Zoo)",
        "expected_sha256": "0ba9fbfa01b5270c96627c4ef784da859931e02f04419c829e83484087c34e79",
        "url": "https://github.com/opencv/opencv_zoo/raw/main/models/face_recognition_sface/face_recognition_sface_2021dec.onnx",
        "license": "Apache-2.0",
        "size_mb": 36.90,
    },
}


def calculate_sha256(filepath: Path) -> str:
    hasher = hashlib.sha256()
    with open(filepath, "rb") as f:
        while chunk := f.read(65536):
            hasher.update(chunk)
    return hasher.hexdigest()


def verify_or_download_models(download_missing: bool = True) -> bool:
    WEIGHTS_DIR.mkdir(parents=True, exist_ok=True)
    all_ok = True

    print("=" * 70)
    print(" IDGuard ONNX Model Weights Verifier & Setup")
    print(f" Target Directory: {WEIGHTS_DIR}")
    print("=" * 70)

    for filename, meta in MODEL_REGISTRY.items():
        filepath = WEIGHTS_DIR / filename
        print(f"\n[*] Checking {meta['name']} ({filename})...")
        print(f"    License: {meta['license']} | Expected Size: ~{meta['size_mb']:.2f} MB")

        if filepath.exists():
            actual_sha = calculate_sha256(filepath)
            if actual_sha == meta["expected_sha256"]:
                print(f"    [OK] File exists and matches expected SHA-256.")
                print(f"         Digest: {actual_sha}")
                continue
            else:
                print(f"    [WARN] Hash mismatch for existing file!")
                print(f"           Expected: {meta['expected_sha256']}")
                print(f"           Actual:   {actual_sha}")
                if not download_missing:
                    all_ok = False
                    continue
        elif not download_missing:
            print(f"    [FAIL] File missing and download disabled.")
            all_ok = False
            continue

        # Download path
        print(f"    [>] Downloading from {meta['url']}...")
        try:
            temp_path = filepath.with_suffix(".tmp")
            req = urllib.request.Request(
                meta["url"],
                headers={"User-Agent": "IDGuard-Model-Setup/1.0"}
            )
            with urllib.request.urlopen(req) as resp, open(temp_path, "wb") as out_f:
                total_bytes = 0
                while chunk := resp.read(65536):
                    out_f.write(chunk)
                    total_bytes += len(chunk)
                    if total_bytes % (5 * 1024 * 1024) == 0:
                        print(f"        ...downloaded {total_bytes / (1024*1024):.1f} MB", end="\r")
            print(f"\n    [+] Download complete ({total_bytes / (1024*1024):.2f} MB). Verifying SHA-256...")

            downloaded_sha = calculate_sha256(temp_path)
            if downloaded_sha != meta["expected_sha256"]:
                temp_path.unlink(missing_ok=True)
                raise ValueError(
                    f"SHA-256 mismatch after download! Expected {meta['expected_sha256']}, got {downloaded_sha}"
                )

            temp_path.replace(filepath)
            print(f"    [SUCCESS] Verified and installed {filename}")
        except Exception as e:
            print(f"    [ERROR] Failed to download/verify {filename}: {e}")
            all_ok = False

    print("\n" + "=" * 70)
    if all_ok:
        print(" [+] All model weights verified and operational.")
    else:
        print(" [-] One or more models failed verification!")
    print("=" * 70)
    return all_ok


if __name__ == "__main__":
    download = "--no-download" not in sys.argv
    success = verify_or_download_models(download_missing=download)
    sys.exit(0 if success else 1)


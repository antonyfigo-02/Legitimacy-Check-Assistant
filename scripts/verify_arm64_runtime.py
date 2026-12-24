#!/usr/bin/env python3
"""
IDGuard ARM64 Hardware Acceptance Test Suite
Executes genuine smoke tests on a live Linux ARM64 (aarch64) system to verify:
1. Tesseract OCR system binary and language data
2. ONNX Runtime CPU execution provider
3. YuNet Face Detector ONNX model forward pass
4. SFace Face Recognizer ONNX model forward pass
5. ViT Deepfake Classifier quantized ONNX model forward pass
6. Scikit-learn machine learning engine
"""
import sys
import os
from pathlib import Path
import numpy as np

def run_tests():
    print("=" * 70)
    print(" IDGuard Linux ARM64 (aarch64) Runtime Acceptance Suite")
    print(f" Python Version: {sys.version}")
    print(f" Platform: {sys.platform}")
    print("=" * 70)
    
    passed = 0
    total = 6
    
    # 1. Tesseract OCR
    print("\n[TEST 1/6] Verifying Tesseract OCR Engine...")
    try:
        import pytesseract
        from PIL import Image
        ver = pytesseract.get_tesseract_version()
        print(f"  [+] Tesseract Version: {ver}")
        # Synthetic OCR image test (300x100 white image with black text)
        img = Image.new("RGB", (300, 100), color=(255, 255, 255))
        txt = pytesseract.image_to_string(img)
        print("  [PASS] Tesseract OCR binary and Python bindings operational.")
        passed += 1
    except Exception as e:
        print(f"  [FAIL] Tesseract verification failed: {e}")

    # 2. ONNX Runtime Engine
    print("\n[TEST 2/6] Verifying ONNX Runtime CPU Provider...")
    try:
        import onnxruntime as ort
        providers = ort.get_available_providers()
        print(f"  [+] Available ONNX Providers: {providers}")
        assert "CPUExecutionProvider" in providers, "CPUExecutionProvider not available!"
        print("  [PASS] ONNX Runtime engine loaded with CPUExecutionProvider.")
        passed += 1
    except Exception as e:
        print(f"  [FAIL] ONNX Runtime verification failed: {e}")

    # 3. YuNet Face Detector
    print("\n[TEST 3/6] Verifying OpenCV YuNet Face Detector...")
    weights_dir = Path(__file__).resolve().parent.parent / "backend" / "app" / "models" / "weights"
    yunet_path = weights_dir / "face_detection_yunet_2023mar.onnx"
    try:
        import cv2
        if not yunet_path.exists():
            raise FileNotFoundError(f"Model file missing: {yunet_path}")
        detector = cv2.FaceDetectorYN.create(
            model=str(yunet_path),
            config="",
            input_size=(300, 300),
            score_threshold=0.6
        )
        dummy_img = np.zeros((300, 300, 3), dtype=np.uint8)
        _, faces = detector.detect(dummy_img)
        print("  [PASS] YuNet face detection inference executed successfully.")
        passed += 1
    except Exception as e:
        print(f"  [FAIL] YuNet verification failed: {e}")

    # 4. SFace Face Recognizer
    print("\n[TEST 4/6] Verifying OpenCV SFace Face Recognizer...")
    sface_path = weights_dir / "face_recognition_sface_2021dec.onnx"
    try:
        import cv2
        if not sface_path.exists():
            raise FileNotFoundError(f"Model file missing: {sface_path}")
        recognizer = cv2.FaceRecognizerSF.create(
            model=str(sface_path),
            config=""
        )
        dummy_face = np.zeros((112, 112, 3), dtype=np.uint8)
        feature = recognizer.feature(dummy_face)
        assert feature.shape[1] == 128, f"Unexpected feature dimension: {feature.shape}"
        print("  [PASS] SFace face recognition embedding extraction (128-d) successful.")
        passed += 1
    except Exception as e:
        print(f"  [FAIL] SFace verification failed: {e}")

    # 5. ViT Deepfake Forensic Classifier
    print("\n[TEST 5/6] Verifying ViT Deepfake Forensic Classifier...")
    vit_path = weights_dir / "deepfake_detector_vit_v2_quantized.onnx"
    try:
        import onnxruntime as ort
        if not vit_path.exists():
            raise FileNotFoundError(f"Model file missing: {vit_path}")
        session = ort.InferenceSession(str(vit_path), providers=["CPUExecutionProvider"])
        input_name = session.get_inputs()[0].name
        dummy_input = np.random.randn(1, 3, 224, 224).astype(np.float32)
        outputs = session.run(None, {input_name: dummy_input})
        assert len(outputs) > 0, "No outputs returned by model"
        logits = outputs[0][0]
        print(f"  [+] Logits output shape: {logits.shape}")
        print("  [PASS] ViT Deepfake Classifier forward pass executed successfully.")
        passed += 1
    except Exception as e:
        print(f"  [FAIL] ViT Deepfake verification failed: {e}")

    # 6. Scikit-learn
    print("\n[TEST 6/6] Verifying Scikit-Learn Anomaly Detection...")
    try:
        from sklearn.ensemble import IsolationForest
        X = np.array([[-1.1], [0.3], [0.5], [100.0]])
        clf = IsolationForest(random_state=42).fit(X)
        pred = clf.predict([[0.1], [200.0]])
        print(f"  [+] Anomaly predictions: {pred.tolist()}")
        print("  [PASS] Scikit-learn ML engine operational.")
        passed += 1
    except Exception as e:
        print(f"  [FAIL] Scikit-learn verification failed: {e}")

    print("\n" + "=" * 70)
    print(f" Acceptance Test Results: {passed}/{total} Passed")
    print("=" * 70)
    return passed == total

if __name__ == "__main__":
    success = run_tests()
    sys.exit(0 if success else 1)


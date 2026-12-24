"""
Comprehensive Unit and Integration Tests for IDGuard Biometric Face Verification Engine (Module 02).
Tests 1:1 facial comparison, consent enforcement, magic byte validation, dimension constraints,
optical quality assessment (blur, lighting, contrast, face count), calibrated SFace decision thresholds,
liveness disclaimer transparency, MySQL persistence, cross-user isolation, and Right-to-Erasure.

Uses deterministic synthetic test images and deterministic face detector/recognizer stubs
so all tests execute cleanly without real/copyrighted face photographs.
"""
import hashlib
import io
import numpy as np
import cv2
import pytest
from PIL import Image

from app.db import get_db_context
from app.services import face_service


# -----------------------------------------------------------------------------
# DETERMINISTIC SYNTHETIC IMAGE & BIOMETRIC FIXTURE HELPERS
# -----------------------------------------------------------------------------
def _generate_synthetic_jpeg(seed: int, size: tuple = (240, 240), blur: bool = False, blank: bool = False) -> bytes:
    """
    Generates a deterministic in-memory JPEG image without real portraits.
    Sharp synthetic patterns yield realistic Laplacian variance (> 150) and contrast
    for authentic OpenCV optical quality checks; blur=True yields Laplacian variance < 50.
    """
    w, h = size
    if blank:
        arr = np.full((h, w, 3), 185, dtype=np.uint8)
    elif blur:
        rng = np.random.default_rng(seed)
        arr = rng.integers(15, 55, size=(h, w, 3), dtype=np.uint8)
        cv2.ellipse(arr, (w // 2, h // 2), (w // 4, h // 3), 0, 0, 360, (48, 42, 38), -1)
        arr = cv2.GaussianBlur(arr, (55, 55), sigmaX=18.0, sigmaY=18.0)
    else:
        rng = np.random.default_rng(seed)
        arr = rng.integers(55, 205, size=(h, w, 3), dtype=np.uint8)
        # Draw structured high-contrast synthetic oval/landmark geometry
        cv2.rectangle(arr, (20, 20), (w - 20, h - 20), (210, 220, 230), 2)
        cv2.ellipse(arr, (w // 2, h // 2), (w // 4, h // 3), 0, 0, 360, (190, 170, 155), -1)
        cv2.circle(arr, (w // 2 - 22, h // 2 - 18), 8, (40, 45, 55), -1)
        cv2.circle(arr, (w // 2 + 22, h // 2 - 18), 8, (40, 45, 55), -1)
        cv2.line(arr, (w // 2 - 16, h // 2 + 26), (w // 2 + 16, h // 2 + 26), (70, 50, 50), 3)

    rgb = cv2.cvtColor(arr, cv2.COLOR_BGR2RGB)
    img = Image.fromarray(rgb)
    buf = io.BytesIO()
    img.save(buf, format="JPEG", quality=92)
    return buf.getvalue()


def _decoded_frame_digest(jpeg_bytes: bytes) -> str:
    """Computes SHA-256 over the decoded BGR pixel buffer seen by face_service."""
    arr = np.frombuffer(jpeg_bytes, np.uint8)
    bgr = cv2.imdecode(arr, cv2.IMREAD_COLOR)
    return hashlib.sha256(bgr.tobytes()).hexdigest()


def _make_face_row(x: float = 60.0, y: float = 40.0, w: float = 120.0, h: float = 140.0, conf: float = 0.96) -> np.ndarray:
    """Constructs a 15-element YuNet detection row [bbox(4), landmarks(10), score(1)]."""
    return np.array([
        x, y, w, h,
        x + 0.30 * w, y + 0.35 * h,  # right eye
        x + 0.70 * w, y + 0.35 * h,  # left eye
        x + 0.50 * w, y + 0.55 * h,  # nose tip
        x + 0.35 * w, y + 0.78 * h,  # right mouth corner
        x + 0.65 * w, y + 0.78 * h,  # left mouth corner
        conf,
    ], dtype=np.float32)


def _unit_embedding(seed: int) -> np.ndarray:
    """Returns a deterministic normalized (1, 128) float32 embedding vector."""
    rng = np.random.default_rng(seed)
    vec = rng.normal(0.0, 1.0, size=(1, 128)).astype(np.float32)
    vec /= np.linalg.norm(vec)
    return vec


class SyntheticFaceDetector:
    """Deterministic OpenCV FaceDetectorYN-compatible stub keyed by decoded image digest."""

    def __init__(self, detection_map: dict):
        self.detection_map = detection_map
        self.input_size = (320, 320)

    def setInputSize(self, size):
        self.input_size = size

    def detect(self, bgr_img: np.ndarray):
        digest = hashlib.sha256(bgr_img.tobytes()).hexdigest()
        faces = self.detection_map.get(digest)
        return (1 if faces is not None else 0), faces


class SyntheticFaceRecognizer:
    """Deterministic OpenCV FaceRecognizerSF-compatible stub performing real cosine & L2 math."""

    def __init__(self, embedding_map: dict):
        self.embedding_map = embedding_map

    def alignCrop(self, bgr_img: np.ndarray, face_row: np.ndarray) -> dict:
        digest = hashlib.sha256(bgr_img.tobytes()).hexdigest()
        return {"digest": digest, "face": face_row}

    def feature(self, aligned_face: dict) -> np.ndarray:
        return self.embedding_map[aligned_face["digest"]]

    def match(self, feat1: np.ndarray, feat2: np.ndarray, metric: int) -> float:
        v1 = feat1.flatten().astype(np.float64)
        v2 = feat2.flatten().astype(np.float64)
        if metric == cv2.FaceRecognizerSF_FR_COSINE:
            denom = (np.linalg.norm(v1) * np.linalg.norm(v2)) or 1.0
            return float(np.dot(v1, v2) / denom)
        return float(np.linalg.norm(v1 - v2))


def register_and_login(client, email: str, name: str = "Test User") -> str:
    """Helper to register and log in a user, returning the CSRF token."""
    client.post("/api/v1/auth/register", json={
        "full_name": name,
        "email": email,
        "password": "SecurePassword123!@#",
        "confirm_password": "SecurePassword123!@#"
    })
    login_res = client.post("/api/v1/auth/login", json={
        "email": email,
        "password": "SecurePassword123!@#"
    })
    return login_res.get_json()["data"]["csrf_token"]


def test_face_model_status_public_endpoint(client):
    """Verifies that the /model-status endpoint returns model provenance and hashes."""
    res = client.get("/api/v1/face/model-status")
    assert res.status_code == 200
    data = res.get_json()["data"]
    assert data["ready"] is True
    assert data["calibrated_threshold"] == 0.363

    yunet = data["yunet"]
    assert yunet["available"] is True
    assert yunet["sha256_match"] is True
    assert "YuNet" in yunet["model_name"]
    assert "Apache" in yunet["license"] or "MIT" in yunet["license"]

    sface = data["sface"]
    assert sface["available"] is True
    assert sface["sha256_match"] is True
    assert "SFace" in sface["model_name"]
    assert "Apache-2.0" in sface["license"]


def test_verify_unauthenticated_returns_401(client):
    """Verifies that unauthenticated requests to /verify are rejected with 401."""
    res = client.post("/api/v1/face/verify")
    assert res.status_code == 401
    assert "Authentication session required" in res.get_json()["message"]


def test_verify_missing_csrf_returns_403(client):
    """Verifies that authenticated requests without CSRF token header return 403."""
    email = "csrf_face_test@idguard.local"
    register_and_login(client, email)

    res = client.post("/api/v1/face/verify")
    assert res.status_code == 403
    assert "X-CSRF-Token" in res.get_json()["message"]


def test_verify_missing_consent_rejected(client):
    """Verifies that requests without explicit user consent are rejected with 400."""
    email = "noconsent_user@idguard.local"
    csrf = register_and_login(client, email)

    doc_bytes = _generate_synthetic_jpeg(seed=101)
    selfie_bytes = _generate_synthetic_jpeg(seed=102)

    res = client.post(
        "/api/v1/face/verify",
        data={
            "document_portrait": (io.BytesIO(doc_bytes), "doc.jpg"),
            "selfie_image": (io.BytesIO(selfie_bytes), "selfie.jpg"),
            "has_consent": "false"
        },
        content_type="multipart/form-data",
        headers={"X-CSRF-Token": csrf}
    )
    assert res.status_code == 400
    assert "Explicit user consent is mandatory" in res.get_json()["message"]


def test_verify_missing_files_rejected(client):
    """Verifies that requests missing either required image return 400."""
    email = "missingfiles_user@idguard.local"
    csrf = register_and_login(client, email)

    doc_bytes = _generate_synthetic_jpeg(seed=101)

    res = client.post(
        "/api/v1/face/verify",
        data={
            "document_portrait": (io.BytesIO(doc_bytes), "doc.jpg"),
            "has_consent": "true"
        },
        content_type="multipart/form-data",
        headers={"X-CSRF-Token": csrf}
    )
    assert res.status_code == 400
    assert "Both 'document_portrait' and 'selfie_image' files must be provided" in res.get_json()["message"]


def test_verify_unsupported_format_rejected(client):
    """Verifies that non-image formats like .txt or .pdf are rejected with 422."""
    email = "unsupported_fmt_user@idguard.local"
    csrf = register_and_login(client, email)

    res = client.post(
        "/api/v1/face/verify",
        data={
            "document_portrait": (io.BytesIO(b"Not an image"), "doc.txt"),
            "selfie_image": (io.BytesIO(b"Not an image"), "selfie.txt"),
            "has_consent": "true"
        },
        content_type="multipart/form-data",
        headers={"X-CSRF-Token": csrf}
    )
    assert res.status_code == 422
    assert "Unsupported format" in res.get_json()["message"]


def test_verify_magic_byte_mismatch_rejected(client):
    """Verifies that spoofed extensions with mismatched file signatures return 422."""
    email = "magic_spoof_user@idguard.local"
    csrf = register_and_login(client, email)

    fake_jpeg = b"THIS IS NOT A VALID JPEG MAGIC BYTE STREAM"
    valid_selfie = _generate_synthetic_jpeg(seed=102)

    res = client.post(
        "/api/v1/face/verify",
        data={
            "document_portrait": (io.BytesIO(fake_jpeg), "spoofed.jpg"),
            "selfie_image": (io.BytesIO(valid_selfie), "selfie.jpg"),
            "has_consent": "true"
        },
        content_type="multipart/form-data",
        headers={"X-CSRF-Token": csrf}
    )
    assert res.status_code == 422
    assert "File signature mismatch" in res.get_json()["message"]


def test_verify_sub_100px_image_rejected(client):
    """Verifies that images smaller than 100x100 pixels return 422."""
    email = "tiny_image_user@idguard.local"
    csrf = register_and_login(client, email)

    tiny = Image.new("RGB", (50, 50), color="white")
    tiny_buf = io.BytesIO()
    tiny.save(tiny_buf, format="PNG")
    tiny_bytes = tiny_buf.getvalue()

    valid_selfie = _generate_synthetic_jpeg(seed=102)

    res = client.post(
        "/api/v1/face/verify",
        data={
            "document_portrait": (io.BytesIO(tiny_bytes), "tiny.png"),
            "selfie_image": (io.BytesIO(valid_selfie), "selfie.jpg"),
            "has_consent": "true"
        },
        content_type="multipart/form-data",
        headers={"X-CSRF-Token": csrf}
    )
    assert res.status_code == 422
    assert "Image dimensions" in res.get_json()["message"]
    assert "below the minimum required resolution" in res.get_json()["message"]


def _patch_synthetic_models(monkeypatch, detection_map: dict, embedding_map: dict):
    """Patches face_service.load_face_models with deterministic detection and matching stubs."""
    detector = SyntheticFaceDetector(detection_map)
    recognizer = SyntheticFaceRecognizer(embedding_map)
    monkeypatch.setattr(face_service, "load_face_models", lambda: (detector, recognizer))


def test_verify_matching_face_pair(client, monkeypatch):
    """
    Submits a deterministic matching synthetic pair.
    Verifies match_candidate outcome, cosine similarity >= 0.363, liveness notice, and landmarks.
    """
    email = "match_pair_user@idguard.local"
    csrf = register_and_login(client, email)

    doc_bytes = _generate_synthetic_jpeg(seed=201)
    selfie_bytes = _generate_synthetic_jpeg(seed=202)
    doc_digest = _decoded_frame_digest(doc_bytes)
    selfie_digest = _decoded_frame_digest(selfie_bytes)

    emb_a = _unit_embedding(1)
    # Construct closely aligned embedding (~0.92 cosine similarity)
    noise = _unit_embedding(2)
    emb_selfie = (0.92 * emb_a + 0.39 * noise).astype(np.float32)
    emb_selfie /= np.linalg.norm(emb_selfie)

    _patch_synthetic_models(
        monkeypatch,
        detection_map={
            doc_digest: np.array([_make_face_row()]),
            selfie_digest: np.array([_make_face_row()]),
        },
        embedding_map={
            doc_digest: emb_a,
            selfie_digest: emb_selfie,
        },
    )

    res = client.post(
        "/api/v1/face/verify",
        data={
            "document_portrait": (io.BytesIO(doc_bytes), "synthetic_id_portrait.jpg"),
            "selfie_image": (io.BytesIO(selfie_bytes), "synthetic_comparison.jpg"),
            "has_consent": "true",
            "consent_purpose": "identity_verification"
        },
        content_type="multipart/form-data",
        headers={"X-CSRF-Token": csrf}
    )

    assert res.status_code == 201
    body = res.get_json()
    assert body["status"] == "success"
    data = body["data"]

    # Decision Outcome
    assert data["decision_outcome"] == "match_candidate"
    assert data["verdict"] == "match"
    assert data["similarity_score"] >= 0.363
    assert data["threshold_used"] == 0.363

    # Transparent Liveness
    liveness = data["liveness"]
    assert liveness["status"] == "not_verified_still_image"
    assert liveness["score"] == 0.0
    assert "LIVENESS UNVERIFIED" in liveness["notice"]

    # Quality and Face Detection
    qa = data["quality_assessment"]
    assert qa["document_portrait"]["face_count"] == 1
    assert qa["document_portrait"]["face_detected"] is True
    assert len(qa["document_portrait"]["landmarks"]) == 5
    assert qa["selfie"]["face_count"] == 1
    assert qa["selfie"]["face_detected"] is True

    # Ephemeral Processing & Disclaimer
    assert data["is_ephemeral"] is True
    assert "BIOMETRIC DISCLAIMER" in data["disclaimer"]
    assert "CONSENT-FACE" in data["consent"]["reference"]


def test_verify_non_matching_face_pair(client, monkeypatch):
    """
    Submits a deterministic non-matching synthetic identity pair (orthogonal embeddings).
    Verifies no_match outcome and cosine similarity < 0.313.
    """
    email = "non_match_user@idguard.local"
    csrf = register_and_login(client, email)

    doc_bytes = _generate_synthetic_jpeg(seed=301)
    selfie_bytes = _generate_synthetic_jpeg(seed=302)
    doc_digest = _decoded_frame_digest(doc_bytes)
    selfie_digest = _decoded_frame_digest(selfie_bytes)

    emb_a = np.zeros((1, 128), dtype=np.float32)
    emb_a[0, 0] = 1.0
    emb_b = np.zeros((1, 128), dtype=np.float32)
    emb_b[0, 1] = 1.0

    _patch_synthetic_models(
        monkeypatch,
        detection_map={
            doc_digest: np.array([_make_face_row()]),
            selfie_digest: np.array([_make_face_row()]),
        },
        embedding_map={
            doc_digest: emb_a,
            selfie_digest: emb_b,
        },
    )

    res = client.post(
        "/api/v1/face/verify",
        data={
            "document_portrait": (io.BytesIO(doc_bytes), "person_a.jpg"),
            "selfie_image": (io.BytesIO(selfie_bytes), "person_b.jpg"),
            "has_consent": "true"
        },
        content_type="multipart/form-data",
        headers={"X-CSRF-Token": csrf}
    )

    assert res.status_code == 201
    data = res.get_json()["data"]
    assert data["decision_outcome"] == "no_match"
    assert data["verdict"] == "mismatch"
    assert data["similarity_score"] < 0.313


def test_verify_blurred_face_inconclusive(client, monkeypatch):
    """
    Submits a heavily blurred synthetic comparison image (real OpenCV Laplacian variance < 50).
    Verifies optical quality failure results in inconclusive verdict.
    """
    email = "blur_test_user@idguard.local"
    csrf = register_and_login(client, email)

    doc_bytes = _generate_synthetic_jpeg(seed=401, blur=False)
    blur_bytes = _generate_synthetic_jpeg(seed=402, blur=True)
    doc_digest = _decoded_frame_digest(doc_bytes)
    blur_digest = _decoded_frame_digest(blur_bytes)

    emb_same = _unit_embedding(10)
    _patch_synthetic_models(
        monkeypatch,
        detection_map={
            doc_digest: np.array([_make_face_row()]),
            blur_digest: np.array([_make_face_row()]),
        },
        embedding_map={
            doc_digest: emb_same,
            blur_digest: emb_same,
        },
    )

    res = client.post(
        "/api/v1/face/verify",
        data={
            "document_portrait": (io.BytesIO(doc_bytes), "sharp_id.jpg"),
            "selfie_image": (io.BytesIO(blur_bytes), "blurred_comparison.jpg"),
            "has_consent": "true"
        },
        content_type="multipart/form-data",
        headers={"X-CSRF-Token": csrf}
    )

    assert res.status_code == 201
    data = res.get_json()["data"]
    assert data["decision_outcome"] == "inconclusive"
    assert "low sharpness" in data["explanation"]
    assert data["quality_assessment"]["selfie"]["quality"]["is_blurry"] is True


def test_verify_zero_faces_inconclusive(client, monkeypatch):
    """
    Submits an image with zero detected faces (verified with blank frame & real YuNet zero-face behavior).
    Verifies that zero detected faces results in inconclusive verdict.
    """
    email = "zeroface_user@idguard.local"
    csrf = register_and_login(client, email)

    doc_bytes = _generate_synthetic_jpeg(seed=501)
    blank_bytes = _generate_synthetic_jpeg(seed=502, blank=True)
    doc_digest = _decoded_frame_digest(doc_bytes)

    # Confirm real YuNet detector finds 0 faces on the synthetic blank image
    real_detector, _ = face_service.load_face_models()
    blank_bgr = cv2.imdecode(np.frombuffer(blank_bytes, np.uint8), cv2.IMREAD_COLOR)
    real_detector.setInputSize((blank_bgr.shape[1], blank_bgr.shape[0]))
    _, real_blank_faces = real_detector.detect(blank_bgr)
    assert real_blank_faces is None or len(real_blank_faces) == 0

    emb = _unit_embedding(20)
    _patch_synthetic_models(
        monkeypatch,
        detection_map={doc_digest: np.array([_make_face_row()])},
        embedding_map={doc_digest: emb},
    )

    res = client.post(
        "/api/v1/face/verify",
        data={
            "document_portrait": (io.BytesIO(doc_bytes), "doc.jpg"),
            "selfie_image": (io.BytesIO(blank_bytes), "blank.jpg"),
            "has_consent": "true"
        },
        content_type="multipart/form-data",
        headers={"X-CSRF-Token": csrf}
    )

    assert res.status_code == 201
    data = res.get_json()["data"]
    assert data["decision_outcome"] == "inconclusive"
    assert data["quality_assessment"]["selfie"]["face_count"] == 0
    assert "No human face detected" in data["explanation"]


def test_verify_multi_faces_inconclusive(client, monkeypatch):
    """
    Submits an image where multiple faces are detected.
    Verifies that multiple detected faces results in inconclusive verdict.
    """
    email = "multiface_user@idguard.local"
    csrf = register_and_login(client, email)

    doc_bytes = _generate_synthetic_jpeg(seed=601)
    multi_bytes = _generate_synthetic_jpeg(seed=602, size=(480, 240))
    doc_digest = _decoded_frame_digest(doc_bytes)
    multi_digest = _decoded_frame_digest(multi_bytes)

    emb = _unit_embedding(30)
    _patch_synthetic_models(
        monkeypatch,
        detection_map={
            doc_digest: np.array([_make_face_row()]),
            multi_digest: np.array([
                _make_face_row(x=40.0, y=40.0, w=120.0, h=140.0),
                _make_face_row(x=280.0, y=40.0, w=120.0, h=140.0),
            ]),
        },
        embedding_map={
            doc_digest: emb,
            multi_digest: emb,
        },
    )

    res = client.post(
        "/api/v1/face/verify",
        data={
            "document_portrait": (io.BytesIO(doc_bytes), "doc.jpg"),
            "selfie_image": (io.BytesIO(multi_bytes), "group.jpg"),
            "has_consent": "true"
        },
        content_type="multipart/form-data",
        headers={"X-CSRF-Token": csrf}
    )

    assert res.status_code == 201
    data = res.get_json()["data"]
    assert data["decision_outcome"] == "inconclusive"
    assert data["quality_assessment"]["selfie"]["face_count"] > 1
    assert "Multiple faces" in data["explanation"]


def test_database_persistence_and_zero_template_retention(client, monkeypatch):
    """
    Verifies that verification metadata is saved in MySQL face_verifications,
    and explicitly verifies ZERO 128-d embeddings or raw images are stored.
    """
    email = "db_privacy_user@idguard.local"
    csrf = register_and_login(client, email)

    doc_bytes = _generate_synthetic_jpeg(seed=701)
    selfie_bytes = _generate_synthetic_jpeg(seed=702)
    doc_digest = _decoded_frame_digest(doc_bytes)
    selfie_digest = _decoded_frame_digest(selfie_bytes)

    emb = _unit_embedding(40)
    _patch_synthetic_models(
        monkeypatch,
        detection_map={
            doc_digest: np.array([_make_face_row()]),
            selfie_digest: np.array([_make_face_row()]),
        },
        embedding_map={
            doc_digest: emb,
            selfie_digest: emb,
        },
    )

    res = client.post(
        "/api/v1/face/verify",
        data={
            "document_portrait": (io.BytesIO(doc_bytes), "doc.jpg"),
            "selfie_image": (io.BytesIO(selfie_bytes), "selfie.jpg"),
            "has_consent": "true"
        },
        content_type="multipart/form-data",
        headers={"X-CSRF-Token": csrf}
    )
    assert res.status_code == 201
    verification_id = res.get_json()["data"]["id"]

    with client.application.app_context():
        with get_db_context() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT id, user_id, similarity_score, decision_outcome, is_ephemeral, quality_assessment "
                    "FROM face_verifications WHERE id = %s",
                    (verification_id,)
                )
                row = cur.fetchone()

                assert row is not None
                assert row["decision_outcome"] == "match_candidate"
                assert row["is_ephemeral"] == 1

                cur.execute("DESCRIBE face_verifications")
                columns = [c["Field"].lower() for c in cur.fetchall()]
                assert "embedding" not in columns
                assert "raw_image" not in columns
                assert "face_embedding" not in columns
                assert "feature_vector" not in columns


def test_cross_user_isolation_and_rbac(client, monkeypatch):
    """
    Verifies that User B cannot access User A's face verification record,
    cannot soft-delete User A's dossier, and history endpoints remain strictly isolated.
    """
    user_a_email = "user_a_face@idguard.local"
    csrf_a = register_and_login(client, user_a_email, name="User A")

    doc_bytes = _generate_synthetic_jpeg(seed=801)
    selfie_bytes = _generate_synthetic_jpeg(seed=802)
    doc_digest = _decoded_frame_digest(doc_bytes)
    selfie_digest = _decoded_frame_digest(selfie_bytes)

    emb = _unit_embedding(50)
    _patch_synthetic_models(
        monkeypatch,
        detection_map={
            doc_digest: np.array([_make_face_row()]),
            selfie_digest: np.array([_make_face_row()]),
        },
        embedding_map={
            doc_digest: emb,
            selfie_digest: emb,
        },
    )

    res_a = client.post(
        "/api/v1/face/verify",
        data={
            "document_portrait": (io.BytesIO(doc_bytes), "doc.jpg"),
            "selfie_image": (io.BytesIO(selfie_bytes), "selfie.jpg"),
            "has_consent": "true"
        },
        content_type="multipart/form-data",
        headers={"X-CSRF-Token": csrf_a}
    )
    verification_id_a = res_a.get_json()["data"]["id"]

    client.post("/api/v1/auth/logout", headers={"X-CSRF-Token": csrf_a})

    user_b_email = "user_b_face@idguard.local"
    csrf_b = register_and_login(client, user_b_email, name="User B")

    res_get = client.get(f"/api/v1/face/{verification_id_a}")
    assert res_get.status_code == 403
    assert "Access denied" in res_get.get_json()["message"]

    res_del = client.delete(
        f"/api/v1/face/{verification_id_a}",
        headers={"X-CSRF-Token": csrf_b}
    )
    assert res_del.status_code == 403
    assert "Access denied" in res_del.get_json()["message"]

    res_hist = client.get("/api/v1/face/history")
    assert res_hist.status_code == 200
    user_b_records = res_hist.get_json()["data"]
    assert len(user_b_records) == 0


def test_right_to_erasure_soft_delete(client, monkeypatch):
    """
    Tests soft-delete (Right to Erasure) on a face verification dossier.
    Verifies that the record is purged from active lookups and marked deleted in MySQL.
    """
    email = "erasure_face_user@idguard.local"
    csrf = register_and_login(client, email)

    doc_bytes = _generate_synthetic_jpeg(seed=901)
    selfie_bytes = _generate_synthetic_jpeg(seed=902)
    doc_digest = _decoded_frame_digest(doc_bytes)
    selfie_digest = _decoded_frame_digest(selfie_bytes)

    emb = _unit_embedding(60)
    _patch_synthetic_models(
        monkeypatch,
        detection_map={
            doc_digest: np.array([_make_face_row()]),
            selfie_digest: np.array([_make_face_row()]),
        },
        embedding_map={
            doc_digest: emb,
            selfie_digest: emb,
        },
    )

    res = client.post(
        "/api/v1/face/verify",
        data={
            "document_portrait": (io.BytesIO(doc_bytes), "doc.jpg"),
            "selfie_image": (io.BytesIO(selfie_bytes), "selfie.jpg"),
            "has_consent": "true"
        },
        content_type="multipart/form-data",
        headers={"X-CSRF-Token": csrf}
    )
    verification_id = res.get_json()["data"]["id"]

    hist_before = client.get("/api/v1/face/history").get_json()["data"]
    assert any(item["id"] == verification_id for item in hist_before)

    del_res = client.delete(
        f"/api/v1/face/{verification_id}",
        headers={"X-CSRF-Token": csrf}
    )
    assert del_res.status_code == 200
    assert "deleted" in del_res.get_json()["message"]

    get_after = client.get(f"/api/v1/face/{verification_id}")
    assert get_after.status_code == 404

    hist_after = client.get("/api/v1/face/history").get_json()["data"]
    assert not any(item["id"] == verification_id for item in hist_after)

    with client.application.app_context():
        with get_db_context() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT deleted_at FROM face_verifications WHERE id = %s",
                    (verification_id,)
                )
                row = cur.fetchone()
                assert row is not None
                assert row["deleted_at"] is not None

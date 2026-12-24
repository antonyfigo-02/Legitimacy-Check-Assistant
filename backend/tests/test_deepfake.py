"""
Comprehensive Unit and Integration Tests for IDGuard Deepfake & Synthetic Media Detection Engine (Module 03).
Verifies ViT-Base deepfake classification, 2D FFT spectral frequency analysis, Error Level Analysis (ELA),
facial boundary consistency, video decoding and bounded frame extraction, temporal statistics,
MySQL persistence, cross-user isolation, Right to Erasure, and signed evidence report downloads.
"""
import os
import io
import tempfile
import pytest
import numpy as np
import cv2
from PIL import Image

from app.db import get_db_context
from app.config import Config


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


def create_synthetic_image_bytes(width: int = 256, height: int = 256, format: str = "JPEG") -> bytes:
    """Generates synthetic image bytes with varied patterns."""
    arr = np.random.randint(60, 200, (height, width, 3), dtype=np.uint8)
    # Add a circular gradient simulating a face/object in the center
    cv2.circle(arr, (width // 2, height // 2), min(width, height) // 4, (220, 180, 150), -1)
    img = Image.fromarray(arr)
    buf = io.BytesIO()
    img.save(buf, format=format)
    return buf.getvalue()


def create_synthetic_video_bytes(num_frames: int = 20, fps: float = 10.0, width: int = 160, height: int = 160) -> bytes:
    """Generates synthetic MP4 video bytes using OpenCV VideoWriter."""
    fd, temp_path = tempfile.mkstemp(suffix=".mp4")
    os.close(fd)
    try:
        fourcc = cv2.VideoWriter_fourcc(*'mp4v')
        out = cv2.VideoWriter(temp_path, fourcc, fps, (width, height))
        for i in range(num_frames):
            frame = np.zeros((height, width, 3), dtype=np.uint8)
            # Add subtle moving circle
            cx = (width // 4 + i * 4) % width
            cy = height // 2
            cv2.circle(frame, (cx, cy), 30, (180, 150, 120), -1)
            out.write(frame)
        out.release()

        with open(temp_path, "rb") as f:
            video_bytes = f.read()
        return video_bytes
    finally:
        if os.path.exists(temp_path):
            os.remove(temp_path)


# ============================================================================
# PART 1: MODEL STATUS & DIAGNOSTICS
# ============================================================================

def test_deepfake_model_status_endpoint(client):
    """Verifies that /model-status returns 200, ViT model details, SHA-256 match, and resource guards."""
    res = client.get("/api/v1/deepfake/model-status")
    assert res.status_code == 200
    json_data = res.get_json()
    assert json_data["status"] == "success"
    data = json_data["data"]

    assert data["ready"] is True
    assert data["available"] is True

    model = data["model"]
    assert "ViT" in model["name"]
    assert model["sha256_match"] is True
    assert "3519c22b9695f99ddc00821228eeac91239065a90bfbdb4917858b3ec1dcfc42" == model["sha256"]
    assert "Apache-2.0" in model["license"]
    assert model["file_size_bytes"] == 87333629

    thresholds = data["thresholds"]
    assert thresholds["medium_suspicion"] == 0.40
    assert thresholds["high_suspicion"] == 0.70

    guards = data["resource_guards"]
    assert guards["max_image_size_bytes"] == 10 * 1024 * 1024
    assert guards["max_video_size_bytes"] == 50 * 1024 * 1024
    assert guards["max_video_duration_sec"] == 60
    assert guards["max_sampled_frames"] == 25


# ============================================================================
# PART 2: AUTHENTICATION, CSRF & INPUT VALIDATION
# ============================================================================

def test_analyze_unauthenticated_returns_401(client):
    """Verifies that unauthenticated requests to /analyze are rejected with 401."""
    img_bytes = create_synthetic_image_bytes()
    res = client.post(
        "/api/v1/deepfake/analyze",
        data={"media_file": (io.BytesIO(img_bytes), "test.jpg")},
        content_type="multipart/form-data"
    )
    assert res.status_code == 401
    assert "Authentication session required" in res.get_json()["message"]


def test_analyze_missing_csrf_returns_403(client):
    """Verifies that authenticated requests without CSRF token header return 403."""
    email = "csrf_deepfake_user@idguard.local"
    register_and_login(client, email)

    img_bytes = create_synthetic_image_bytes()
    res = client.post(
        "/api/v1/deepfake/analyze",
        data={"media_file": (io.BytesIO(img_bytes), "test.jpg")},
        content_type="multipart/form-data"
    )
    assert res.status_code == 403
    assert "X-CSRF-Token" in res.get_json()["message"]


def test_analyze_missing_file_returns_400(client):
    """Verifies that requests with no uploaded file return 400 Bad Request."""
    email = "missing_file_user@idguard.local"
    csrf = register_and_login(client, email)

    res = client.post(
        "/api/v1/deepfake/analyze",
        data={},
        content_type="multipart/form-data",
        headers={"X-CSRF-Token": csrf}
    )
    assert res.status_code == 400
    assert "A media file" in res.get_json()["message"]


def test_analyze_unsupported_format_returns_422(client):
    """Verifies that unsupported formats (e.g., .txt, .pdf) are rejected with 422."""
    email = "unsupported_fmt_user@idguard.local"
    csrf = register_and_login(client, email)

    res = client.post(
        "/api/v1/deepfake/analyze",
        data={"media_file": (io.BytesIO(b"Hello world"), "notes.txt")},
        content_type="multipart/form-data",
        headers={"X-CSRF-Token": csrf}
    )
    assert res.status_code == 422
    assert "Unsupported format" in res.get_json()["message"]


def test_analyze_magic_byte_mismatch_returns_422(client):
    """Verifies that text/spoofed files with a valid image extension fail magic byte validation."""
    email = "spoofed_file_user@idguard.local"
    csrf = register_and_login(client, email)

    res = client.post(
        "/api/v1/deepfake/analyze",
        data={"media_file": (io.BytesIO(b"Not an actual JPEG image stream"), "fake.jpg")},
        content_type="multipart/form-data",
        headers={"X-CSRF-Token": csrf}
    )
    assert res.status_code == 422
    assert "File signature mismatch" in res.get_json()["message"]


def test_analyze_sub_100px_image_returns_422(client):
    """Verifies that images smaller than 100x100 pixels are rejected with 422."""
    email = "tiny_image_user@idguard.local"
    csrf = register_and_login(client, email)

    tiny_bytes = create_synthetic_image_bytes(width=64, height=64)
    res = client.post(
        "/api/v1/deepfake/analyze",
        data={"media_file": (io.BytesIO(tiny_bytes), "tiny.jpg")},
        content_type="multipart/form-data",
        headers={"X-CSRF-Token": csrf}
    )
    assert res.status_code == 422
    assert "below minimum resolution" in res.get_json()["message"]


# ============================================================================
# PART 3: VALID IMAGE ANALYSIS
# ============================================================================

def test_analyze_valid_image_success(client):
    """Verifies complete end-to-end deepfake analysis on a valid JPEG image."""
    email = "image_analyze_user@idguard.local"
    csrf = register_and_login(client, email)

    img_bytes = create_synthetic_image_bytes(width=300, height=300, format="JPEG")
    res = client.post(
        "/api/v1/deepfake/analyze",
        data={"media_file": (io.BytesIO(img_bytes), "portrait.jpg")},
        content_type="multipart/form-data",
        headers={"X-CSRF-Token": csrf}
    )

    assert res.status_code == 201
    json_data = res.get_json()
    assert json_data["status"] == "success"
    data = json_data["data"]

    assert data["analysis_id"].startswith("df_img_")
    assert data["media_type"] == "image"
    assert data["file_name"] == "portrait.jpg"
    assert len(data["file_sha256"]) == 64
    assert 0 <= data["manipulation_score"] <= 100
    assert 0.0 <= data["model_score"] <= 1.0
    assert 0 <= data["confidence_score"] <= 100
    assert data["risk_classification"] in {"low_suspicion", "medium_suspicion", "high_suspicion", "inconclusive"}
    assert data["verdict"] in {"synthetic", "authentic", "uncertain"}

    # Verify findings structure
    findings = data["findings"]
    assert "model_prediction" in findings
    assert "forensic_observations" in findings
    assert "p_deepfake" in findings["model_prediction"]
    assert "p_realism" in findings["model_prediction"]

    forensics = findings["forensic_observations"]
    assert "spectral_frequency" in forensics
    assert "compression_ela" in forensics
    assert "boundary_consistency" in forensics
    assert "metadata_audit" in forensics

    # Verify recommended actions and legal disclaimer
    assert len(data["recommended_actions"]) > 0
    assert "disclaimer" in data
    assert "not constitute an absolute legal proof" in data["disclaimer"].lower()


# ============================================================================
# PART 4: VALID VIDEO ANALYSIS & TEMPORAL TIMELINE
# ============================================================================

def test_analyze_valid_video_success(client):
    """Verifies complete end-to-end deepfake analysis on a valid MP4 video clip."""
    email = "video_analyze_user@idguard.local"
    csrf = register_and_login(client, email)

    # 15 frames @ 10fps = 1.5 seconds video
    video_bytes = create_synthetic_video_bytes(num_frames=15, fps=10.0, width=160, height=160)
    res = client.post(
        "/api/v1/deepfake/analyze",
        data={"media_file": (io.BytesIO(video_bytes), "clip.mp4")},
        content_type="multipart/form-data",
        headers={"X-CSRF-Token": csrf}
    )

    assert res.status_code == 201
    json_data = res.get_json()
    assert json_data["status"] == "success"
    data = json_data["data"]

    assert data["analysis_id"].startswith("df_vid_")
    assert data["media_type"] == "video"
    assert data["file_name"] == "clip.mp4"
    assert 0 <= data["manipulation_score"] <= 100

    findings = data["findings"]
    assert "video_metadata" in findings
    assert "temporal_statistics" in findings
    assert "timeline" in findings

    # Check video metadata
    vmeta = findings["video_metadata"]
    assert vmeta["duration_seconds"] > 0
    assert vmeta["sampled_frames_count"] > 0
    assert vmeta["total_frames"] == 15

    # Check temporal statistics
    tstats = findings["temporal_statistics"]
    assert "mean_frame_score" in tstats
    assert "p75_frame_score" in tstats
    assert "max_frame_score" in tstats
    assert "temporal_variance_std" in tstats

    # Check timeline items
    timeline = findings["timeline"]
    assert len(timeline) == vmeta["sampled_frames_count"]
    first_frame = timeline[0]
    assert "frame_index" in first_frame
    assert "timestamp_sec" in first_frame
    assert "score" in first_frame
    assert first_frame["suspicion"] in {"low", "medium", "high"}


def test_analyze_oversized_video_duration_rejected(monkeypatch, client):
    """Verifies that videos exceeding the 60-second limit are rejected with 422."""
    email = "duration_limit_user@idguard.local"
    csrf = register_and_login(client, email)

    # Mock cv2.VideoCapture to simulate a 90-second video
    real_VideoCapture = cv2.VideoCapture

    class MockLongVideoCapture:
        def __init__(self, path):
            self.real_cap = real_VideoCapture(path)

        def isOpened(self):
            return True

        def get(self, propId):
            if propId == cv2.CAP_PROP_FRAME_COUNT:
                return 2700.0  # 90s * 30fps
            if propId == cv2.CAP_PROP_FPS:
                return 30.0
            if propId == cv2.CAP_PROP_FRAME_WIDTH:
                return 640.0
            if propId == cv2.CAP_PROP_FRAME_HEIGHT:
                return 480.0
            return self.real_cap.get(propId)

        def set(self, propId, val):
            return True

        def read(self):
            return True, np.zeros((480, 640, 3), dtype=np.uint8)

        def release(self):
            self.real_cap.release()

    monkeypatch.setattr(cv2, "VideoCapture", MockLongVideoCapture)

    video_bytes = create_synthetic_video_bytes(num_frames=5, fps=10.0)
    res = client.post(
        "/api/v1/deepfake/analyze",
        data={"media_file": (io.BytesIO(video_bytes), "long_clip.mp4")},
        content_type="multipart/form-data",
        headers={"X-CSRF-Token": csrf}
    )

    assert res.status_code == 422
    assert "exceeds maximum allowed limit of 60 seconds" in res.get_json()["message"]


# ============================================================================
# PART 5: DATABASE PERSISTENCE, USER ISOLATION & RIGHT TO ERASURE
# ============================================================================

def test_database_persistence_and_user_association(client):
    """Verifies that analysis record is stored in MySQL deepfake_analyses table with valid foreign key."""
    email = "db_persistence_user@idguard.local"
    csrf = register_and_login(client, email)

    img_bytes = create_synthetic_image_bytes()
    res = client.post(
        "/api/v1/deepfake/analyze",
        data={"media_file": (io.BytesIO(img_bytes), "sample.jpg")},
        content_type="multipart/form-data",
        headers={"X-CSRF-Token": csrf}
    )
    assert res.status_code == 201
    analysis_id = res.get_json()["data"]["analysis_id"]

    with client.application.app_context():
        with get_db_context() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT * FROM deepfake_analyses WHERE analysis_id = %s", (analysis_id,))
                row = cur.fetchone()
                assert row is not None
                assert row["media_type"] == "image"
                assert row["file_name"] == "sample.jpg"
                assert row["deleted_at"] is None
                assert row["model_name"] is not None


def test_cross_user_isolation_and_rbac(client):
    """Verifies that User B cannot access, list, or delete User A's deepfake dossier."""
    # User A analyzes an image
    email_a = "user_a_deepfake@idguard.local"
    csrf_a = register_and_login(client, email_a)
    img_bytes = create_synthetic_image_bytes()

    res_a = client.post(
        "/api/v1/deepfake/analyze",
        data={"media_file": (io.BytesIO(img_bytes), "user_a_secret.jpg")},
        content_type="multipart/form-data",
        headers={"X-CSRF-Token": csrf_a}
    )
    assert res_a.status_code == 201
    dossier_id = res_a.get_json()["data"]["analysis_id"]

    # User B registers and logs in
    email_b = "user_b_deepfake@idguard.local"
    csrf_b = register_and_login(client, email_b)

    # User B checks history -> should NOT contain User A's dossier
    res_b_history = client.get("/api/v1/deepfake/history")
    assert res_b_history.status_code == 200
    b_records = res_b_history.get_json()["data"]
    assert all(r["analysis_id"] != dossier_id for r in b_records)

    # User B attempts to GET User A's dossier directly -> 403 Forbidden
    res_b_get = client.get(f"/api/v1/deepfake/{dossier_id}")
    assert res_b_get.status_code == 403
    assert "Access denied" in res_b_get.get_json()["message"]

    # User B attempts to DELETE User A's dossier -> 403 Forbidden
    res_b_delete = client.delete(
        f"/api/v1/deepfake/{dossier_id}",
        headers={"X-CSRF-Token": csrf_b}
    )
    assert res_b_delete.status_code == 403


def test_right_to_erasure_soft_delete(client):
    """Verifies soft-deletion of deepfake dossier, subsequent 404, and DB deleted_at update."""
    email = "erasure_user@idguard.local"
    csrf = register_and_login(client, email)

    img_bytes = create_synthetic_image_bytes()
    res = client.post(
        "/api/v1/deepfake/analyze",
        data={"media_file": (io.BytesIO(img_bytes), "to_delete.jpg")},
        content_type="multipart/form-data",
        headers={"X-CSRF-Token": csrf}
    )
    assert res.status_code == 201
    dossier_id = res.get_json()["data"]["analysis_id"]

    # Delete dossier
    del_res = client.delete(
        f"/api/v1/deepfake/{dossier_id}",
        headers={"X-CSRF-Token": csrf}
    )
    assert del_res.status_code == 200
    assert "deleted" in del_res.get_json()["message"]

    # Subsequent GET must return 404
    get_res = client.get(f"/api/v1/deepfake/{dossier_id}")
    assert get_res.status_code == 404

    # Direct DB inspection confirms soft-deletion (deleted_at is set)
    with client.application.app_context():
        with get_db_context() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT deleted_at FROM deepfake_analyses WHERE analysis_id = %s", (dossier_id,))
                row = cur.fetchone()
                assert row is not None
                assert row["deleted_at"] is not None


# ============================================================================
# PART 6: EVIDENCE REPORT DOWNLOAD & TEMP FILE CLEANUP
# ============================================================================

def test_download_evidence_report(client):
    """Verifies that /<target_id>/report returns a downloadable text report with SHA-256 and forensic breakdown."""
    email = "report_user@idguard.local"
    csrf = register_and_login(client, email)

    img_bytes = create_synthetic_image_bytes()
    res = client.post(
        "/api/v1/deepfake/analyze",
        data={"media_file": (io.BytesIO(img_bytes), "evidence.jpg")},
        content_type="multipart/form-data",
        headers={"X-CSRF-Token": csrf}
    )
    assert res.status_code == 201
    dossier_id = res.get_json()["data"]["analysis_id"]

    # Download evidence report
    rep_res = client.get(f"/api/v1/deepfake/{dossier_id}/report")
    assert rep_res.status_code == 200
    assert "text/plain" in rep_res.headers["Content-Type"]
    assert f"IDGuard-Deepfake-Report-{dossier_id}.txt" in rep_res.headers["Content-Disposition"]

    content = rep_res.get_data(as_text=True)
    assert "IDGUARD FORENSIC REPORT WITH SHA-256 INTEGRITY CHECKSUM" in content
    assert dossier_id in content
    assert "SHA-256 Digest" in content
    assert "AI MODEL & FORENSIC SPECIFICATIONS" in content
    assert "LEGAL & FORENSIC DISCLAIMER" in content


def test_temp_file_cleanup_after_video_analysis(client):
    """Verifies that no temporary video files remain in deepfake_temp storage after analysis."""
    email = "temp_cleanup_user@idguard.local"
    csrf = register_and_login(client, email)

    temp_dir = Config.DEEPFAKE_TEMP_STORAGE_DIR
    os.makedirs(temp_dir, exist_ok=True)
    initial_files = set(os.listdir(temp_dir))

    video_bytes = create_synthetic_video_bytes(num_frames=10, fps=10.0)
    res = client.post(
        "/api/v1/deepfake/analyze",
        data={"media_file": (io.BytesIO(video_bytes), "temp_check.mp4")},
        content_type="multipart/form-data",
        headers={"X-CSRF-Token": csrf}
    )
    assert res.status_code == 201

    post_files = set(os.listdir(temp_dir))
    new_files = post_files - initial_files
    # All temporary video clips must be unlinked/removed
    assert len(new_files) == 0, f"Leaked temporary files found: {new_files}"


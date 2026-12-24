"""
Unit and integration tests for IDGuard Document Verification & Real OCR Engine (Module 01).
Tests upload validation, magic bytes, MIME types, oversized/empty files, page limits,
image dimension limits, native PDF stream priority, scanned PDF rasterization,
Tesseract OCR fallback, field consistency, suspicious metadata distinction, RBAC,
database persistence, and cryptographic integrity checksum reports.
"""
import io
import pytest
from unittest.mock import patch
from PIL import Image, PngImagePlugin
import pypdf
from pypdf.generic import NameObject, DictionaryObject, DecodedStreamObject
from app.db import get_db_context
from app.services.document_service import (
    check_tesseract_availability,
    get_tesseract_command,
    MAX_DOCUMENT_PAGES
)


def create_synthetic_pdf(text_content: str, metadata: dict = None, num_pages: int = 1) -> bytes:
    """Helper to generate a valid in-memory PDF byte stream with text and metadata."""
    writer = pypdf.PdfWriter()

    for page_num in range(num_pages):
        page = writer.add_blank_page(width=612, height=792)
        lines = [line.strip() for line in text_content.split("\n") if line.strip()]
        stream_lines = ["BT", "/F1 12 Tf", "50 720 Td", "16 TL"]
        for line in lines:
            clean = line.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
            stream_lines.append(f"({clean}) '")
        stream_lines.append("ET")
        content = "\n".join(stream_lines).encode("latin1")

        stream = DecodedStreamObject()
        stream.set_data(content)
        page[NameObject("/Contents")] = writer._add_object(stream)

        font_dict = DictionaryObject({
            NameObject("/Type"): NameObject("/Font"),
            NameObject("/Subtype"): NameObject("/Type1"),
            NameObject("/BaseFont"): NameObject("/Helvetica"),
        })
        page[NameObject("/Resources")] = DictionaryObject({
            NameObject("/Font"): DictionaryObject({
                NameObject("/F1"): writer._add_object(font_dict)
            })
        })

    if metadata:
        clean_meta = {f"/{k}": v for k, v in metadata.items()}
        writer.add_metadata(clean_meta)

    buf = io.BytesIO()
    writer.write(buf)
    return buf.getvalue()


def create_scanned_pdf_without_text(num_pages: int = 1) -> bytes:
    """Helper to generate a scanned PDF containing pure raster blank pages with zero text stream."""
    writer = pypdf.PdfWriter()
    for _ in range(num_pages):
        writer.add_blank_page(width=612, height=792)
    buf = io.BytesIO()
    writer.write(buf)
    return buf.getvalue()


def create_synthetic_image(format_name: str = "PNG", metadata: dict = None, size: tuple = (640, 480)) -> bytes:
    """Helper to generate a valid in-memory image byte stream with optional metadata."""
    img = Image.new("RGB", size, color=(245, 245, 248))
    buf = io.BytesIO()

    if format_name.upper() == "PNG" and metadata:
        pnginfo = PngImagePlugin.PngInfo()
        for k, v in metadata.items():
            pnginfo.add_text(k, str(v))
        img.save(buf, format="PNG", pnginfo=pnginfo)
    else:
        img.save(buf, format=format_name)

    return buf.getvalue()


# -----------------------------------------------------------------------------
# 1. PROFILE & TESSERACT STATUS ENDPOINT TESTS
# -----------------------------------------------------------------------------
def test_get_document_profiles(client):
    res = client.get("/api/v1/documents/profiles")
    assert res.status_code == 200
    data = res.get_json()["data"]
    assert "identity" in data
    assert "educational" in data
    assert "supporting" in data
    assert "passport" in data["identity"]["types"]


def test_get_ocr_engine_status(client):
    res = client.get("/api/v1/documents/ocr-status")
    assert res.status_code == 200
    data = res.get_json()["data"]
    assert "available" in data
    if data["available"]:
        assert data["version"] is not None
        assert data["path"] is not None
        assert data.get("instructions") is None
    else:
        assert data.get("instructions") is not None
        assert "Windows" in data["instructions"]
        assert "https://github.com/UB-Mannheim/tesseract/wiki" in data["instructions"]


def test_unauthenticated_verify_returns_401(client):
    pdf_bytes = create_synthetic_pdf("Sample text")
    res = client.post(
        "/api/v1/documents/verify",
        data={"file": (io.BytesIO(pdf_bytes), "doc.pdf")},
        content_type="multipart/form-data"
    )
    assert res.status_code == 401
    assert res.get_json()["error"] == "Unauthorized"


def test_verify_empty_file_rejected(client):
    email = "empty_doc@idguard.local"
    client.post("/api/v1/auth/register", json={
        "full_name": "Doc User",
        "email": email,
        "password": "Password123!@#",
        "confirm_password": "Password123!@#"
    })
    login_res = client.post("/api/v1/auth/login", json={"email": email, "password": "Password123!@#"})
    csrf_token = login_res.get_json()["data"]["csrf_token"]

    res = client.post(
        "/api/v1/documents/verify",
        data={"file": (io.BytesIO(b""), "empty.pdf")},
        content_type="multipart/form-data",
        headers={"X-CSRF-Token": csrf_token}
    )
    assert res.status_code == 422
    assert "empty" in res.get_json()["message"]


def test_verify_unsupported_format_rejected(client):
    email = "format_user@idguard.local"
    client.post("/api/v1/auth/register", json={
        "full_name": "Doc User",
        "email": email,
        "password": "Password123!@#",
        "confirm_password": "Password123!@#"
    })
    login_res = client.post("/api/v1/auth/login", json={"email": email, "password": "Password123!@#"})
    csrf_token = login_res.get_json()["data"]["csrf_token"]

    res = client.post(
        "/api/v1/documents/verify",
        data={"file": (io.BytesIO(b"Hello world text file"), "notes.txt")},
        content_type="multipart/form-data",
        headers={"X-CSRF-Token": csrf_token}
    )
    assert res.status_code == 422
    assert "Unsupported file format" in res.get_json()["message"]


def test_verify_signature_mismatch_rejected(client):
    email = "sig_user@idguard.local"
    client.post("/api/v1/auth/register", json={
        "full_name": "Sig User",
        "email": email,
        "password": "Password123!@#",
        "confirm_password": "Password123!@#"
    })
    login_res = client.post("/api/v1/auth/login", json={"email": email, "password": "Password123!@#"})
    csrf_token = login_res.get_json()["data"]["csrf_token"]

    fake_pdf = b"NOT_A_REAL_PDF_HEADER_JUST_RANDOM_TEXT"
    res = client.post(
        "/api/v1/documents/verify",
        data={"file": (io.BytesIO(fake_pdf), "malicious_fake.pdf")},
        content_type="multipart/form-data",
        headers={"X-CSRF-Token": csrf_token}
    )
    assert res.status_code == 422
    assert "File signature mismatch" in res.get_json()["message"]


def test_verify_oversized_file_rejected(client):
    email = "oversize_user@idguard.local"
    client.post("/api/v1/auth/register", json={
        "full_name": "Oversize User",
        "email": email,
        "password": "Password123!@#",
        "confirm_password": "Password123!@#"
    })
    login_res = client.post("/api/v1/auth/login", json={"email": email, "password": "Password123!@#"})
    csrf_token = login_res.get_json()["data"]["csrf_token"]

    huge_pdf = b"%PDF-1.4\n" + (b"0" * (11 * 1024 * 1024))
    res = client.post(
        "/api/v1/documents/verify",
        data={"file": (io.BytesIO(huge_pdf), "huge.pdf")},
        content_type="multipart/form-data",
        headers={"X-CSRF-Token": csrf_token}
    )
    assert res.status_code == 422
    assert "exceeds the maximum allowed limit" in res.get_json()["message"]


def test_verify_page_limit_enforced(client):
    """Enforces strict limit: PDFs exceeding 5 pages are rejected to prevent resource exhaustion."""
    email = "pages_user@idguard.local"
    client.post("/api/v1/auth/register", json={
        "full_name": "Page Limit User",
        "email": email,
        "password": "Password123!@#",
        "confirm_password": "Password123!@#"
    })
    login_res = client.post("/api/v1/auth/login", json={"email": email, "password": "Password123!@#"})
    csrf_token = login_res.get_json()["data"]["csrf_token"]

    # Generate 6-page PDF (limit is 5)
    pdf_6_pages = create_synthetic_pdf("Page content", num_pages=6)
    res = client.post(
        "/api/v1/documents/verify",
        data={"file": (io.BytesIO(pdf_6_pages), "long_document.pdf")},
        content_type="multipart/form-data",
        headers={"X-CSRF-Token": csrf_token}
    )
    assert res.status_code == 422
    assert "maximum allowed limit of 5 pages" in res.get_json()["message"]


def test_verify_image_dimensions_limits(client):
    """Rejects images smaller than 150x150 pixels as too low resolution for OCR."""
    email = "dim_user@idguard.local"
    client.post("/api/v1/auth/register", json={
        "full_name": "Dim User",
        "email": email,
        "password": "Password123!@#",
        "confirm_password": "Password123!@#"
    })
    login_res = client.post("/api/v1/auth/login", json={"email": email, "password": "Password123!@#"})
    csrf_token = login_res.get_json()["data"]["csrf_token"]

    # 100x100 is below the 150px threshold
    tiny_img = create_synthetic_image("PNG", size=(100, 100))
    res = client.post(
        "/api/v1/documents/verify",
        data={"file": (io.BytesIO(tiny_img), "tiny.png")},
        content_type="multipart/form-data",
        headers={"X-CSRF-Token": csrf_token}
    )
    assert res.status_code == 422
    assert "below the minimum required resolution" in res.get_json()["message"]


# -----------------------------------------------------------------------------
# 2. OCR EXTRACTION & FIELD CONSISTENCY TESTS
# -----------------------------------------------------------------------------
def test_verify_valid_synthetic_pdf_identity_document(client, app):
    """Verifies that native digital PDF streams are extracted first with high confidence."""
    email = "identity_tester@idguard.local"
    client.post("/api/v1/auth/register", json={
        "full_name": "Identity Tester",
        "email": email,
        "password": "Password123!@#",
        "confirm_password": "Password123!@#"
    })
    login_res = client.post("/api/v1/auth/login", json={"email": email, "password": "Password123!@#"})
    csrf_token = login_res.get_json()["data"]["csrf_token"]

    doc_text = (
        "PASSPORT / PASSEPORT\n"
        "Full Name: Sarah Connor\n"
        "Passport No: P78901234\n"
        "DOB: 1985-02-28\n"
        "Issue Date: 2021-06-15\n"
        "Expiry Date: 2031-06-15\n"
        "Issuing Country: United Kingdom"
    )
    pdf_bytes = create_synthetic_pdf(doc_text)

    res = client.post(
        "/api/v1/documents/verify",
        data={
            "file": (io.BytesIO(pdf_bytes), "sarah_connor_passport.pdf"),
            "verification_profile": "identity",
            "document_type": "passport"
        },
        content_type="multipart/form-data",
        headers={"X-CSRF-Token": csrf_token}
    )
    assert res.status_code == 201
    data = res.get_json()["data"]

    # Native PDF extraction verified
    assert data["ocr_engine"] == "native_pdf_stream"
    assert data["ocr_confidence"] >= 90.0
    assert data["authenticity_status"] in ("verified", "inconclusive")
    assert "Sarah Connor" in data["ocr_extracted_fields"].get("full_name", "")
    assert "P78901234" in data["ocr_extracted_fields"].get("document_number", "")

    # Verify MySQL persistence
    with app.app_context():
        with get_db_context() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT id, authenticity_status FROM document_verifications WHERE id = %s;", (data["id"],))
                row = cur.fetchone()
                assert row is not None
                assert row["authenticity_status"] == data["authenticity_status"]


def test_verify_chronology_fail_document(client):
    """Document where Expiry Date precedes Issue Date should flag consistency failure."""
    email = "chronology_user@idguard.local"
    client.post("/api/v1/auth/register", json={
        "full_name": "Chronology User",
        "email": email,
        "password": "Password123!@#",
        "confirm_password": "Password123!@#"
    })
    login_res = client.post("/api/v1/auth/login", json={"email": email, "password": "Password123!@#"})
    csrf_token = login_res.get_json()["data"]["csrf_token"]

    bad_text = (
        "NATIONAL ID CARD\n"
        "Full Name: Alex Vance\n"
        "Document No: ID55443322\n"
        "DOB: 1992-04-10\n"
        "Issue Date: 2024-01-01\n"
        "Expiry Date: 2019-01-01"
    )
    pdf_bytes = create_synthetic_pdf(bad_text)

    res = client.post(
        "/api/v1/documents/verify",
        data={
            "file": (io.BytesIO(pdf_bytes), "alex_id_card.pdf"),
            "verification_profile": "identity",
            "document_type": "national_id"
        },
        content_type="multipart/form-data",
        headers={"X-CSRF-Token": csrf_token}
    )
    assert res.status_code == 201
    data = res.get_json()["data"]

    assert data["authenticity_status"] in ("suspicious", "altered")
    checks = {c["check_name"]: c["status"] for c in data["consistency_checks"]}
    assert "fail" in checks.values()


def test_verify_synthetic_educational_certificate(client):
    email = "academic_user@idguard.local"
    client.post("/api/v1/auth/register", json={
        "full_name": "Academic User",
        "email": email,
        "password": "Password123!@#",
        "confirm_password": "Password123!@#"
    })
    login_res = client.post("/api/v1/auth/login", json={"email": email, "password": "Password123!@#"})
    csrf_token = login_res.get_json()["data"]["csrf_token"]

    cert_text = (
        "CERTIFICATE OF GRADUATION\n"
        "Student Name: Alan Turing\n"
        "Degree of Bachelor of Computer Science\n"
        "University of Cambridge\n"
        "Graduation Date: 2022-06-30\n"
        "Credential ID: CAM-998877"
    )
    pdf_bytes = create_synthetic_pdf(cert_text)

    res = client.post(
        "/api/v1/documents/verify",
        data={
            "file": (io.BytesIO(pdf_bytes), "alan_degree.pdf"),
            "verification_profile": "educational",
            "document_type": "degree_certificate"
        },
        content_type="multipart/form-data",
        headers={"X-CSRF-Token": csrf_token}
    )
    assert res.status_code == 201
    data = res.get_json()["data"]
    assert data["verification_profile"] == "educational"
    assert "Alan Turing" in data["ocr_extracted_fields"].get("student_name", "")


def test_verify_scanned_pdf_rendering_fallback(client):
    """
    Scanned PDF with 0 native stream characters triggers pypdfium2 rasterization
    and falls back gracefully to INCONCLUSIVE when local Tesseract binary is not installed.
    """
    email = "scanned_user@idguard.local"
    client.post("/api/v1/auth/register", json={
        "full_name": "Scanned User",
        "email": email,
        "password": "Password123!@#",
        "confirm_password": "Password123!@#"
    })
    login_res = client.post("/api/v1/auth/login", json={"email": email, "password": "Password123!@#"})
    csrf_token = login_res.get_json()["data"]["csrf_token"]

    scanned_pdf = create_scanned_pdf_without_text(num_pages=2)

    res = client.post(
        "/api/v1/documents/verify",
        data={
            "file": (io.BytesIO(scanned_pdf), "scanned_passport.pdf"),
            "verification_profile": "identity",
            "document_type": "passport"
        },
        content_type="multipart/form-data",
        headers={"X-CSRF-Token": csrf_token}
    )
    assert res.status_code == 201
    data = res.get_json()["data"]

    # When Tesseract is not installed, unreadable scanned PDF is marked INCONCLUSIVE
    assert data["authenticity_status"] == "inconclusive"
    assert data["ocr_engine"] in ("unavailable", "tesseract_pdf_ocr")


def test_verify_image_ocr_with_mocked_tesseract(client):
    """Tests genuine OCR pipeline execution when Tesseract binary is available."""
    email = "ocr_mock_user@idguard.local"
    client.post("/api/v1/auth/register", json={
        "full_name": "OCR Mock User",
        "email": email,
        "password": "Password123!@#",
        "confirm_password": "Password123!@#"
    })
    login_res = client.post("/api/v1/auth/login", json={"email": email, "password": "Password123!@#"})
    csrf_token = login_res.get_json()["data"]["csrf_token"]

    png_bytes = create_synthetic_image("PNG")

    mock_tess_status = {
        "available": True,
        "version": "5.4.0",
        "path": r"C:\Program Files\Tesseract-OCR\tesseract.exe",
        "instructions": ""
    }
    mock_ocr_text = (
        "PASSPORT\n"
        "Full Name: Johnathan Doe\n"
        "Passport No: P11223344\n"
        "DOB: 1990-01-01\n"
        "Issue Date: 2020-05-10\n"
        "Expiry Date: 2030-05-10\n"
        "Issuing Country: Canada"
    )
    mock_word_data = {
        "text": ["PASSPORT", "Full", "Name:", "Johnathan", "Doe"],
        "conf": ["92.5", "95.0", "94.0", "96.0", "97.0"]
    }

    with patch("app.services.document_service.check_tesseract_availability", return_value=mock_tess_status):
        with patch("pytesseract.image_to_string", return_value=mock_ocr_text):
            with patch("pytesseract.image_to_data", return_value=mock_word_data):
                res = client.post(
                    "/api/v1/documents/verify",
                    data={
                        "file": (io.BytesIO(png_bytes), "sample_id.png"),
                        "verification_profile": "identity",
                        "document_type": "passport"
                    },
                    content_type="multipart/form-data",
                    headers={"X-CSRF-Token": csrf_token}
                )

    assert res.status_code == 201
    data = res.get_json()["data"]
    assert data["ocr_engine"] == "tesseract_ocr"
    assert data["ocr_confidence"] >= 90.0
    assert "Johnathan Doe" in data["ocr_extracted_fields"].get("full_name", "")
    assert "P11223344" in data["ocr_extracted_fields"].get("document_number", "")


def test_verify_suspicious_metadata_distinguished_from_forgery(client):
    """
    Verifies that metadata mentioning editing tools (e.g. Photoshop) is flagged as
    'Suspicious Metadata Artifact' (potential template/post-processing), distinguishing it from confirmed forgery.
    """
    email = "photoshop_user@idguard.local"
    client.post("/api/v1/auth/register", json={
        "full_name": "Photoshop User",
        "email": email,
        "password": "Password123!@#",
        "confirm_password": "Password123!@#"
    })
    login_res = client.post("/api/v1/auth/login", json={"email": email, "password": "Password123!@#"})
    csrf_token = login_res.get_json()["data"]["csrf_token"]

    png_bytes = create_synthetic_image("PNG", metadata={"Software": "Adobe Photoshop 2024"})

    res = client.post(
        "/api/v1/documents/verify",
        data={
            "file": (io.BytesIO(png_bytes), "tampered_drivers_license.png"),
            "verification_profile": "identity",
            "document_type": "drivers_license"
        },
        content_type="multipart/form-data",
        headers={"X-CSRF-Token": csrf_token}
    )
    assert res.status_code == 201
    data = res.get_json()["data"]

    assert data["tamper_artifact_score"] > 0
    indicator_names = [ind["indicator"] for ind in data["alteration_indicators"]]
    assert "Suspicious Metadata Artifact" in indicator_names
    # Explanation notes it is suspicious, not confirmed forgery
    matching_ind = [ind for ind in data["alteration_indicators"] if ind["indicator"] == "Suspicious Metadata Artifact"][0]
    assert "not a confirmed forgery" in matching_ind["explanation"]


# -----------------------------------------------------------------------------
# 3. VERIFICATION HISTORY, RBAC & REPORT DOWNLOAD TESTS
# -----------------------------------------------------------------------------
def test_verification_history_and_cross_user_isolation(client):
    email_a = "alpha_doc@idguard.local"
    client.post("/api/v1/auth/register", json={
        "full_name": "User Alpha",
        "email": email_a,
        "password": "Password123!@#",
        "confirm_password": "Password123!@#"
    })
    login_a = client.post("/api/v1/auth/login", json={"email": email_a, "password": "Password123!@#"})
    csrf_a = login_a.get_json()["data"]["csrf_token"]

    pdf_a = create_synthetic_pdf("User Alpha Passport P11111111")
    res_a = client.post(
        "/api/v1/documents/verify",
        data={"file": (io.BytesIO(pdf_a), "alpha_doc.pdf")},
        content_type="multipart/form-data",
        headers={"X-CSRF-Token": csrf_a}
    )
    doc_a_id = res_a.get_json()["data"]["id"]

    client.post("/api/v1/auth/logout", headers={"X-CSRF-Token": csrf_a})

    email_b = "beta_doc@idguard.local"
    client.post("/api/v1/auth/register", json={
        "full_name": "User Beta",
        "email": email_b,
        "password": "Password123!@#",
        "confirm_password": "Password123!@#"
    })
    login_b = client.post("/api/v1/auth/login", json={"email": email_b, "password": "Password123!@#"})
    csrf_b = login_b.get_json()["data"]["csrf_token"]

    b_history = client.get("/api/v1/documents/history").get_json()["data"]
    b_ids = [d["id"] for d in b_history]
    assert doc_a_id not in b_ids

    forbidden_res = client.get(f"/api/v1/documents/{doc_a_id}")
    assert forbidden_res.status_code == 403

    report_forbidden = client.get(f"/api/v1/documents/{doc_a_id}/report")
    assert report_forbidden.status_code == 403


def test_download_evidence_report(client):
    """
    Verifies that downloadable reports accurately label SHA-256 hashes as
    cryptographic integrity checksums (not digital signatures).
    """
    email = "report_user@idguard.local"
    client.post("/api/v1/auth/register", json={
        "full_name": "Report User",
        "email": email,
        "password": "Password123!@#",
        "confirm_password": "Password123!@#"
    })
    login_res = client.post("/api/v1/auth/login", json={"email": email, "password": "Password123!@#"})
    csrf_token = login_res.get_json()["data"]["csrf_token"]

    pdf_bytes = create_synthetic_pdf("Name: John Doe\nPassport No: P99887766")
    res = client.post(
        "/api/v1/documents/verify",
        data={"file": (io.BytesIO(pdf_bytes), "sample_report_doc.pdf")},
        content_type="multipart/form-data",
        headers={"X-CSRF-Token": csrf_token}
    )
    doc_id = res.get_json()["data"]["id"]

    report_res = client.get(f"/api/v1/documents/{doc_id}/report")
    assert report_res.status_code == 200
    assert "text/plain" in report_res.headers.get("Content-Type", "")
    assert f"IDGuard-Document-Report-{doc_id}.txt" in report_res.headers.get("Content-Disposition", "")

    report_text = report_res.data.decode("utf-8")
    assert "IDGUARD FORENSIC DOCUMENT VERIFICATION" in report_text
    assert "SHA-256:" in report_text
    assert "LEGAL & COMPLIANCE DISCLAIMER" in report_text
    # Accurate labeling: cryptographic integrity checksum
    assert "FORENSIC INTEGRITY CHECKSUM (SHA-256):" in report_text
    assert "DIGITAL SIGNATURE" not in report_text

"""
IDGuard Milestone 06.2: Real OCR End-to-End Acceptance Tests
Tests the operational Tesseract OCR integration on real images, scanned PDFs,
native PDFs, low-quality documents, database persistence, and security isolation.
"""
import io
import json
import os
from PIL import Image, ImageDraw, ImageFont, ImageFilter
import pypdf
import pytesseract
import pytest

from app.services.document_service import check_tesseract_availability
from app.db import get_db_context


# Ensure Tesseract path from environment or default Windows path
TESS_CMD = os.getenv("TESSERACT_CMD", r"C:\Program Files\Tesseract-OCR\tesseract.exe")
pytesseract.pytesseract.tesseract_cmd = TESS_CMD


def _check_real_tesseract():
    status = check_tesseract_availability()
    return status["available"]


requires_real_tesseract = pytest.mark.skipif(
    not _check_real_tesseract(),
    reason="Real Tesseract OCR executable not installed on host"
)


def make_synthetic_id_image(blur=False) -> bytes:
    """Generates a synthetic identity document image with Alex Morgan details."""
    img = Image.new("RGB", (1000, 650), color=(250, 252, 255))
    draw = ImageDraw.Draw(img)

    # Header banner
    draw.rectangle([(0, 0), (1000, 90)], fill=(20, 43, 73))
    
    font_header = ImageFont.truetype("arial.ttf", 36)
    font_sub = ImageFont.truetype("arial.ttf", 22)
    font_line = ImageFont.truetype("arial.ttf", 24)

    draw.text((40, 25), "IDENTITY CARD OF STATE", fill=(255, 255, 255), font=font_header)
    draw.rectangle([(10, 10), (990, 640)], outline=(180, 195, 215), width=3)
    
    draw.rectangle([(50, 140), (280, 430)], fill=(225, 235, 245), outline=(100, 120, 150), width=2)
    draw.text((100, 270), "[ PHOTO ]", fill=(100, 120, 150), font=font_sub)

    lines = [
        ("Full Name: Alex Morgan", 140),
        ("Document Number: TEST123456", 205),
        ("Date of Birth: 15/05/1998", 270),
        ("Issue Date: 10/01/2024", 335),
        ("Expiry Date: 10/01/2034", 400),
    ]

    for line_text, y in lines:
        draw.text((320, y), line_text, fill=(15, 25, 45), font=font_line)

    font_mrz = ImageFont.truetype("cour.ttf", 24)
    draw.text((50, 520), "I<UTOMORGAN<<ALEX<<<<<<<<<<<<<<<<<<<", fill=(30, 40, 60), font=font_mrz)
    draw.text((50, 565), "TEST1234569UTO9805154M3401104<<<<<<", fill=(30, 40, 60), font=font_mrz)

    if blur:
        img = img.filter(ImageFilter.GaussianBlur(radius=3.5))

    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


def make_scanned_pdf() -> bytes:
    """Generates a scanned PDF containing a raster image of the synthetic document with zero text stream."""
    png_bytes = make_synthetic_id_image(blur=False)
    img = Image.open(io.BytesIO(png_bytes))
    buf = io.BytesIO()
    img.save(buf, format="PDF")
    return buf.getvalue()


def make_native_pdf() -> bytes:
    """Generates a text-based vector PDF with standard Type1 Helvetica font text stream."""
    writer = pypdf.PdfWriter()
    page = writer.add_blank_page(width=612, height=792)
    text_content = (
        "NATIONAL IDENTITY CARD\n"
        "Full Name: Alex Morgan\n"
        "Document Number: TEST123456\n"
        "Date of Birth: 15/05/1998\n"
        "Issue Date: 10/01/2024\n"
        "Expiry Date: 10/01/2034\n"
        "Nationality: United Kingdom"
    )
    lines = [l.strip() for l in text_content.split("\n") if l.strip()]
    stream_lines = ["BT", "/F1 12 Tf", "50 720 Td", "16 TL"]
    for l in lines:
        clean = l.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
        stream_lines.append(f"({clean}) '")
    stream_lines.append("ET")
    content = "\n".join(stream_lines).encode("latin1")

    stream = pypdf.generic.DecodedStreamObject()
    stream.set_data(content)
    page[pypdf.generic.NameObject("/Contents")] = writer._add_object(stream)

    font_dict = pypdf.generic.DictionaryObject({
        pypdf.generic.NameObject("/Type"): pypdf.generic.NameObject("/Font"),
        pypdf.generic.NameObject("/Subtype"): pypdf.generic.NameObject("/Type1"),
        pypdf.generic.NameObject("/BaseFont"): pypdf.generic.NameObject("/Helvetica"),
    })
    page[pypdf.generic.NameObject("/Resources")] = pypdf.generic.DictionaryObject({
        pypdf.generic.NameObject("/Font"): pypdf.generic.DictionaryObject({
            pypdf.generic.NameObject("/F1"): writer._add_object(font_dict)
        })
    })

    buf = io.BytesIO()
    writer.write(buf)
    return buf.getvalue()


def _login_test_user(client, email: str = "alex.tester@idguard.local"):
    client.post("/api/v1/auth/register", json={
        "full_name": "Alex Morgan Tester",
        "email": email,
        "password": "Password123!@#",
        "confirm_password": "Password123!@#"
    })
    res = client.post("/api/v1/auth/login", json={"email": email, "password": "Password123!@#"})
    data = res.get_json()["data"]
    return data["user"]["id"], data["csrf_token"]


# =============================================================================
# TEST 1 — IMAGE OCR
# =============================================================================
@requires_real_tesseract
def test_real_image_ocr_acceptance(client):
    """Verifies that an uploaded image runs genuine Tesseract and accurately extracts all identity fields."""
    user_id, csrf = _login_test_user(client, "test1_img@idguard.local")
    img_bytes = make_synthetic_id_image(blur=False)

    res = client.post(
        "/api/v1/documents/verify",
        data={
            "file": (io.BytesIO(img_bytes), "alex_morgan_id.png"),
            "verification_profile": "identity",
            "document_type": "national_id"
        },
        content_type="multipart/form-data",
        headers={"X-CSRF-Token": csrf}
    )
    assert res.status_code == 201
    body = res.get_json()["data"]

    assert body["ocr_engine"] == "tesseract_ocr"
    assert body["ocr_confidence"] > 70.0
    fields = body["ocr_extracted_fields"]
    assert fields["full_name"] == "Alex Morgan"
    assert fields["document_number"] == "TEST123456"
    assert fields["date_of_birth"] == "1998-05-15"
    assert fields["issue_date"] == "2024-01-10"
    assert fields["expiry_date"] == "2034-01-10"
    assert body["authenticity_status"] in ("verified", "inconclusive")


# =============================================================================
# TEST 2 — SCANNED PDF OCR
# =============================================================================
@requires_real_tesseract
def test_real_scanned_pdf_ocr_acceptance(client):
    """Verifies that a scanned PDF without text layer triggers pypdfium2 rasterization and Tesseract OCR."""
    user_id, csrf = _login_test_user(client, "test2_scanned@idguard.local")
    scanned_bytes = make_scanned_pdf()

    # Confirm 0 text stream
    reader = pypdf.PdfReader(io.BytesIO(scanned_bytes))
    native_text = "".join(p.extract_text() or "" for p in reader.pages)
    assert len(native_text.strip()) == 0

    res = client.post(
        "/api/v1/documents/verify",
        data={
            "file": (io.BytesIO(scanned_bytes), "alex_morgan_scanned.pdf"),
            "verification_profile": "identity",
            "document_type": "national_id"
        },
        content_type="multipart/form-data",
        headers={"X-CSRF-Token": csrf}
    )
    assert res.status_code == 201
    body = res.get_json()["data"]

    assert body["ocr_engine"] == "tesseract_pdf_ocr"
    assert body["ocr_confidence"] > 70.0
    fields = body["ocr_extracted_fields"]
    assert fields["full_name"] == "Alex Morgan"
    assert fields["document_number"] == "TEST123456"
    assert body["authenticity_status"] in ("verified", "inconclusive")


# =============================================================================
# TEST 3 — NATIVE PDF
# =============================================================================
def test_real_native_pdf_stream_acceptance(client):
    """Verifies that a digital text-based PDF uses native extraction without invoking OCR."""
    user_id, csrf = _login_test_user(client, "test3_native@idguard.local")
    native_bytes = make_native_pdf()

    res = client.post(
        "/api/v1/documents/verify",
        data={
            "file": (io.BytesIO(native_bytes), "alex_morgan_vector.pdf"),
            "verification_profile": "identity",
            "document_type": "national_id"
        },
        content_type="multipart/form-data",
        headers={"X-CSRF-Token": csrf}
    )
    assert res.status_code == 201
    body = res.get_json()["data"]

    assert body["ocr_engine"] == "native_pdf_stream"
    fields = body["ocr_extracted_fields"]
    assert fields["full_name"] == "Alex Morgan"
    assert fields["document_number"] == "TEST123456"
    assert fields["date_of_birth"] == "1998-05-15"
    assert fields["issue_date"] == "2024-01-10"
    assert fields["expiry_date"] == "2034-01-10"


# =============================================================================
# TEST 4 — LOW QUALITY DOCUMENT
# =============================================================================
@requires_real_tesseract
def test_low_quality_document_confidence_and_not_fraud(client):
    """Verifies that degraded OCR optical quality yields low confidence without claiming document fraud."""
    user_id, csrf = _login_test_user(client, "test4_blur@idguard.local")
    blurred_bytes = make_synthetic_id_image(blur=True)

    res = client.post(
        "/api/v1/documents/verify",
        data={
            "file": (io.BytesIO(blurred_bytes), "alex_morgan_blurred.png"),
            "verification_profile": "identity",
            "document_type": "national_id"
        },
        content_type="multipart/form-data",
        headers={"X-CSRF-Token": csrf}
    )
    assert res.status_code == 201
    body = res.get_json()["data"]

    # Low OCR confidence reported accurately
    assert body["ocr_confidence"] < 60.0
    # Must NOT claim altered/fraud
    assert body["authenticity_status"] != "altered"
    assert body["risk_level"] in ("inconclusive", "medium", "low")
    assert any("higher-resolution" in r.lower() for r in body["recommendations"])


# =============================================================================
# TEST 5 — DATABASE PERSISTENCE
# =============================================================================
@requires_real_tesseract
def test_database_persistence_and_user_association(client):
    """Verifies that each verification analysis is persisted in MySQL and linked to the user."""
    user_id, csrf = _login_test_user(client, "test5_db@idguard.local")
    img_bytes = make_synthetic_id_image(blur=False)

    res = client.post(
        "/api/v1/documents/verify",
        data={
            "file": (io.BytesIO(img_bytes), "alex_morgan_db.png"),
            "verification_profile": "identity",
            "document_type": "national_id"
        },
        content_type="multipart/form-data",
        headers={"X-CSRF-Token": csrf}
    )
    assert res.status_code == 201
    inserted_id = res.get_json()["data"]["id"]

    with client.application.app_context():
        with get_db_context() as conn:
            with conn.cursor() as cur:
                cur.execute("""
                    SELECT id, user_id, document_file_name, file_format, ocr_extracted_fields,
                           authenticity_status, risk_level, confidence_score
                    FROM document_verifications
                    WHERE id = %s
                """, (inserted_id,))
                row = cur.fetchone()

    assert row is not None
    assert row["user_id"] == user_id
    assert row["document_file_name"] == "alex_morgan_db.png"
    assert row["file_format"] == "png"
    raw_ocr = json.loads(row["ocr_extracted_fields"]) if isinstance(row["ocr_extracted_fields"], str) else row["ocr_extracted_fields"]
    assert raw_ocr.get("_ocr_engine") == "tesseract_ocr"
    assert raw_ocr.get("full_name") == "Alex Morgan"


# =============================================================================
# TEST 6 — SECURITY AND OWNERSHIP ISOLATION
# =============================================================================
def test_upload_restrictions_and_ownership_isolation(client):
    """Verifies upload limits, binary validation, and strict cross-user ownership isolation."""
    user_a_id, csrf_a = _login_test_user(client, "user_a@idguard.local")
    native_bytes = make_native_pdf()

    # User A creates a record
    res_a = client.post(
        "/api/v1/documents/verify",
        data={
            "file": (io.BytesIO(native_bytes), "private_doc.pdf"),
            "verification_profile": "identity",
            "document_type": "national_id"
        },
        content_type="multipart/form-data",
        headers={"X-CSRF-Token": csrf_a}
    )
    assert res_a.status_code == 201
    record_a_id = res_a.get_json()["data"]["id"]

    # Register and login User B
    user_b_id, csrf_b = _login_test_user(client, "user_b@idguard.local")

    # 1. User B cannot access User A's record by ID
    res_cross = client.get(f"/api/v1/documents/{record_a_id}", headers={"X-CSRF-Token": csrf_b})
    assert res_cross.status_code in (403, 404)

    # 2. User B's history does not leak User A's record
    res_hist_b = client.get("/api/v1/documents/history", headers={"X-CSRF-Token": csrf_b})
    assert res_hist_b.status_code == 200
    b_records = [item["id"] for item in res_hist_b.get_json()["data"]]
    assert record_a_id not in b_records

    # 3. Security: Empty upload rejected
    res_empty = client.post(
        "/api/v1/documents/verify",
        data={"file": (io.BytesIO(b""), "empty.pdf")},
        content_type="multipart/form-data",
        headers={"X-CSRF-Token": csrf_b}
    )
    assert res_empty.status_code == 422

    # 4. Security: Disguised binary rejected
    res_disguised = client.post(
        "/api/v1/documents/verify",
        data={"file": (io.BytesIO(b"MZ\x90\x00\x03\x00"), "fake.png")},
        content_type="multipart/form-data",
        headers={"X-CSRF-Token": csrf_b}
    )
    assert res_disguised.status_code == 422

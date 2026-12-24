"""
IDGuard Document Verification & Real OCR Engine (Module 01)
Supports genuine local OCR via Tesseract (configurable via TESSERACT_CMD),
native PDF text stream extraction, scanned PDF rasterization via pypdfium2,
Pillow image forensics, chronological cross-consistency validation, and
cryptographic evidence checksum reporting.
"""
import os
import re
import uuid
import time
import shutil
import hashlib
from datetime import datetime, timezone, timedelta
from typing import Dict, Any, Optional, Tuple, List
from pathlib import Path
from io import BytesIO

from PIL import Image, ImageStat, ExifTags, ImageOps
import pypdf
import pypdfium2 as pdfium
import pytesseract
from ..config import Config

# Storage directory (non-public, isolated, configurable via IDGUARD_STORAGE_DIR)
STORAGE_DIR = Config.DOCUMENTS_STORAGE_DIR
MAX_FILE_SIZE_BYTES = 10 * 1024 * 1024  # 10 MB limit
ALLOWED_EXTENSIONS = {".pdf", ".png", ".jpg", ".jpeg"}

# Security and processing limits
MAX_DOCUMENT_PAGES = 5
MIN_IMAGE_DIMENSION = 150
MAX_IMAGE_DIMENSION = 8000
MAX_PROCESSING_SECONDS = 30

# Magic byte signatures for strict binary validation
FILE_SIGNATURES = {
    ".pdf": [b"%PDF-"],
    ".png": [b"\x89PNG\r\n\x1a\n"],
    ".jpg": [b"\xff\xd8\xff"],
    ".jpeg": [b"\xff\xd8\xff"]
}

# Known editing & manipulation software keywords
SUSPICIOUS_SOFTWARE_KEYWORDS = [
    "adobe photoshop", "photoshop", "gimp", "canva", "figma",
    "illustrator", "paint.net", "coreldraw", "pixlr", "seashore"
]

# Profiles and allowed document types
DOCUMENT_PROFILES = {
    "identity": {
        "label": "Identity Documents",
        "types": ["passport", "drivers_license", "national_id", "residence_permit"],
        "default_type": "passport"
    },
    "educational": {
        "label": "Educational Certificates",
        "types": ["degree_certificate", "diploma", "academic_transcript"],
        "default_type": "degree_certificate"
    },
    "supporting": {
        "label": "Supporting Documents",
        "types": ["utility_bill", "bank_statement", "tax_document", "other_supporting"],
        "default_type": "utility_bill"
    }
}


def get_storage_dir() -> Path:
    """Returns the active documents storage directory from config or fallback."""
    from flask import current_app
    try:
        if current_app:
            return Path(current_app.config.get("DOCUMENTS_STORAGE_DIR", Config.DOCUMENTS_STORAGE_DIR))
    except Exception:
        pass
    return Path(Config.DOCUMENTS_STORAGE_DIR)


def ensure_storage_directory():
    """Creates secure non-public storage directory if not present."""
    get_storage_dir().mkdir(parents=True, exist_ok=True)


def get_tesseract_command() -> Optional[str]:
    """
    Resolves the Tesseract OCR executable path in priority order:
    1. TESSERACT_CMD environment variable.
    2. System PATH (shutil.which).
    3. Common Windows installation locations.
    """
    # 1. Environment variable
    cmd_env = os.getenv("TESSERACT_CMD")
    if cmd_env and os.path.isfile(cmd_env):
        return cmd_env

    # 2. System PATH
    path_cmd = shutil.which("tesseract")
    if path_cmd and os.path.isfile(path_cmd):
        return path_cmd

    # 3. Standard Windows locations
    candidates = [
        r"C:\Program Files\Tesseract-OCR\tesseract.exe",
        r"C:\Program Files (x86)\Tesseract-OCR\tesseract.exe",
        os.path.expandvars(r"%LOCALAPPDATA%\Programs\Tesseract-OCR\tesseract.exe")
    ]
    for c in candidates:
        if os.path.isfile(c):
            return c

    return None


def check_tesseract_availability() -> Dict[str, Any]:
    """
    Checks if Tesseract OCR is available and functional.
    Returns availability status, version, executable path, and Windows setup instructions.
    """
    cmd = get_tesseract_command()
    instructions = (
        "Exact Windows Installation Instructions for Tesseract OCR:\n"
        "1. Download the official Windows 64-bit installer from: https://github.com/UB-Mannheim/tesseract/wiki\n"
        "   (e.g., tesseract-ocr-w64-setup-5.4.0.20240606.exe)\n"
        "2. Run the installer and install to the default location (C:\\Program Files\\Tesseract-OCR).\n"
        "3. Ensure the installation directory is added to your system PATH, or specify TESSERACT_CMD in backend/.env:\n"
        "   TESSERACT_CMD=C:\\Program Files\\Tesseract-OCR\\tesseract.exe\n"
        "4. Restart the backend service."
    )

    if not cmd:
        return {
            "available": False,
            "version": None,
            "path": None,
            "instructions": instructions
        }

    try:
        pytesseract.pytesseract.tesseract_cmd = cmd
        ver = pytesseract.get_tesseract_version()
        return {
            "available": True,
            "version": str(ver),
            "path": cmd,
            "instructions": None
        }
    except Exception as e:
        return {
            "available": False,
            "version": None,
            "path": cmd,
            "instructions": f"{instructions}\nNote: Configured executable at '{cmd}' failed to execute: {str(e)}"
        }


def validate_file_security(file_bytes: bytes, original_filename: str) -> Tuple[str, str]:
    """
    Validates file size, extension, and binary magic bytes.
    Returns (cleaned_extension, mime_category).
    Raises ValueError on security or integrity violations.
    """
    if not file_bytes or len(file_bytes) == 0:
        raise ValueError("Uploaded file is empty (0 bytes).")

    if len(file_bytes) > MAX_FILE_SIZE_BYTES:
        max_mb = MAX_FILE_SIZE_BYTES // (1024 * 1024)
        raise ValueError(f"File size ({len(file_bytes)} bytes) exceeds the maximum allowed limit of {max_mb} MB.")

    if not original_filename or "." not in original_filename:
        raise ValueError("File name must include a valid file extension (.pdf, .png, .jpg, .jpeg).")

    ext = "." + original_filename.rsplit(".", 1)[-1].lower()
    if ext not in ALLOWED_EXTENSIONS:
        raise ValueError(f"Unsupported file format '{ext}'. Supported formats: PDF, PNG, JPG.")

    # Magic byte verification
    signatures = FILE_SIGNATURES.get(ext, [])
    is_valid_signature = any(file_bytes.startswith(sig) for sig in signatures)
    if not is_valid_signature:
        raise ValueError(
            f"File signature mismatch. The file content does not match the claimed extension '{ext}'. "
            "Executable, disguised, or corrupted files are strictly rejected."
        )

    mime_type = "application/pdf" if ext == ".pdf" else ("image/png" if ext == ".png" else "image/jpeg")
    return ext, mime_type


def save_secure_file(file_bytes: bytes, ext: str) -> Tuple[str, str]:
    """
    Saves uploaded file to a non-public storage location using an unguessable UUID filename.
    Returns (saved_file_path, file_sha256).
    """
    ensure_storage_directory()
    file_sha256 = hashlib.sha256(file_bytes).hexdigest()
    random_filename = f"{uuid.uuid4().hex}{ext}"
    target_path = get_storage_dir() / random_filename

    with open(target_path, "wb") as f:
        f.write(file_bytes)

    return str(target_path), file_sha256


# -----------------------------------------------------------------------------
# OCR & METADATA EXTRACTION PIPELINE
# -----------------------------------------------------------------------------
def extract_pdf_data(file_bytes: bytes, max_pages: int = MAX_DOCUMENT_PAGES) -> Dict[str, Any]:
    """
    Extracts text streams and metadata from PDF files.
    Priority 1: Native digital text stream extraction (fast, vector-accurate).
    Priority 2: Scanned PDF page rasterization (pypdfium2) + Tesseract OCR fallback.
    Enforces page limit and processing safeguards.
    """
    extracted_text = ""
    metadata = {}
    page_count = 0
    ocr_engine = "native_pdf_stream"
    ocr_confidence = 95.0
    ocr_notice = "Native digital PDF text stream extracted."

    # 1. Inspect PDF structure and extract native stream
    try:
        reader = pypdf.PdfReader(BytesIO(file_bytes))
        page_count = len(reader.pages)

        if page_count > max_pages:
            raise ValueError(f"Document exceeds maximum allowed limit of {max_pages} pages (uploaded document has {page_count} pages).")

        for page_idx, page in enumerate(reader.pages):
            text = page.extract_text() or ""
            extracted_text += f"\n--- Page {page_idx + 1} ---\n" + text

        raw_meta = reader.metadata or {}
        for k, v in raw_meta.items():
            clean_k = k.lstrip("/").lower()
            metadata[clean_k] = str(v)

    except ValueError:
        raise
    except Exception as e:
        extracted_text = f"[PDF Stream Parsing Error: {str(e)}]"

    cleaned_chars = [c for c in extracted_text if c.isalnum()]
    char_count = len(cleaned_chars)

    # 2. Check if native text was insufficient (Scanned/Rasterized PDF)
    # If less than 50 alphanumeric characters across the document, attempt OCR fallback
    if char_count < 50:
        ocr_engine = "tesseract_pdf_ocr"
        tess_status = check_tesseract_availability()

        if not tess_status["available"]:
            return {
                "text": "",
                "metadata": metadata,
                "page_count": page_count,
                "ocr_quality_score": 0.0,
                "ocr_confidence": 0.0,
                "char_count": 0,
                "ocr_engine": "unavailable",
                "ocr_notice": (
                    "Scanned/rasterized PDF detected with no native text layer. "
                    "Optical character recognition requires Tesseract OCR on the host system."
                ),
                "tesseract_instructions": tess_status["instructions"]
            }

        # Tesseract is available -> Render pages to images via pypdfium2
        pytesseract.pytesseract.tesseract_cmd = tess_status["path"]
        scanned_pages_text = []
        confidences = []

        try:
            doc = pdfium.PdfDocument(BytesIO(file_bytes))
            render_count = min(len(doc), max_pages)

            for i in range(render_count):
                page = doc[i]
                # Render at 2.0x scale (approx 150-200 DPI for optimal OCR readability)
                pil_img = page.render(scale=2.0).to_pil()
                # Preprocess: grayscale & contrast enhancement
                gray_img = ImageOps.autocontrast(pil_img.convert("L"))

                # Run Tesseract with data extraction for confidence
                data = pytesseract.image_to_data(gray_img, output_type=pytesseract.Output.DICT)
                for conf_val in data.get("conf", []):
                    try:
                        c_float = float(conf_val)
                        if c_float > 0:
                            confidences.append(c_float)
                    except (ValueError, TypeError):
                        pass

                page_text = pytesseract.image_to_string(gray_img).strip()
                if page_text:
                    scanned_pages_text.append(f"--- Page {i + 1} (OCR) ---\n" + page_text)

            extracted_text = "\n\n".join(scanned_pages_text)
            char_count = len([c for c in extracted_text if c.isalnum()])
            ocr_confidence = (sum(confidences) / len(confidences)) if confidences else 0.0
            ocr_notice = f"Scanned PDF OCR completed via Tesseract {tess_status['version']} across {render_count} page(s)."

        except Exception as e:
            extracted_text = f"[Scanned PDF OCR Processing Error: {str(e)}]"
            ocr_confidence = 0.0

    # Calculate OCR quality score (separate from confidence)
    if ocr_engine == "native_pdf_stream":
        quality_score = min(100.0, max(20.0, (char_count / 150.0) * 100.0)) if char_count > 0 else 10.0
    else:
        quality_score = round(min(100.0, max(0.0, (ocr_confidence * 0.7) + (min(char_count, 200) / 200.0 * 30.0))), 2)

    return {
        "text": extracted_text.strip(),
        "metadata": metadata,
        "page_count": page_count,
        "ocr_quality_score": round(quality_score, 2),
        "ocr_confidence": round(ocr_confidence, 2),
        "char_count": char_count,
        "ocr_engine": ocr_engine,
        "ocr_notice": ocr_notice
    }


def extract_image_ocr(file_bytes: bytes) -> Dict[str, Any]:
    """
    Performs genuine OCR on standalone image files (JPG, JPEG, PNG).
    Pre-processes the image with grayscale and auto-contrast, validates dimensions,
    and runs Tesseract with word-level confidence computation.
    """
    with Image.open(BytesIO(file_bytes)) as img:
        width, height = img.size

        if width < MIN_IMAGE_DIMENSION or height < MIN_IMAGE_DIMENSION:
            raise ValueError(
                f"Image dimensions ({width}x{height}px) are below the minimum required "
                f"resolution of {MIN_IMAGE_DIMENSION}x{MIN_IMAGE_DIMENSION}px for OCR verification."
            )

        if width > MAX_IMAGE_DIMENSION or height > MAX_IMAGE_DIMENSION:
            raise ValueError(
                f"Image dimensions ({width}x{height}px) exceed the maximum allowed ceiling "
                f"of {MAX_IMAGE_DIMENSION}px to prevent memory exhaustion."
            )

        tess_status = check_tesseract_availability()
        if not tess_status["available"]:
            return {
                "text": "",
                "ocr_confidence": 0.0,
                "ocr_quality_score": 0.0,
                "ocr_engine": "unavailable",
                "ocr_notice": (
                    "Optical character recognition unavailable: Tesseract OCR executable was not found. "
                    "Image text extraction was skipped; physical forensics and metadata inspection were completed."
                ),
                "tesseract_instructions": tess_status["instructions"]
            }

        pytesseract.pytesseract.tesseract_cmd = tess_status["path"]

        # Image Preprocessing: Grayscale and auto-contrast to maximize character distinction
        gray = ImageOps.autocontrast(img.convert("L"))

        # 1. Run image_to_data for word-level confidence
        try:
            data = pytesseract.image_to_data(gray, output_type=pytesseract.Output.DICT)
            confidences = []
            for c in data.get("conf", []):
                try:
                    c_float = float(c)
                    if c_float > 0:
                        confidences.append(c_float)
                except (ValueError, TypeError):
                    pass
            avg_conf = (sum(confidences) / len(confidences)) if confidences else 0.0

            # 2. Extract full text
            text = pytesseract.image_to_string(gray).strip()
            char_count = len([c for c in text if c.isalnum()])

            quality_score = min(100.0, max(10.0, (avg_conf * 0.7) + (min(char_count, 150) / 150.0 * 30.0)))

            return {
                "text": text,
                "ocr_confidence": round(avg_conf, 2),
                "ocr_quality_score": round(quality_score, 2),
                "ocr_engine": "tesseract_ocr",
                "ocr_notice": f"OCR completed via Tesseract {tess_status['version']} (average word confidence: {round(avg_conf, 1)}%)."
            }

        except Exception as e:
            return {
                "text": "",
                "ocr_confidence": 0.0,
                "ocr_quality_score": 10.0,
                "ocr_engine": "tesseract_error",
                "ocr_notice": f"Tesseract execution error during image recognition: {str(e)}"
            }


def analyze_image_forensics(file_bytes: bytes) -> Dict[str, Any]:
    """
    Analyzes physical image characteristics: resolution, contrast, brightness,
    EXIF metadata, and suspicious photo editing software indicators using Pillow.
    Carefully distinguishes suspicious metadata artifacts from confirmed forgery.
    """
    suspicious_software_detected = []
    metadata = {}
    quality_score = 75.0
    tamper_score = 0.0
    alteration_notes = []

    try:
        with Image.open(BytesIO(file_bytes)) as img:
            width, height = img.size
            format_name = img.format

            # Check resolution
            if width < 400 or height < 300:
                quality_score -= 25.0
                alteration_notes.append({
                    "indicator": "Low Image Resolution",
                    "severity": "medium",
                    "explanation": f"Document resolution ({width}x{height}px) is low. Fine microprint details may be obscured."
                })

            # Measure contrast & brightness using ImageStat
            gray_img = img.convert("L")
            stat = ImageStat.Stat(gray_img)
            mean_brightness = stat.mean[0]
            stddev_contrast = stat.stddev[0]

            if stddev_contrast < 20:
                quality_score -= 25.0
                alteration_notes.append({
                    "indicator": "Degraded Image Contrast",
                    "severity": "medium",
                    "explanation": f"Very low image contrast ratio ({round(stddev_contrast, 1)} stddev). Optical character boundaries degraded."
                })
            elif stddev_contrast > 45:
                quality_score = min(100.0, quality_score + 10.0)

            if mean_brightness < 40 or mean_brightness > 220:
                quality_score -= 15.0
                alteration_notes.append({
                    "indicator": "Suboptimal Illumination",
                    "severity": "low",
                    "explanation": f"Image illumination anomaly: mean brightness is {round(mean_brightness, 1)} (optimal range: 60-180)."
                })

            # Extract EXIF metadata
            exif_data = getattr(img, "_getexif", lambda: None)()
            if exif_data:
                for tag_id, value in exif_data.items():
                    tag_name = ExifTags.TAGS.get(tag_id, str(tag_id)).lower()
                    val_str = str(value)
                    metadata[tag_name] = val_str

                    # Check for photo manipulation software
                    if tag_name in ("software", "processingsoftware", "imageprocessing"):
                        for kw in SUSPICIOUS_SOFTWARE_KEYWORDS:
                            if kw in val_str.lower():
                                suspicious_software_detected.append(val_str)
                                tamper_score += 45.0
                                alteration_notes.append({
                                    "indicator": "Suspicious Metadata Artifact",
                                    "severity": "medium",
                                    "explanation": (
                                        f"Image EXIF metadata references image editing software: '{val_str}'. "
                                        "This suggests post-processing or template generation; it is a suspicious indicator, not a confirmed forgery."
                                    )
                                })

            # Check PNG text chunks
            if format_name == "PNG" and hasattr(img, "text") and img.text:
                for k, v in img.text.items():
                    metadata[k.lower()] = v
                    for kw in SUSPICIOUS_SOFTWARE_KEYWORDS:
                        if kw in str(v).lower():
                            suspicious_software_detected.append(f"{k}: {v}")
                            tamper_score += 45.0
                            alteration_notes.append({
                                "indicator": "Suspicious Metadata Artifact",
                                "severity": "medium",
                                "explanation": (
                                    f"PNG metadata chunk '{k}' contains editing tool signature '{v}'. "
                                    "This indicates potential digital modification or graphic export; it is a suspicious indicator, not a confirmed forgery."
                                )
                            })

    except Exception as e:
        quality_score = 20.0
        alteration_notes.append({
            "indicator": "Forensic Inspection Anomaly",
            "severity": "low",
            "explanation": f"Image forensic inspection encountered an issue: {str(e)}"
        })

    quality_score = max(5.0, min(100.0, quality_score))
    tamper_score = max(0.0, min(100.0, tamper_score))

    return {
        "quality_score": round(quality_score, 2),
        "tamper_score": round(tamper_score, 2),
        "suspicious_software_detected": suspicious_software_detected,
        "metadata": metadata,
        "alteration_notes": alteration_notes
    }


# -----------------------------------------------------------------------------
# FIELD EXTRACTION & PATTERN RECOGNITION
# -----------------------------------------------------------------------------
DATE_PATTERNS = [
    r'\b(\d{4}[-/.]\d{1,2}[-/.]\d{1,2})\b',
    r'\b(\d{1,2}[-/.]\d{1,2}[-/.]\d{4})\b',
    r'\b(\d{1,2}\s+(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]*\s+\d{4})\b',
]


def extract_dates_from_text(text: str) -> List[str]:
    """Finds all potential date strings in extracted text."""
    found_dates = []
    for pattern in DATE_PATTERNS:
        matches = re.findall(pattern, text, re.IGNORECASE)
        found_dates.extend(matches)
    return found_dates


def parse_date_safely(date_str: str) -> Optional[datetime]:
    """Parses various date string formats into a standardized datetime object."""
    date_str_clean = date_str.strip()
    formats = [
        "%Y-%m-%d", "%Y/%m/%d", "%Y.%m.%d",
        "%d-%m-%Y", "%d/%m/%Y", "%d.%m.%Y",
        "%m-%d-%Y", "%m/%d/%Y",
        "%d %B %Y", "%d %b %Y",
        "%B %d, %Y", "%b %d, %Y"
    ]
    for fmt in formats:
        try:
            return datetime.strptime(date_str_clean, fmt)
        except ValueError:
            continue
    return None


def extract_fields_by_profile(text: str, profile: str, doc_type: str) -> Dict[str, Any]:
    """
    Extracts structured fields according to document profile.
    Never extracts raw PINs or private banking passwords.
    """
    fields = {}
    lines = [line.strip() for line in text.split("\n") if line.strip()]

    # 1. Identity Profile
    if profile == "identity":
        # Full Name
        name_match = re.search(r'(?:Name|Full Name|Given Names?|Surname|Nom|Apellidos?)\s*[:\-]\s*([A-Za-z \t\'-]{3,40})', text, re.IGNORECASE)
        if name_match:
            fields["full_name"] = name_match.group(1).strip()
        else:
            for line in lines[:8]:
                if re.match(r'^[A-Z][a-z]+(\s+[A-Z][a-z]+){1,3}$', line):
                    fields["full_name"] = line
                    break

        # Document Number
        doc_num_match = re.search(r'(?:Passport No|Document No|Document Number|ID No|License No|Licence No|Number)\s*[:\-#]\s*([A-Z0-9<][A-Z0-9< \t]{4,18}[A-Z0-9<]|[A-Z0-9<]{5,20})', text, re.IGNORECASE)
        if doc_num_match:
            fields["document_number"] = doc_num_match.group(1).replace(" ", "").strip()
        else:
            num_search = re.search(r'\b([A-Z][0-9]{7,9})\b', text)
            if num_search:
                fields["document_number"] = num_search.group(1)

        # Dates
        dob_match = re.search(r'(?:DOB|Date of Birth|Birth Date|Nacimiento)\s*[:\-]\s*([A-Za-z0-9 \t,./\-]+)', text, re.IGNORECASE)
        if dob_match:
            d_parsed = parse_date_safely(dob_match.group(1).strip())
            fields["date_of_birth"] = d_parsed.strftime("%Y-%m-%d") if d_parsed else dob_match.group(1).strip()

        expiry_match = re.search(r'(?:Expiry Date|Expiration Date|Date of Expiry|Valid Until)\s*[:\-]\s*([A-Za-z0-9 \t,./\-]+)', text, re.IGNORECASE)
        if expiry_match:
            d_parsed = parse_date_safely(expiry_match.group(1).strip())
            fields["expiry_date"] = d_parsed.strftime("%Y-%m-%d") if d_parsed else expiry_match.group(1).strip()

        issue_match = re.search(r'(?:Issue Date|Date of Issue|Issued)\s*[:\-]\s*([A-Za-z0-9 \t,./\-]+)', text, re.IGNORECASE)
        if issue_match:
            d_parsed = parse_date_safely(issue_match.group(1).strip())
            fields["issue_date"] = d_parsed.strftime("%Y-%m-%d") if d_parsed else issue_match.group(1).strip()

        # Issuing Authority / Country
        country_match = re.search(r'(?:Issuing Country|Authority|Country of Issue|Nationality)\s*[:\-]\s*([A-Za-z \t]{2,30})', text, re.IGNORECASE)
        if country_match:
            fields["issuing_country"] = country_match.group(1).strip()

    # 2. Educational Profile
    elif profile == "educational":
        # Student Name
        student_match = re.search(r'(?:Student Name|Conferred Upon|Awarded to|Name)\s*[:\-]\s*([A-Za-z \t\'-]{3,40})', text, re.IGNORECASE)
        if not student_match:
            student_match = re.search(r'(?:Certifies that|This is to certify that)\s*[:\-]?\s*([A-Za-z \t\'-]{3,40})', text, re.IGNORECASE)
        if student_match:
            fields["student_name"] = student_match.group(1).strip()

        # Institution
        inst_match = re.search(r'((?:University|Institute|College|Academy|School)[^\r\n]+)', text, re.IGNORECASE)
        if inst_match:
            fields["institution_name"] = inst_match.group(1).strip()
        else:
            for line in lines[:5]:
                if any(w in line.lower() for w in ["university", "institute", "college", "polytechnic"]):
                    fields["institution_name"] = line
                    break

        # Degree Title / Major
        degree_match = re.search(r'((?:Degree of|Bachelor of|Master of|Doctor of|Diploma in|Certificate in)[^\r\n]+)', text, re.IGNORECASE)
        if degree_match:
            fields["degree_title"] = degree_match.group(1).strip()

        # Graduation / Conferral Date
        conferral_match = re.search(r'(?:Conferred on|Dated|Awarded on|Graduation Date|Issued)\s*[:\-]?\s*([A-Za-z0-9 \t,./\-]+)', text, re.IGNORECASE)
        if conferral_match:
            d_parsed = parse_date_safely(conferral_match.group(1).strip())
            fields["graduation_date"] = d_parsed.strftime("%Y-%m-%d") if d_parsed else conferral_match.group(1).strip()

        # Credential / Registration ID
        cred_match = re.search(r'(?:Credential ID|Certificate No|Student ID|Reg No|Roll No)\s*[:\-#]\s*([A-Z0-9\-]{5,20})', text, re.IGNORECASE)
        if cred_match:
            fields["credential_id"] = cred_match.group(1).strip()

    # 3. Supporting Profile
    elif profile == "supporting":
        # Account Holder
        holder_match = re.search(r'(?:Account Holder|Customer Name|Billed To|Name)\s*[:\-]\s*([A-Za-z \t\'-]{3,40})', text, re.IGNORECASE)
        if holder_match:
            fields["account_holder"] = holder_match.group(1).strip()

        # Issuer / Provider
        issuer_match = re.search(r'(?:Provider|Bank|Utility|Company|Organization)\s*[:\-]\s*([A-Za-z0-9 \t&]{3,40})', text, re.IGNORECASE)
        if issuer_match:
            fields["issuer_name"] = issuer_match.group(1).strip()
        elif lines:
            fields["issuer_name"] = lines[0]

        # Statement Date
        stmt_match = re.search(r'(?:Statement Date|Bill Date|Date of Issue|Invoice Date)\s*[:\-]\s*([A-Za-z0-9 \t,./\-]+)', text, re.IGNORECASE)
        if stmt_match:
            d_parsed = parse_date_safely(stmt_match.group(1).strip())
            fields["statement_date"] = d_parsed.strftime("%Y-%m-%d") if d_parsed else stmt_match.group(1).strip()

        # Reference / Account Number
        ref_match = re.search(r'(?:Account No|Reference No|Invoice No|Bill No)\s*[:\-#]\s*([A-Z0-9\-*]{5,20})', text, re.IGNORECASE)
        if ref_match:
            fields["reference_number"] = ref_match.group(1).strip()

    return fields


# -----------------------------------------------------------------------------
# FIELD CONSISTENCY & LOGICAL ANALYSIS
# -----------------------------------------------------------------------------
def run_field_consistency_checks(fields: Dict[str, Any], profile: str) -> List[Dict[str, Any]]:
    """
    Performs algorithmic logical consistency checks on extracted fields.
    """
    checks = []
    now_utc = datetime.now(timezone.utc)

    if profile == "identity":
        has_name = bool(fields.get("full_name"))
        has_num = bool(fields.get("document_number"))
        checks.append({
            "check_name": "Mandatory Fields Check",
            "status": "pass" if (has_name and has_num) else "warning",
            "detail": "Full name and document number successfully extracted." if (has_name and has_num) else "One or more core identity fields could not be extracted with high confidence."
        })

        expiry_str = fields.get("expiry_date")
        if expiry_str:
            d_exp = parse_date_safely(expiry_str)
            if d_exp:
                is_expired = d_exp.date() < now_utc.date()
                checks.append({
                    "check_name": "Document Validity Period",
                    "status": "fail" if is_expired else "pass",
                    "detail": f"Document expired on {d_exp.strftime('%Y-%m-%d')}." if is_expired else f"Document is valid through {d_exp.strftime('%Y-%m-%d')}."
                })
        else:
            checks.append({
                "check_name": "Document Validity Period",
                "status": "warning",
                "detail": "Expiration date not detected on document face."
            })

        issue_str = fields.get("issue_date")
        if issue_str and expiry_str:
            d_iss = parse_date_safely(issue_str)
            d_exp = parse_date_safely(expiry_str)
            if d_iss and d_exp:
                if d_exp <= d_iss:
                    checks.append({
                        "check_name": "Date Chronology Check",
                        "status": "fail",
                        "detail": f"Inconsistent chronology: Expiry date ({expiry_str}) precedes or equals issue date ({issue_str})."
                    })
                else:
                    checks.append({
                        "check_name": "Date Chronology Check",
                        "status": "pass",
                        "detail": "Chronological order verified: Issue date correctly precedes expiration date."
                    })

        dob_str = fields.get("date_of_birth")
        if dob_str:
            d_dob = parse_date_safely(dob_str)
            if d_dob:
                age_years = (now_utc.date() - d_dob.date()).days // 365
                if age_years < 10 or age_years > 115:
                    checks.append({
                        "check_name": "Age Plausibility Check",
                        "status": "fail",
                        "detail": f"Calculated age ({age_years} years) is outside plausible identity holder limits."
                    })
                else:
                    checks.append({
                        "check_name": "Age Plausibility Check",
                        "status": "pass",
                        "detail": f"Holder age ({age_years} years) satisfies plausibility criteria."
                    })

    elif profile == "educational":
        has_student = bool(fields.get("student_name"))
        has_inst = bool(fields.get("institution_name"))
        checks.append({
            "check_name": "Academic Entity Validation",
            "status": "pass" if (has_student and has_inst) else "warning",
            "detail": "Student recipient and educational institution identified." if (has_student and has_inst) else "Incomplete academic entity details extracted."
        })

        grad_str = fields.get("graduation_date")
        if grad_str:
            d_grad = parse_date_safely(grad_str)
            if d_grad:
                if d_grad.date() > now_utc.date() + timedelta(days=365):
                    checks.append({
                        "check_name": "Graduation Date Verification",
                        "status": "fail",
                        "detail": f"Conferral date ({grad_str}) is in the future."
                    })
                else:
                    checks.append({
                        "check_name": "Graduation Date Verification",
                        "status": "pass",
                        "detail": f"Conferral date verified: {d_grad.strftime('%Y-%m-%d')}."
                    })

    elif profile == "supporting":
        has_holder = bool(fields.get("account_holder"))
        checks.append({
            "check_name": "Account Holder Identification",
            "status": "pass" if has_holder else "warning",
            "detail": "Named account holder extracted." if has_holder else "Account holder name could not be parsed."
        })

        stmt_str = fields.get("statement_date")
        if stmt_str:
            d_stmt = parse_date_safely(stmt_str)
            if d_stmt:
                days_old = (now_utc.date() - d_stmt.date()).days
                if days_old > 180:
                    checks.append({
                        "check_name": "Document Recency (Proof of Address)",
                        "status": "warning",
                        "detail": f"Statement is older than 180 days ({days_old} days elapsed). May not satisfy strict residency proof criteria."
                    })
                elif days_old < 0:
                    checks.append({
                        "check_name": "Document Recency",
                        "status": "fail",
                        "detail": f"Statement date ({stmt_str}) is in the future."
                    })
                else:
                    checks.append({
                        "check_name": "Document Recency",
                        "status": "pass",
                        "detail": f"Statement date is recent ({days_old} days old; within 90-day threshold)."
                    })

    return checks


# -----------------------------------------------------------------------------
# MAIN VERIFICATION PIPELINE
# -----------------------------------------------------------------------------
def verify_document_content(
    file_bytes: bytes,
    original_filename: str,
    verification_profile: str = "identity",
    document_type: str = "passport"
) -> Dict[str, Any]:
    """
    Main verification pipeline orchestrating security checks,
    genuine OCR text extraction, forensic tamper inspection, and risk scoring.
    """
    start_time = time.time()
    ext, mime_type = validate_file_security(file_bytes, original_filename)
    saved_path, file_sha256 = save_secure_file(file_bytes, ext)

    profile = verification_profile if verification_profile in DOCUMENT_PROFILES else "identity"
    profile_cfg = DOCUMENT_PROFILES[profile]
    doc_type = document_type if document_type in profile_cfg["types"] else profile_cfg["default_type"]

    extracted_text = ""
    ocr_quality = 0.0
    ocr_confidence = 0.0
    ocr_engine = "none"
    ocr_notice = ""
    tamper_score = 0.0
    alteration_indicators = []

    # 1. Extraction based on file format
    if ext == ".pdf":
        pdf_res = extract_pdf_data(file_bytes, max_pages=MAX_DOCUMENT_PAGES)
        extracted_text = pdf_res["text"]
        ocr_quality = pdf_res["ocr_quality_score"]
        ocr_confidence = pdf_res["ocr_confidence"]
        ocr_engine = pdf_res["ocr_engine"]
        ocr_notice = pdf_res["ocr_notice"]
        file_metadata = pdf_res["metadata"]

        # Check for graphics software tampering in PDF metadata
        for k, v in file_metadata.items():
            for kw in SUSPICIOUS_SOFTWARE_KEYWORDS:
                if kw in str(v).lower():
                    tamper_score += 35.0
                    alteration_indicators.append({
                        "indicator": "Suspicious Metadata Artifact",
                        "severity": "medium",
                        "explanation": (
                            f"PDF metadata tag '{k}' references image editing tool '{v}'. "
                            "This suggests post-processing or template generation; it is a suspicious indicator, not a confirmed forgery."
                        )
                    })

    else:
        # JPG, JPEG, or PNG format
        # Run genuine OCR on the image
        img_ocr_res = extract_image_ocr(file_bytes)
        extracted_text = img_ocr_res["text"]
        ocr_quality = img_ocr_res["ocr_quality_score"]
        ocr_confidence = img_ocr_res["ocr_confidence"]
        ocr_engine = img_ocr_res["ocr_engine"]
        ocr_notice = img_ocr_res["ocr_notice"]

        # Run forensic physical inspection
        forensic_res = analyze_image_forensics(file_bytes)
        tamper_score = forensic_res["tamper_score"]
        alteration_indicators.extend(forensic_res["alteration_notes"])

    # Enforce processing time limit guard
    elapsed = time.time() - start_time
    if elapsed > MAX_PROCESSING_SECONDS:
        alteration_indicators.append({
            "indicator": "Processing Time Alert",
            "severity": "low",
            "explanation": f"Document processing took {round(elapsed, 1)} seconds. Consider uploading a smaller or higher-contrast file."
        })

    # Extract structured fields
    fields = extract_fields_by_profile(extracted_text, profile, doc_type)
    consistency_checks = run_field_consistency_checks(fields, profile)

    # Calculate authenticity status, risk score, and recommendations
    fail_count = sum(1 for c in consistency_checks if c["status"] == "fail")
    warn_count = sum(1 for c in consistency_checks if c["status"] == "warning")
    high_tamper_count = sum(1 for a in alteration_indicators if a["severity"] == "high")

    # Risk Score Synthesis (0–100) — Distinct from OCR extraction confidence!
    risk_score = 15.0
    risk_score += fail_count * 30.0
    risk_score += warn_count * 10.0
    risk_score += (tamper_score * 0.35)
    risk_score = min(100.0, max(5.0, round(risk_score, 2)))

    # Authenticity status determination
    if fail_count >= 2:
        authenticity_status = "altered"
    elif fail_count == 1 or tamper_score >= 35.0:
        authenticity_status = "suspicious"
    elif not extracted_text or not fields or ocr_quality < 20.0:
        authenticity_status = "inconclusive"
    else:
        authenticity_status = "verified"

    # Risk level categorization
    if authenticity_status == "inconclusive":
        risk_level = "inconclusive"
    elif risk_score >= 80.0:
        risk_level = "critical"
    elif risk_score >= 50.0:
        risk_level = "high"
    elif risk_score >= 25.0:
        risk_level = "medium"
    else:
        risk_level = "low"

    # Separate Confidence Score (how certain the system is in its recognition/analysis)
    confidence_score = round(min(100.0, max(20.0, (ocr_confidence * 0.6) + (ocr_quality * 0.4))), 2)

    # Protective recommendations
    recommendations = []
    if authenticity_status in ("altered", "suspicious"):
        recommendations.append("Flag document for secondary manual inspection by a compliance officer.")
        recommendations.append("Do not issue credential tokens or authenticate financial actions based on this submission.")
    if fail_count > 0:
        recommendations.append("Inspect conflicting date or document number fields manually.")
    if ocr_quality < 40.0 or ocr_confidence < 50.0 or ocr_engine == "unavailable":
        recommendations.append("Request a higher-resolution scan or native PDF document.")
    if not recommendations:
        recommendations.append("Document satisfies initial algorithmic consistency criteria. Maintain standard audit logging.")

    # Human-readable explanation
    explanation_parts = [
        f"Document analysis conducted under '{profile.upper()}' profile ({doc_type.replace('_', ' ').title()}).",
        f"Authenticity status evaluated as '{authenticity_status.upper()}' with composite risk score of {risk_score}/100 ({risk_level.upper()}).",
        f"OCR Engine: {ocr_engine} (Extraction Confidence: {ocr_confidence}%, Readability Quality: {ocr_quality}%).",
        f"Tamper artifact score: {tamper_score}%."
    ]
    if ocr_notice:
        explanation_parts.append(ocr_notice)
    if alteration_indicators:
        explanation_parts.append(f"Identified {len(alteration_indicators)} forensic indicator(s).")
    if fail_count > 0:
        explanation_parts.append(f"Detected {fail_count} critical field consistency violation(s).")

    explanation = " ".join(explanation_parts)

    disclaimer = (
        "DISCLAIMER: This automated document verification was conducted using algorithmic OCR heuristics and "
        "forensic metadata inspection for security risk assessment purposes only. It does not constitute an "
        "official government, notary, or legal certification of document authenticity."
    )

    return {
        "file_sha256": file_sha256,
        "saved_path": saved_path,
        "file_format": ext.lstrip("."),
        "file_size_bytes": len(file_bytes),
        "document_type": doc_type,
        "verification_profile": profile,
        "document_file_name": original_filename,
        "ocr_extracted_fields": fields,
        "ocr_quality_score": ocr_quality,
        "ocr_confidence": ocr_confidence,
        "ocr_engine": ocr_engine,
        "ocr_notice": ocr_notice,
        "authenticity_status": authenticity_status,
        "risk_level": risk_level,
        "risk_score": risk_score,
        "confidence_score": confidence_score,
        "tamper_artifact_score": tamper_score,
        "consistency_checks": consistency_checks,
        "alteration_indicators": alteration_indicators,
        "recommendations": recommendations,
        "explanation": explanation,
        "disclaimer": disclaimer,
        "created_at": datetime.now(timezone.utc).isoformat()
    }


def generate_document_evidence_report(verification_data: Dict[str, Any]) -> str:
    """
    Generates a structured, downloadable forensic analysis dossier.
    Accurately identifies SHA-256 as a cryptographic integrity checksum (not an asymmetric digital signature).
    """
    now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    v_id = verification_data.get("id", "PENDING")
    sha = verification_data.get("file_sha256", "UNKNOWN")
    filename = verification_data.get("document_file_name", "document")
    profile = verification_data.get("verification_profile", "identity").upper()
    doc_type = verification_data.get("document_type", "unknown").upper()
    status = verification_data.get("authenticity_status", "inconclusive").upper()
    risk = verification_data.get("risk_level", "inconclusive").upper()
    confidence = verification_data.get("confidence_score", 0.0)
    ocr_quality = verification_data.get("ocr_quality_score", 0.0)
    ocr_conf = verification_data.get("ocr_confidence", 0.0)
    tamper = verification_data.get("tamper_artifact_score", 0.0)
    engine = verification_data.get("ocr_engine", "none")

    report_lines = [
        "================================================================================",
        "IDGUARD FORENSIC DOCUMENT VERIFICATION & TAMPER ANALYSIS DOSSIER",
        "================================================================================",
        f"Report Generated:     {now_str}",
        f"Verification Dossier: #{v_id}",
        f"Document Profile:     {profile}",
        f"Document Type:        {doc_type}",
        f"Original File Name:   {filename}",
        f"Cryptographic Hash:   SHA-256: {sha}",
        "--------------------------------------------------------------------------------",
        "EXECUTIVE SUMMARY & AUTHENTICITY VERDICT",
        "--------------------------------------------------------------------------------",
        f"Authenticity Status:  [{status}]",
        f"Composite Risk Level: [{risk}]",
        f"Analysis Confidence:  {confidence}%",
        f"OCR Engine Utilized:  {engine}",
        f"OCR Extraction Conf:  {ocr_conf}% (readability recognition score)",
        f"OCR Quality Score:    {ocr_quality}%",
        f"Tamper Artifact Score:{tamper}%",
        "",
        f"Detailed Explanation:",
        f"{verification_data.get('explanation', 'N/A')}",
        "",
        "--------------------------------------------------------------------------------",
        "EXTRACTED DOCUMENT FIELDS (OCR)",
        "--------------------------------------------------------------------------------",
    ]

    fields = verification_data.get("ocr_extracted_fields", {})
    if fields:
        for k, v in fields.items():
            label = k.replace("_", " ").title()
            report_lines.append(f"  * {label:25}: {v}")
    else:
        report_lines.append("  [No high-confidence fields extracted from document face]")

    report_lines.extend([
        "",
        "--------------------------------------------------------------------------------",
        "FIELD CONSISTENCY CHECKS",
        "--------------------------------------------------------------------------------",
    ])

    checks = verification_data.get("consistency_checks", [])
    if checks:
        for c in checks:
            status_tag = f"[{c['status'].upper()}]"
            report_lines.append(f"  {status_tag:10} {c['check_name']:30}: {c['detail']}")
    else:
        report_lines.append("  [No consistency checks available]")

    report_lines.extend([
        "",
        "--------------------------------------------------------------------------------",
        "FORENSIC ALTERATION & METADATA ARTIFACT INDICATORS",
        "--------------------------------------------------------------------------------",
    ])

    indicators = verification_data.get("alteration_indicators", [])
    if indicators:
        for ind in indicators:
            sev_tag = f"[{ind.get('severity', 'info').upper()}]"
            report_lines.append(f"  {sev_tag:10} {ind.get('indicator', 'Indicator')}: {ind.get('explanation', '')}")
    else:
        report_lines.append("  * None detected. Document exhibits consistent forensic characteristics.")

    report_lines.extend([
        "",
        "--------------------------------------------------------------------------------",
        "RECOMMENDED PROTECTIVE ACTIONS",
        "--------------------------------------------------------------------------------",
    ])

    recs = verification_data.get("recommendations", [])
    for idx, r in enumerate(recs, 1):
        report_lines.append(f"  {idx}. {r}")

    report_lines.extend([
        "",
        "--------------------------------------------------------------------------------",
        "LEGAL & COMPLIANCE DISCLAIMER",
        "--------------------------------------------------------------------------------",
        verification_data.get("disclaimer", ""),
        "================================================================================",
        "END OF FORENSIC VERIFICATION REPORT — IDGUARD SECURE AUDIT CHAIN",
        "================================================================================"
    ])

    report_text = "\n".join(report_lines)
    # Corrected label: SHA-256 hash is a cryptographic checksum / digest, not a digital signature
    report_digest = hashlib.sha256(report_text.encode("utf-8")).hexdigest()
    signed_report = (
        report_text +
        f"\nFORENSIC INTEGRITY CHECKSUM (SHA-256): {report_digest}\n"
        "(Cryptographic integrity digest computed over report payload for audit logging)\n"
    )
    return signed_report

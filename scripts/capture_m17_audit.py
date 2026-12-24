import os
import subprocess
import tempfile
import time
from pathlib import Path

CHROME_PATH = os.environ.get("CHROME_PATH", r"C:\Program Files\Google\Chrome\Application\chrome.exe")
PROFILE_DIR = os.path.join(tempfile.gettempdir(), "chrome-profile-m17")
OUTPUT_DIR = str(Path(__file__).resolve().parent.parent / "docs" / "screenshots")
BASE_URL = os.environ.get("FRONTEND_URL", "http://localhost:5173")

os.makedirs(OUTPUT_DIR, exist_ok=True)

DESKTOP_VIEWS = [
    ("dashboard", "desktop_dashboard.png"),
    ("document-verification", "desktop_document_verification.png"),
    ("face-verification", "desktop_face_verification.png"),
    ("deepfake-detection", "desktop_deepfake_detection.png"),
    ("phishing-detection", "desktop_phishing_detection.png"),
    ("identity-theft", "desktop_identity_theft.png"),
    ("payment-fraud", "desktop_payment_fraud.png"),
    ("account-security", "desktop_account_security.png"),
    ("privacy-protection", "desktop_privacy_protection.png"),
    ("ai-risk-assessment", "desktop_unified_risk.png"),
    ("threat-alerts", "desktop_threat_alerts.png"),
    ("incident-management", "desktop_incident_management.png"),
    ("evidence-reports", "desktop_evidence_reports.png"),
    ("family-protection", "desktop_family_protection.png"),
]

TABLET_VIEWS = [
    ("dashboard", "tablet_dashboard.png"),
    ("document-verification", "tablet_document_verification.png"),
    ("phishing-detection", "tablet_phishing_detection.png"),
    ("account-security", "tablet_account_security.png"),
    ("ai-risk-assessment", "tablet_unified_risk.png"),
]

MOBILE_VIEWS = [
    ("dashboard", "mobile_dashboard.png"),
    ("document-verification", "mobile_document_verification.png"),
    ("phishing-detection", "mobile_phishing_detection.png"),
    ("account-security", "mobile_account_security.png"),
    ("threat-alerts", "mobile_threat_alerts.png"),
]

def capture(tab, filename, width, height):
    url = f"{BASE_URL}/?tab={tab}"
    out_path = os.path.join(OUTPUT_DIR, filename)
    cmd = [
        CHROME_PATH,
        "--headless=new",
        f"--user-data-dir={PROFILE_DIR}",
        f"--screenshot={out_path}",
        f"--window-size={width},{height}",
        "--virtual-time-budget=2500",
        "--hide-scrollbars",
        url
    ]
    res = subprocess.run(cmd, capture_output=True, text=True)
    size = os.path.getsize(out_path) if os.path.exists(out_path) else 0
    print(f"[{width}x{height}] {tab:24} -> {filename:32} ({size} bytes)")

def main():
    print("=== Milestone 17 Browser Acceptance Screenshot Capture ===")
    print("\n1. Capturing Desktop (1440x900)...")
    for tab, fn in DESKTOP_VIEWS:
        capture(tab, fn, 1440, 900)
        time.sleep(0.3)

    print("\n2. Capturing Tablet (1024x768)...")
    for tab, fn in TABLET_VIEWS:
        capture(tab, fn, 1024, 768)
        time.sleep(0.3)

    print("\n3. Capturing Mobile (390x844)...")
    for tab, fn in MOBILE_VIEWS:
        capture(tab, fn, 390, 844)
        time.sleep(0.3)

    print("\nAll screenshot captures completed.")

if __name__ == "__main__":
    main()


import os
import subprocess
import tempfile
import time
from pathlib import Path

CHROME_PATH = os.environ.get("CHROME_PATH", r"C:\Program Files\Google\Chrome\Application\chrome.exe")
PROFILE_DIR = os.path.join(tempfile.gettempdir(), "chrome-profile-m19-2")
OUTPUT_DIR = str(Path(__file__).resolve().parent.parent / "docs" / "screenshots" / "m19_2")
BASE_URL = os.environ.get("PREVIEW_URL", "http://localhost:4173")

os.makedirs(OUTPUT_DIR, exist_ok=True)

ROUTES = [
    ("dashboard", "dashboard"),
    ("document-verification", "document_verification"),
    ("face-verification", "face_verification"),
    ("deepfake-detection", "deepfake_detection"),
    ("phishing-detection", "phishing_detection"),
    ("identity-theft", "identity_theft"),
    ("payment-fraud", "payment_fraud"),
    ("account-security", "account_security"),
    ("privacy-protection", "privacy_protection"),
    ("ai-risk-assessment", "unified_risk"),
    ("threat-alerts", "threat_alerts"),
    ("incident-management", "incident_management"),
    ("evidence-reports", "evidence_vault"),
    ("family-protection", "family_protection"),
    ("system-status", "system_status"),
]

VIEWPORTS = [
    ("desktop", 1440, 900),
    ("tablet", 1024, 768),
    ("mobile", 390, 844),
]

def capture(tab, name, device_name, width, height):
    filename = f"{device_name}_{name}.png"
    out_path = os.path.join(OUTPUT_DIR, filename)
    url = f"{BASE_URL}/?tab={tab}"
    cmd = [
        CHROME_PATH,
        "--headless=new",
        f"--user-data-dir={PROFILE_DIR}",
        f"--screenshot={out_path}",
        f"--window-size={width},{height}",
        "--virtual-time-budget=3000",
        "--hide-scrollbars",
        url
    ]
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=20)
        size = os.path.getsize(out_path) if os.path.exists(out_path) else 0
        status = "OK" if size > 10000 else "FAILED/EMPTY"
        print(f"[{device_name:7} {width}x{height}] {tab:24} -> {filename:35} [{status} {size:,} bytes]")
        return True, size
    except Exception as e:
        print(f"[{device_name:7} {width}x{height}] {tab:24} -> ERROR: {e}")
        return False, 0

def main():
    print("=== Milestone 19.2 Production Preview Responsive Screenshot Audit ===")
    total_tests = len(ROUTES) * len(VIEWPORTS)
    print(f"Total captures planned: {len(ROUTES)} routes x {len(VIEWPORTS)} viewports = {total_tests} captures\n")

    results = []
    start_time = time.time()

    for dev_name, w, h in VIEWPORTS:
        print(f"--- Capturing {dev_name.upper()} ({w}x{h}) ---")
        for tab, name in ROUTES:
            success, size = capture(tab, name, dev_name, w, h)
            results.append((dev_name, tab, name, w, h, success, size))
            time.sleep(0.2)
        print()

    duration = time.time() - start_time
    passed = sum(1 for r in results if r[5] and r[6] > 10000)
    print(f"=== Capture Summary ===")
    print(f"Total: {total_tests} | Passed: {passed} | Duration: {duration:.2f}s")
    print(f"Output directory: {OUTPUT_DIR}")

if __name__ == "__main__":
    main()

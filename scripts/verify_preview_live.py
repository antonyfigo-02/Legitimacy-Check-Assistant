import os
import urllib.request

BYPASS_TOKEN = os.getenv("VERCEL_BYPASS_TOKEN", "")
BASE_URL = os.getenv("PREVIEW_URL", "http://localhost:4173")

headers = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
}
if BYPASS_TOKEN:
    headers["x-vercel-protection-bypass"] = BYPASS_TOKEN

req = urllib.request.Request(BASE_URL + "/", headers=headers)
with urllib.request.urlopen(req) as resp:
    print("Preview Root Status:", resp.status)
    body = resp.read().decode("utf-8")
    print("Length:", len(body))
    print("Has root div:", '<div id="root"></div>' in body)
    print("Has compiled JS bundle:", "/assets/index-" in body)
    print("Has compiled CSS bundle:", "/assets/index-" in body and ".css" in body)
    print("Has raw main.tsx (should be False):", "main.tsx" in body)

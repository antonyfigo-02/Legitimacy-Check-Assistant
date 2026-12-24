import urllib.request
import re

url = 'https://idguard-ten.vercel.app/'
print(f'Probing production URL: {url}')
req = urllib.request.Request(url, headers={'User-Agent': 'Mozilla/5.0 IDGuard-Verifier/1.0'})
with urllib.request.urlopen(req, timeout=10) as resp:
    status = resp.status
    headers = dict(resp.headers)
    body = resp.read().decode('utf-8')

print(f'Status Code: {status}')
print(f'Content Length: {len(body)} bytes')
title_match = re.search(r'<title>(.*?)</title>', body)
print(f'Title: {title_match.group(1) if title_match else "None"}')
print(f'Root div present: {"<div id=\"root\"></div>" in body}')
print(f'Raw main.tsx present (must be False): {"main.tsx" in body}')

# Extract bundle assets
scripts = re.findall(r'src="(/assets/[^"]+)"', body)
links = re.findall(r'href="(/assets/[^"]+)"', body)
print(f'Scripts found: {scripts}')
print(f'Styles found: {links}')

# Verify bundle asset loads with HTTP 200
for s in scripts + links:
    asset_url = f'https://idguard-ten.vercel.app{s}'
    try:
        with urllib.request.urlopen(asset_url) as r:
            print(f'  [PASS] {s} -> HTTP {r.status} ({len(r.read())} bytes)')
    except Exception as e:
        print(f'  [FAIL] {s} -> FAILED: {e}')


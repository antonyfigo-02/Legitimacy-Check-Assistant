"""
IDGuard Production WSGI Entry Point
For production deployments (Gunicorn / Waitress / Railway / Docker).
Imports the Flask application via the create_app factory with APP_ENV='production'.
"""
import os
import sys
from pathlib import Path
from dotenv import load_dotenv

# Ensure backend root is on sys.path
BASE_DIR = Path(__file__).resolve().parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

# Load .env file if present
load_dotenv(BASE_DIR / ".env", override=False)
load_dotenv(BASE_DIR.parent / ".env", override=False)

# Determine environment: default to production for wsgi entrypoint
env_name = os.getenv("APP_ENV", os.getenv("FLASK_ENV", "production"))

from app import create_app  # noqa: E402

app = create_app(env_name)

if __name__ == "__main__":
    port = int(os.environ.get("PORT", os.environ.get("FLASK_PORT", 5000)))
    host = os.environ.get("HOST", "0.0.0.0")
    print(f"[*] Starting IDGuard WSGI production server on http://{host}:{port} [{env_name}]")
    app.run(host=host, port=port)


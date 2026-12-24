"""
IDGuard Root WSGI Entry Point
For production Docker containers or root-level WSGI invocations.
"""
import sys
from pathlib import Path

# Add backend directory to sys.path
BACKEND_DIR = Path(__file__).resolve().parent / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from wsgi import app  # noqa: E402, F401


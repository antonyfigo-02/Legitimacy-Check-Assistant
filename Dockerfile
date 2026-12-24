# syntax=docker/dockerfile:1
# IDGuard Production Multi-Platform Docker Container
# Python 3.13-slim with system Tesseract OCR, OpenCV runtime dependencies, and Gunicorn WSGI.

FROM python:3.13-slim AS base

# Prevent Python from writing .pyc files and buffer stdout/stderr
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    APP_ENV=production \
    PORT=5000 \
    IDGUARD_STORAGE_DIR=/app/storage

# Install system dependencies:
# - tesseract-ocr, tesseract-ocr-eng for Document Analysis OCR
# - libgl1, libglib2.0-0 for OpenCV / image processing
# - curl for Docker HEALTHCHECK
RUN apt-get update && apt-get install -y --no-install-recommends \
    tesseract-ocr \
    tesseract-ocr-eng \
    libgl1 \
    libglib2.0-0 \
    curl \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Create unprivileged idguard user and group
RUN groupadd -g 1000 idguard && \
    useradd -u 1000 -g idguard -s /bin/bash -m idguard

# Set working directory
WORKDIR /app

# Copy dependency specifications first to leverage Docker layer caching
COPY backend/requirements.txt /app/backend/requirements.txt

# Install Python production dependencies
RUN pip install --no-cache-dir --upgrade pip setuptools wheel && \
    pip install --no-cache-dir gunicorn && \
    pip install --no-cache-dir -r /app/backend/requirements.txt

# Create persistent storage directories and ensure ownership
RUN mkdir -p \
    /app/storage/documents \
    /app/storage/evidence_vault \
    /app/storage/reports \
    /app/storage/deepfake_temp \
    /app/backend/app/models/weights \
    && chown -R idguard:idguard /app

# Copy application source code
COPY --chown=idguard:idguard backend /app/backend
COPY --chown=idguard:idguard database /app/database
COPY --chown=idguard:idguard wsgi.py /app/wsgi.py

# Switch to unprivileged user
USER idguard

# Expose HTTP port
EXPOSE 5000

# Container healthcheck targeting the public /api/v1/health probe
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD curl -f http://127.0.0.1:${PORT:-5000}/api/v1/health || exit 1

# Launch production Gunicorn WSGI server
CMD ["sh", "-c", "exec gunicorn --bind 0.0.0.0:${PORT:-5000} --workers 2 --threads 4 --timeout 120 --access-logfile - --error-logfile - wsgi:app"]


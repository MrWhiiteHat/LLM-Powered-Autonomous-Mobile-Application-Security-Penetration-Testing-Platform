# ==============================================================================
# Mobile Security Agent (MSA v2.0) - Cloud & Docker Production Image
# ==============================================================================

FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    DEBIAN_FRONTEND=noninteractive \
    MSA_HOST=0.0.0.0

WORKDIR /app

# Install minimal OS dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    unzip \
    && rm -rf /var/lib/apt/lists/*

# Install lightweight Python runtime dependencies (uses pure in-memory BM25+TF-IDF RAG)
COPY backend/requirements-cloud.txt /app/backend/requirements-cloud.txt
RUN pip install --no-cache-dir --upgrade pip && \
    pip install --no-cache-dir -r /app/backend/requirements-cloud.txt

# Copy application source code & static UI
COPY backend/ /app/backend/
COPY frontend/ /app/frontend/
COPY LICENSE* README.md /app/

# Create runtime artifact directories
RUN mkdir -p /app/uploads /app/reports /app/logs

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=10s --start-period=15s --retries=3 \
    CMD sh -c 'curl -f "http://localhost:${PORT:-8000}/api/health" || exit 1'

# Respect cloud-injected PORT (Render / Railway / Fly / Cloud Run)
WORKDIR /app/backend
CMD ["sh", "-c", "python -m uvicorn main:app --host 0.0.0.0 --port ${PORT:-8000}"]

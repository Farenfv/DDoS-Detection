# DDoS Detection System - Production Docker Image
# Multi-stage build for smaller final image

# Build stage
FROM python:3.12-slim AS builder

WORKDIR /build

# Install build dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    && rm -rf /var/lib/apt/lists/*

# Copy dependency files
COPY pyproject.toml requirements.txt ./

# Install dependencies
RUN pip wheel --no-cache-dir --no-deps --wheel-dir /build/wheels \
    -r requirements.txt

# Production stage
FROM python:3.12-slim

# Labels for container metadata
LABEL org.opencontainers.image.title="DDoS Detection System"
LABEL org.opencontainers.image.description="Host-based DDoS detection with real-time web dashboard"
LABEL org.opencontainers.image.source="https://github.com/Farenfv/DDoS-Detection"
LABEL org.opencontainers.image.authors="Farenfv"

# Create non-root user for security
RUN groupadd --gid 1000 ddos \
    && useradd --uid 1000 --gid ddos --shell /bin/bash --create-home ddos

WORKDIR /app

# Install runtime dependencies only
RUN apt-get update && apt-get install -y --no-install-recommends \
    libpcap0.8 \
    && rm -rf /var/lib/apt/lists/*

# Copy wheels from builder and install
COPY --from=builder /build/wheels /wheels
RUN pip install --no-cache-dir /wheels/*.whl \
    && rm -rf /wheels

# Copy application code
COPY --chown=ddos:ddos . .

# Install the package
RUN pip install --no-cache-dir -e .

# Create directories for logs
RUN mkdir -p /app/logs && chown -R ddos:ddos /app/logs

# Environment defaults
ENV WEB_HOST=0.0.0.0 \
    WEB_PORT=5000 \
    LOG_LEVEL=INFO \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

# Expose the dashboard port
EXPOSE 5000

# Health check
HEALTHCHECK --interval=30s --timeout=10s --start-period=5s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:5000/api/status')" || exit 1

# Switch to non-root user
USER ddos

# Entry point
ENTRYPOINT ["python", "-m", "ddos_detection"]
CMD ["--host", "0.0.0.0", "--port", "5000"]

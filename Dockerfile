# DDoS Detection System - Production Docker Image
FROM python:3.12-slim

# Labels for container metadata
LABEL org.opencontainers.image.title="DDoS Detection System"
LABEL org.opencontainers.image.description="Host-based DDoS detection with real-time web dashboard and desktop GUI"
LABEL org.opencontainers.image.source="https://github.com/Farenfv/DDoS-Detection"
LABEL org.opencontainers.image.authors="Farenfv"

# Create non-root user for security
RUN groupadd --gid 1000 ddos \
    && useradd --uid 1000 --gid 1000 --shell /bin/bash --create-home ddos

WORKDIR /app

# libpcap runtime for scapy packet capture (falls back to connection mode)
RUN apt-get update && apt-get install -y --no-install-recommends \
    libpcap0.8 \
    && rm -rf /var/lib/apt/lists/*

# Copy application code (.dockerignore excludes .git, tests, venvs, logs)
COPY --chown=ddos:ddos . .

# Install the package (and the dependencies declared in pyproject.toml).
# The previous two-stage build wheeled requirements.txt --no-deps and then
# re-resolved everything with an editable install anyway, so it isolated
# nothing while doubling the build time; a plain install is honest.
RUN pip install --no-cache-dir . \
    && mkdir -p /app/logs && chown -R ddos:ddos /app/logs

# Environment defaults
ENV WEB_HOST=0.0.0.0 \
    WEB_PORT=5000 \
    LOG_LEVEL=INFO \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

# Expose the dashboard port
EXPOSE 5000

# Health check (probes /api/status, which stays 200 while the web layer is
# up; /api/health returns 503 when the monitor itself is degraded)
HEALTHCHECK --interval=30s --timeout=10s --start-period=5s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:5000/api/status')" || exit 1

# Switch to non-root user
USER ddos

# Entry point
ENTRYPOINT ["python", "-m", "ddos_detection"]
CMD ["--host", "0.0.0.0", "--port", "5000"]

# Production Dockerfile for Guardian AI Security Patch Agent
FROM python:3.9-slim

# Security: install curl for healthchecks and patch utility
RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    git \
    patch \
    && rm -rf /var/lib/apt/lists/*

# Create non-root system user and directories
RUN groupadd -g 1000 guardian && \
    useradd -u 1000 -g guardian -m -s /bin/bash guardian && \
    mkdir -p /app /data /tmp/guardian_work && \
    chown -R guardian:guardian /app /data /tmp/guardian_work

WORKDIR /app

# Install dependencies as guardian user
COPY --chown=guardian:guardian requirements.txt .
USER guardian
ENV PATH="/home/guardian/.local/bin:${PATH}" \
    GUARDIAN_DB_PATH="/data/guardian.db" \
    GUARDIAN_WORKDIR="/tmp/guardian_work"

RUN pip install --no-cache-dir --user -r requirements.txt

# Copy source code
COPY --chown=guardian:guardian . .

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
    CMD curl -f http://localhost:8000/healthz || exit 1

ENTRYPOINT ["python", "-m", "guardian.cli", "server", "--host", "0.0.0.0", "--port", "8000"]

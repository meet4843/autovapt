# AutoVAPT - bundles Python deps + Nuclei. For authorized testing only.
FROM python:3.12-slim

ARG NUCLEI_VERSION=3.11.1
ENV PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1

# System deps: curl + unzip to fetch Nuclei.
RUN apt-get update && apt-get install -y --no-install-recommends \
        curl unzip ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Install Nuclei (pinned; override with --build-arg NUCLEI_VERSION=...).
RUN set -eux; \
    arch="$(dpkg --print-architecture)"; \
    case "$arch" in amd64) A=amd64;; arm64) A=arm64;; *) A=amd64;; esac; \
    curl -fsSL "https://github.com/projectdiscovery/nuclei/releases/download/v${NUCLEI_VERSION}/nuclei_${NUCLEI_VERSION}_linux_${A}.zip" -o /tmp/nuclei.zip; \
    unzip -o /tmp/nuclei.zip -d /usr/local/bin nuclei; \
    chmod +x /usr/local/bin/nuclei; \
    rm /tmp/nuclei.zip; \
    nuclei -version || true

WORKDIR /app
COPY requirements.txt pyproject.toml README.md ./
COPY autovapt ./autovapt
RUN pip install -r requirements.txt && pip install .

# Non-root user for safety.
RUN useradd -m scanner && mkdir -p /app/reports && chown -R scanner /app
USER scanner

ENTRYPOINT ["autovapt"]
CMD ["--help"]

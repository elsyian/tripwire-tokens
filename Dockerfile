# syntax=docker/dockerfile:1
# Minimal, non-root image for the tripwire listener.
#   docker build -t tripwire-tokens .
#   docker run -d --name tripwire -p 8088:8088 -v tripwire-data:/data tripwire-tokens
FROM python:3.15-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    TRIPWIRE_DB=/data/tripwire.db

WORKDIR /src
COPY pyproject.toml README.md LICENSE ./
COPY tripwire ./tripwire
RUN pip install . \
    && rm -rf /src \
    && useradd --system --uid 10001 --user-group --home-dir /data --shell /usr/sbin/nologin tripwire \
    && mkdir -p /data \
    && chown tripwire:tripwire /data

USER tripwire
WORKDIR /data
VOLUME ["/data"]
EXPOSE 8088

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8088/healthz', timeout=3)"]

ENTRYPOINT ["tripwire"]
CMD ["listen", "--host", "0.0.0.0", "--port", "8088", "--log", "/data/tripwire-alerts.jsonl"]

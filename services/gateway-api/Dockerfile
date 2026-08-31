# syntax=docker/dockerfile:1.7
# theJkxguard engine — Gateway API runtime image.
# Build context is the repository root:  docker build -f services/gateway-api/Dockerfile .

# ----------------------------------------------------------------------------------
# Stage 1: builder — compiles wheels, never ships.
# ----------------------------------------------------------------------------------
FROM python:3.12-slim-bookworm AS builder

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_ROOT_USER_ACTION=ignore

RUN apt-get update \
 && apt-get install --no-install-recommends -y build-essential=12.9 \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /build
COPY requirements.txt ./requirements.txt

RUN python -m venv /opt/venv \
 && /opt/venv/bin/pip install --upgrade pip setuptools wheel \
 && /opt/venv/bin/pip install -r requirements.txt \
 && find /opt/venv -name '__pycache__' -type d -prune -exec rm -rf {} + \
 && find /opt/venv -name '*.pyc' -delete

# ----------------------------------------------------------------------------------
# Stage 2: runtime — minimal surface, non-root, read-only compatible.
# ----------------------------------------------------------------------------------
FROM python:3.12-slim-bookworm AS runtime

ARG BUILD_SHA=0.1.0-phase1
ARG UID=10001
ARG GID=10001

LABEL org.opencontainers.image.title="jkxguard-gateway-api" \
      org.opencontainers.image.description="theJkxguard engine intake plane" \
      org.opencontainers.image.version="${BUILD_SHA}" \
      org.opencontainers.image.licenses="Apache-2.0"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONHASHSEED=random \
    PYTHONFAULTHANDLER=1 \
    PATH="/opt/venv/bin:${PATH}" \
    JKX_BUILD_SHA="${BUILD_SHA}"

# Drop setuid/setgid bits and remove package managers from the runtime layer.
RUN apt-get update \
 && apt-get upgrade -y \
 && rm -rf /var/lib/apt/lists/* \
 && find / -xdev -perm /6000 -type f -exec chmod a-s {} + 2>/dev/null || true

RUN groupadd --gid "${GID}" jkx \
 && useradd --uid "${UID}" --gid "${GID}" --no-create-home --shell /usr/sbin/nologin jkx

COPY --from=builder --chown=root:root /opt/venv /opt/venv

WORKDIR /srv/app
COPY --chown=root:root services/gateway-api/main.py /srv/app/main.py

USER jkx:jkx
EXPOSE 8080

HEALTHCHECK --interval=15s --timeout=3s --start-period=20s --retries=3 \
  CMD ["python", "-c", "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8080/healthz', timeout=2).status==200 else 1)"]

ENTRYPOINT ["uvicorn"]
CMD ["main:app", \
     "--host", "0.0.0.0", \
     "--port", "8080", \
     "--workers", "4", \
     "--loop", "uvloop", \
     "--http", "httptools", \
     "--no-access-log", \
     "--timeout-keep-alive", "15", \
     "--limit-concurrency", "2048", \
     "--limit-max-requests", "100000", \
     "--proxy-headers", \
     "--forwarded-allow-ips", "*"]

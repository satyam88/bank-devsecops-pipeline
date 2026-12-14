# syntax=docker/dockerfile:1
# ---------------------------------------------------------------------------
# Hardened multi-stage image for the SecureBank Transfer API
#  - base image pinned by DIGEST (a tag can be re-pointed, a digest cannot)
#  - build tools stay in the builder stage, never in the runtime image
#  - runs as a non-root user with a fixed UID (K8s runAsNonRoot)
#  - no secrets baked in: BANK_API_KEY is injected at runtime
# In a bank, the base comes from the internal "golden image" registry.
# ---------------------------------------------------------------------------

FROM python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7 AS builder
ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /build
COPY requirements.txt .
RUN python -m venv /opt/venv \
 && /opt/venv/bin/pip install --upgrade pip \
 && /opt/venv/bin/pip install -r requirements.txt

FROM python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7 AS runtime
LABEL org.opencontainers.image.title="securebank-transfer-api" \
      org.opencontainers.image.description="Demo banking API for the DevSecOps pipeline lab"
ENV PATH="/opt/venv/bin:$PATH" \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1
# 1) Apply OS security patches the base image does not have yet
# 2) Remove pip/setuptools: no package manager in a runtime image
#    (they also carry their own vendored libraries with CVEs)
# hadolint ignore=DL3005,DL3008
RUN apt-get update \
 && apt-get upgrade -y --no-install-recommends \
 && rm -rf /var/lib/apt/lists/* \
 && python -m pip uninstall -y pip setuptools wheel \
 && groupadd --system --gid 10001 app \
 && useradd --system --uid 10001 --gid app --no-create-home --shell /usr/sbin/nologin app
COPY --from=builder /opt/venv /opt/venv
RUN /opt/venv/bin/python -m pip uninstall -y pip setuptools wheel 2>/dev/null || true
WORKDIR /srv
COPY --chown=10001:10001 app ./app
USER 10001:10001
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s --retries=3 \
  CMD ["python", "-c", "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8080/health', timeout=2).status == 200 else 1)"]
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8080", "--no-server-header", "--proxy-headers"]

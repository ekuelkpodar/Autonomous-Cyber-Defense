# Multi-stage: build the web console, then a slim Python runtime that serves API + static files.
# Behind a TLS-inspecting proxy, pass its CA as the optional build secret `extra_ca`
# (see docs/runbook.md). The CA is used during the build only and is not stored in the image.
FROM node:22-slim@sha256:be979e5523c76fa4d5ca4ebd3099078f220aa47ec39c48ad5b5df9314debd6eb AS web
WORKDIR /web
COPY apps/web/package.json apps/web/package-lock.json ./
RUN --mount=type=secret,id=extra_ca,required=false \
    if [ -s /run/secrets/extra_ca ]; then export NODE_EXTRA_CA_CERTS=/run/secrets/extra_ca; fi; \
    npm ci --no-audit --no-fund
COPY apps/web/ ./
RUN npm run build

FROM python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
# The base image is pinned by digest, so it does not pick up Debian security updates by itself.
# Apply them at build time; the SBOM written in CI lists the packages the image really contains.
# (apt fetches as an unprivileged user, so the optional CA is mounted world-readable; it is a public certificate.)
RUN --mount=type=secret,id=extra_ca,required=false,mode=0444 \
    if [ -s /run/secrets/extra_ca ]; then APT_CA="-o Acquire::https::CAInfo=/run/secrets/extra_ca"; fi; \
    sed -i 's|http://deb.debian.org|https://deb.debian.org|g' /etc/apt/sources.list.d/debian.sources && \
    apt-get $APT_CA update && apt-get $APT_CA -y --no-install-recommends upgrade && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY requirements.lock ./
RUN --mount=type=secret,id=extra_ca,required=false \
    if [ -s /run/secrets/extra_ca ]; then export PIP_CERT=/run/secrets/extra_ca; fi; \
    pip install --no-cache-dir -r requirements.lock
COPY . .
COPY --from=web /web/dist apps/web/dist
RUN useradd --system --uid 10001 acip && mkdir -p /app/var && chown -R acip /app/var
USER acip
EXPOSE 8000
CMD ["python", "-m", "uvicorn", "apps.api.main:app", "--host", "0.0.0.0", "--port", "8000"]

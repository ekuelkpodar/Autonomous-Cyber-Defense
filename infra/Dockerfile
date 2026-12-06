# Multi-stage: build the web console, then a slim Python runtime that serves API + static files.
# Behind a TLS-inspecting proxy, pass its CA as the optional build secret `extra_ca`
# (see docs/runbook.md). The CA is used during the build only and is not stored in the image.
FROM node:22-slim AS web
WORKDIR /web
COPY apps/web/package.json apps/web/package-lock.json ./
RUN --mount=type=secret,id=extra_ca,required=false \
    if [ -s /run/secrets/extra_ca ]; then export NODE_EXTRA_CA_CERTS=/run/secrets/extra_ca; fi; \
    npm ci --no-audit --no-fund
COPY apps/web/ ./
RUN npm run build

FROM python:3.13-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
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

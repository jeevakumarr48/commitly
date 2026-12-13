# Commitly public demo for small free hosts (Render free, 512 MB). Same image as ../../Dockerfile, plus one step:
# the real scanners scan the labeled sample (and the sample pull request) at BUILD time, and the results are baked
# in. At runtime SF_DEMO_LIVE_SCANS=false turns off new scans, because five scanners need ~2 GB. Blueprint: render.yaml
#
# Base image notes (from the main Dockerfile):
# Commitly all-in-one image: dashboard + API + all five scanners, one public port.
# Used for the public demo (Render, Hugging Face Spaces, any Docker host):
#   docker build -t commitly . && docker run -p 7860:7860 commitly      -> http://localhost:7860
# Local development does not need this: see README "Quick start".

FROM node:22-bookworm-slim AS web
WORKDIR /web
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY frontend/ ./
# Same origin: the browser calls /api on the host that served the page.
ENV NEXT_PUBLIC_API_URL="" NEXT_OUTPUT=standalone NEXT_TELEMETRY_DISABLED=1
RUN npm run build

FROM python:3.12-slim-bookworm
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 \
    SF_DATA_DIR=/data SF_DATABASE_URL=sqlite:////data/commitly.db \
    SF_FRONTEND_PROXY=http://127.0.0.1:3000 SF_TRIVY_OFFLINE=true PORT=7860
RUN apt-get update && apt-get install -y --no-install-recommends git ca-certificates curl && rm -rf /var/lib/apt/lists/*
COPY --from=web /usr/local/bin/node /usr/local/bin/node
# Scanner binaries: pinned, each checked against its published SHA-256.
RUN set -e; cd /tmp; fetch() { curl -sSfL -o p.tgz "$1"; echo "$2  p.tgz" | sha256sum -c --quiet -; tar -xzf p.tgz -C /usr/local/bin "$3"; rm p.tgz; }; \
    fetch https://github.com/gitleaks/gitleaks/releases/download/v8.21.2/gitleaks_8.21.2_linux_x64.tar.gz 5bc41815076e6ed6ef8fbecc9d9b75bcae31f39029ceb55da08086315316e3ba gitleaks; \
    fetch https://github.com/aquasecurity/trivy/releases/download/v0.69.3/trivy_0.69.3_Linux-64bit.tar.gz 1816b632dfe529869c740c0913e36bd1629cb7688bd5634f4a858c1d57c88b75 trivy; \
    fetch https://github.com/anchore/syft/releases/download/v1.18.1/syft_1.18.1_linux_amd64.tar.gz 066c251652221e4d44fcc4d115ce3df33a91769da38c830a8533199db2f65aab syft
WORKDIR /app
COPY backend/requirements.txt backend/
RUN pip install -r backend/requirements.txt semgrep checkov
RUN useradd --create-home --uid 1000 app && mkdir -p /data && chown app /data
USER app
# Vulnerability database baked into the image, so scans work offline and start fast.
RUN trivy fs --download-db-only --cache-dir /home/app/.cache/trivy -q
COPY --chown=app backend/app backend/app
COPY --chown=app backend/rules backend/rules
COPY --chown=app samples samples
COPY --chown=app --from=web /web/.next/standalone web/
COPY --chown=app --from=web /web/.next/static web/.next/static
COPY --chown=app --from=web /web/public web/public
COPY --chown=app deploy/start.sh /app/start.sh
# Pre-scan the sample with the real scanners (license lookup on: the build has network).
RUN cd /app/backend && SF_LICENSE_LOOKUP=true python -m app.demo_seed
ENV SF_PUBLIC_DEMO=true SF_DEMO_LIVE_SCANS=false
EXPOSE 7860
CMD ["sh", "/app/start.sh"]

# SentinelForge API. Small by default; scanners are opt-in to keep the image light.
#   docker build -t sentinelforge-api backend
#   docker build --build-arg INSTALL_PY_SCANNERS=true -t sentinelforge-api backend   # + Semgrep, Checkov (~400 MB more)
FROM python:3.12-slim
ARG INSTALL_PY_SCANNERS=false
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 SF_DATA_DIR=/data SF_DATABASE_URL=sqlite:////data/sentinelforge.db
RUN apt-get update && apt-get install -y --no-install-recommends git && rm -rf /var/lib/apt/lists/* \
 && useradd --create-home --uid 10001 app && mkdir /data && chown app /data
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt \
 && if [ "$INSTALL_PY_SCANNERS" = "true" ]; then pip install --no-cache-dir semgrep checkov; fi
COPY app ./app
COPY rules ./rules
USER app
EXPOSE 8000
# Gitleaks, Trivy and Syft are single static binaries: mount them into /usr/local/bin or set SF_SCANNER_BIN_*.
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]

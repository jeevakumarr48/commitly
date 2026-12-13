#!/bin/sh
# Starts the dashboard on an internal port and the API (which also proxies the dashboard) on $PORT.
set -e
cd /app/web && HOSTNAME=127.0.0.1 PORT=3000 node server.js &
cd /app/backend && exec python -m uvicorn app.main:app --host 0.0.0.0 --port "${PORT:-7860}" --proxy-headers

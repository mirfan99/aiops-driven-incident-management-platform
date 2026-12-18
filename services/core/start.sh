#!/bin/bash
set -eu
uvicorn incident_api:app --host 0.0.0.0 --port 8080 --no-server-header &
API_PID=$!
python analytics.py &
ANALYTICS_PID=$!
term() { kill "$API_PID" "$ANALYTICS_PID" 2>/dev/null || true; }
trap term INT TERM EXIT
wait -n "$API_PID" "$ANALYTICS_PID"

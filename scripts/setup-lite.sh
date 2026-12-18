#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p secrets
chmod 700 secrets
for f in api_token remediator_token chaos_token grafana_admin; do
  if [[ ! -s "secrets/$f" ]]; then openssl rand -hex 32 > "secrets/$f"; fi; chmod 644 "secrets/$f"
done
if ! command -v docker >/dev/null 2>&1; then echo "Docker is required (Podman users: use podman-compose if supported)."; exit 1; fi
docker compose config -q
echo "Secrets created and Compose configuration validated."

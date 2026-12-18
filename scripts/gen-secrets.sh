#!/usr/bin/env bash
# Generates random secrets once. Files are git-ignored. Never reuse these outside the demo.
set -euo pipefail
cd "$(dirname "$0")/.."
umask 077
mkdir -p secrets
chmod 700 secrets
gen() { [ -s "secrets/$1" ] || { head -c 32 /dev/urandom | base64 | tr -d '=+/\n' > "secrets/$1"; echo "created secrets/$1"; }; }
for s in api_token remediator_token chaos_token grafana_admin; do gen "$s"; done
chmod 700 secrets && chmod 644 secrets/*     # container users must read mounted secret files; host directory remains private
printf 'API_TOKEN=%s\n' "$(cat secrets/api_token)" > .env      # only used by falcosidekick's header env var
chmod 600 .env
echo "Grafana login: admin / $(cat secrets/grafana_admin)"

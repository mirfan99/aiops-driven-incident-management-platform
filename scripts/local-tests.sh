#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
echo '[1/3] Python compile check'
python3 -m compileall -q services tests

echo '[2/3] Compose YAML structural parse'
python3 - <<'PY'
import yaml
with open('docker-compose.yml', encoding='utf-8') as f:
    cfg=yaml.safe_load(f)
assert isinstance(cfg, dict) and isinstance(cfg.get('services'), dict)
print(f"Parsed {len(cfg['services'])} services")
PY

echo '[3/3] Unit tests'
python3 -m unittest discover -s tests/unit -v

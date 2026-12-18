#!/usr/bin/env python3
"""Offline structural validation for the AIOps Compose project."""
from pathlib import Path
import sys
try:
    import yaml
except ImportError:
    print("PyYAML is needed for this validator. Install: python3 -m pip install pyyaml", file=sys.stderr)
    raise SystemExit(2)
ROOT = Path(__file__).resolve().parents[1]
compose = yaml.safe_load((ROOT / "docker-compose.yml").read_text())
errors = []
services = compose.get("services", {})
for name, svc in services.items():
    build = svc.get("build")
    if isinstance(build, str):
        path = ROOT / build
        if not path.is_dir() or not (path / "Dockerfile").is_file():
            errors.append(f"{name}: build context missing Dockerfile: {build}")
    elif isinstance(build, dict):
        path = ROOT / build.get("context", ".")
        if not path.is_dir() or not (path / build.get("dockerfile", "Dockerfile")).is_file():
            errors.append(f"{name}: build context/Dockerfile missing")
for name, secret in compose.get("secrets", {}).items():
    file = secret.get("file") if isinstance(secret, dict) else None
    if file and not (ROOT / file).exists():
        print(f"INFO secret file missing (expected until make secrets): {file}")
for name, svc in services.items():
    for vol in svc.get("volumes", []) or []:
        if isinstance(vol, str) and not vol.startswith("/") and ":" in vol:
            source = vol.split(":", 1)[0]
            if source.startswith("./") and not (ROOT / source).exists():
                errors.append(f"{name}: bind source does not exist: {source}")
if errors:
    print("Project validation FAILED:")
    for e in errors: print(" -", e)
    raise SystemExit(1)
print(f"Project structure OK: {len(services)} services; build contexts and bind-mount paths exist.")

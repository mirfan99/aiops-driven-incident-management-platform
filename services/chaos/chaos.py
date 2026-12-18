"""chaos: Chaos-Monkey-style fault injector (slide 12). Faults go through demo-app's token-protected,
bounded /chaos endpoint, so the chaos container needs no Docker access."""
import argparse
import os
import random
import sys
import time

import requests

TARGET = os.getenv("TARGET_URL", "http://demo-app:8080")
TOKEN = open(os.environ["CHAOS_TOKEN_FILE"]).read().strip() if os.getenv("CHAOS_TOKEN_FILE") else os.getenv("CHAOS_TOKEN", "")
EXPERIMENTS = {
    "error_burst": {"fault": "error_burst", "rate": 0.9, "duration": 45},
    "latency": {"fault": "latency", "ms": 1500, "duration": 45},
    "dependency_down": {"fault": "dependency_down", "duration": 60},
    "memory_leak": {"fault": "memory_leak", "mb": 32, "duration": 60},
}


def inject(name: str) -> None:
    r = requests.post(f"{TARGET}/chaos", json=EXPERIMENTS[name], headers={"Authorization": f"Bearer {TOKEN}"}, timeout=5)
    print(f"[chaos] {name}: HTTP {r.status_code} {r.text}", flush=True)


def traffic(seconds: int) -> None:
    end = time.time() + seconds
    while time.time() < end:
        try:
            requests.get(f"{TARGET}/checkout", timeout=3)
        except requests.RequestException:
            pass
        time.sleep(0.1)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--once", choices=EXPERIMENTS)
    ap.add_argument("--traffic", action="store_true", help="steady background traffic (~10 req/s)")
    args = ap.parse_args()
    if args.traffic:
        while True:
            traffic(60)
    if args.once:                       # demo mode: inject + keep traffic flowing so alerts can fire
        inject(args.once)
        traffic(90)
        sys.exit(0)
    lo, hi = int(os.getenv("MIN_INTERVAL", "120")), int(os.getenv("MAX_INTERVAL", "300"))
    while True:                          # continuous monkey mode
        traffic(random.randint(lo, hi))
        inject(random.choice(list(EXPERIMENTS)))

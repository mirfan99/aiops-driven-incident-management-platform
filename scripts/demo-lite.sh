#!/usr/bin/env bash
# Chaos experiment: inject fault -> detect -> RCA -> auto-recover -> record result.
set -euo pipefail
cd "$(dirname "$0")/.."
API=http://127.0.0.1:8081
AUTH="Authorization: Bearer $(cat secrets/api_token)"
incidents() { curl -fsS -H "$AUTH" $API/incidents; }
field() { python3 -c 'import sys,json
d=json.load(sys.stdin); d=d if isinstance(d,list) else d.get("incidents",[])
new=[i for i in d if i["created"]>=float(sys.argv[1])]
print(new[0].get(sys.argv[2],"") if new else "")' "$@"; }
( while true; do curl -s -o /dev/null http://127.0.0.1:8000/checkout || true; sleep 0.5; done ) &
TRAFFIC=$!; trap 'kill $TRAFFIC' EXIT
echo "1) 30s of normal traffic"; sleep 30
START=$(date +%s)
echo "2) Injecting dependency_down"
curl -fsS -X POST http://127.0.0.1:8000/chaos -H "Authorization: Bearer $(cat secrets/chaos_token)" \
  -H 'Content-Type: application/json' -d '{"fault":"dependency_down","duration":300}'; echo
echo "3) Waiting for detection and recovery (no manual action)"
STATUS=""
for _ in $(seq 1 56); do
  sleep 5
  STATUS=$(incidents | field $START status)
  echo "   $(( $(date +%s)-START ))s status=${STATUS:-none}"
  [ "$STATUS" = closed ] && break
done
ID=$(incidents | field $START id)
[ -n "$ID" ] || { echo "FAIL: no incident. Check: docker compose logs aiops-core"; exit 1; }
echo "4) Incident report"; curl -fsS -H "$AUTH" $API/incidents/$ID/report; echo
[ "$STATUS" = closed ] || { echo "FAIL: incident not closed"; exit 1; }
mkdir -p evidence
echo "$(date -u +%FT%TZ),$ID,dependency_down,$(( $(date +%s)-START ))s,closed" | tee -a evidence/results.csv

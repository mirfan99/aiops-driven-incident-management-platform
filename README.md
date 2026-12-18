# AIOps incident platform (six containers)
Containers: demo-app, aiops-core, remediator, prometheus, grafana, loki.

## Run (Ubuntu, Docker Compose v2)
    ./scripts/setup-lite.sh
    docker compose up -d --build
    docker compose ps
    ./scripts/demo-lite.sh

Grafana: http://127.0.0.1:3000 (admin / contents of secrets/grafana_admin)
Forecasts need about 10 minutes of history; ML anomaly detection about 20.
Results of each demo run are appended to evidence/results.csv.

## Honest scope
- Dependency failure is detected by a circuit-breaker rule; ML (Isolation Forest + z-score) covers latency, errors and request rate.
- RCA uses a fixed dependency graph, not a graph neural network. "inventory" is simulated inside demo-app.
- Recovery clears the injected fault and checks health; it does not restart or scale containers.
- Not implemented: AWX/Rundeck, Litmus, tracing, log shipping, auto-scaling, PagerDuty.
- Some cost and security dashboard panels stay empty in this profile.

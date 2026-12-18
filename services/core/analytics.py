"""analytics: predictive analytics, anomaly detection, capacity forecasting (slides 7, 8, 9).

Pipeline: Prometheus (source/ingestion) -> windowing + feature extraction (processing)
          -> Redpanda/Kafka topic (storage/stream) -> IsolationForest + robust z-score (analysis)
          -> Prometheus gauges + incident-api webhook (consumption)
"""
import json
import logging
import os
import time

import numpy as np
import requests
from prometheus_client import Gauge, start_http_server
from sklearn.ensemble import IsolationForest
from statsmodels.tsa.holtwinters import ExponentialSmoothing

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("analytics")


def secret(name: str, default: str = "") -> str:
    path = os.getenv(f"{name}_FILE")
    if path and os.path.exists(path):
        with open(path) as fh:
            return fh.read().strip()
    return os.getenv(name, default)


PROM = os.getenv("PROMETHEUS_URL", "http://prometheus:9090")
INCIDENT_URL = os.getenv("INCIDENT_API_URL", "http://incident-api:8080")
API_TOKEN = secret("API_TOKEN")
INTERVAL = int(os.getenv("CYCLE_SECONDS", "30"))
Z_THRESHOLD = float(os.getenv("Z_THRESHOLD", "4.0"))
KAFKA = os.getenv("KAFKA_BROKERS", "")

# metric -> (PromQL, service)
ANOMALY_SERIES = {
    "p95_latency_seconds": ('histogram_quantile(0.95, sum by (le)(rate(demo_http_request_duration_seconds_bucket[1m])))', "demo-app"),
    "error_ratio": ('sum(rate(demo_http_requests_total{status=~"5.."}[1m])) / clamp_min(sum(rate(demo_http_requests_total[1m])), 1e-9)', "demo-app"),
}
# metric -> (PromQL, capacity threshold)
FORECAST_SERIES = {
    "demo_app_memory_mb": ('process_resident_memory_bytes{job="demo-app"} / 1048576', 256.0),
    "demo_app_cpu_cores": ('rate(process_cpu_seconds_total{job="demo-app"}[2m])', 0.85),
}

G_SCORE = Gauge("aiops_anomaly_score", "Isolation-forest anomaly score (higher=more anomalous)", ["metric"])
G_Z = Gauge("aiops_anomaly_zscore", "Robust z-score of latest point", ["metric"])
G_FLAG = Gauge("aiops_anomaly_flag", "1 while the metric is anomalous", ["metric"])
G_FC = Gauge("aiops_forecast_value", "Forecast value one hour ahead", ["metric"])
G_TTT = Gauge("aiops_forecast_time_to_threshold_seconds", "Seconds until forecast crosses capacity threshold", ["metric"])
G_CYCLE = Gauge("aiops_analytics_cycle_seconds", "Duration of last analytics cycle")
NO_BREACH = 30 * 86400

_producer = None
if KAFKA:
    try:
        from kafka import KafkaProducer
        _producer = KafkaProducer(bootstrap_servers=KAFKA.split(","), value_serializer=lambda v: json.dumps(v).encode(),
                                  retries=3, request_timeout_ms=5000, api_version_auto_timeout_ms=5000)
    except Exception as exc:  # noqa: BLE001
        log.warning("kafka disabled: %s", exc)


def query_range(expr: str, seconds: int, step: int) -> list[float]:
    end = time.time()
    r = requests.get(f"{PROM}/api/v1/query_range", timeout=10,
                     params={"query": expr, "start": end - seconds, "end": end, "step": step})
    r.raise_for_status()
    result = r.json()["data"]["result"]
    if not result:
        return []
    vals = [float(v) for _, v in result[0]["values"]]
    clean = []
    for v in vals:                       # forward-fill NaN/Inf
        clean.append(v if np.isfinite(v) else (clean[-1] if clean else 0.0))
    return clean


def features(x: np.ndarray, w: int = 5) -> np.ndarray:
    """value, first difference, rolling mean, rolling std."""
    diff = np.diff(x, prepend=x[0])
    mean = np.array([x[max(0, i - w + 1): i + 1].mean() for i in range(len(x))])
    std = np.array([x[max(0, i - w + 1): i + 1].std() for i in range(len(x))])
    return np.column_stack([x, diff, mean, std])


def detect(values: list[float], holdout: int = 3) -> tuple[float, float, bool]:
    """Train on history, score the newest points. Flag only if BOTH the isolation
    forest and a robust (median/MAD) z-score agree -> far fewer false pages."""
    x = np.asarray(values, dtype=float)
    train, recent = x[:-holdout], x[-holdout:]
    med = np.median(train)
    mad = np.median(np.abs(train - med)) * 1.4826
    scale = max(mad, 0.05 * abs(med), 1e-6)       # floor avoids div-by-zero on flat series
    z = float(np.max(np.abs(recent - med)) / scale)
    f = features(x)
    model = IsolationForest(n_estimators=100, contamination="auto", random_state=7).fit(f[:-holdout])
    score = float(-model.score_samples(f[-holdout:]).min())   # worst (most anomalous) recent sample
    iso_outlier = bool((model.predict(f[-holdout:]) == -1).any())
    return score, z, bool(iso_outlier and z >= Z_THRESHOLD)


def forecast(values: list[float], steps: int = 60) -> np.ndarray:
    model = ExponentialSmoothing(np.asarray(values), trend="add", damped_trend=True, seasonal=None).fit()
    return model.forecast(steps)


def push(metric: str, service: str, status: str, value: float, score: float) -> None:
    try:
        requests.post(f"{INCIDENT_URL}/webhook/anomaly", timeout=5, headers={"Authorization": f"Bearer {API_TOKEN}"},
                      json={"metric": metric, "service": service, "status": status,
                            "value": round(value, 4), "score": round(score, 3)})
    except requests.RequestException as exc:
        log.warning("incident-api unreachable: %s", exc)


def check_dependency(state: dict) -> None:
    """Rule-based check: an open circuit breaker means the inventory dependency is failing."""
    vals = query_range('max_over_time(demo_circuit_state{dependency="inventory"}[1m])', 60, 15)
    if not vals:
        return
    down = vals[-1] > 0
    if down != state.get("circuit", False):
        state["circuit"] = down
        push("circuit_open", "inventory", "firing" if down else "resolved", vals[-1], 1.0)


def cycle(state: dict) -> None:
    t0 = time.time()
    try:
        check_dependency(state)
    except Exception as exc:  # noqa: BLE001
        log.warning("dependency check failed: %s", exc)
    for name, (expr, service) in ANOMALY_SERIES.items():
        try:
            vals = query_range(expr, 3600, 30)
            if len(vals) < 40:
                continue
            score, z, flagged = detect(vals)
            G_SCORE.labels(name).set(score)
            G_Z.labels(name).set(z)
            G_FLAG.labels(name).set(1 if flagged else 0)
            if _producer:
                _producer.send("aiops.features", {"ts": t0, "metric": name, "value": vals[-1], "score": score, "z": z})
            prev = state.get(name, 0)
            if flagged:
                state[name] = 3                 # stays "firing" for 3 clean cycles (hysteresis)
                if prev == 0:
                    log.warning("ANOMALY %s value=%.4f z=%.1f score=%.2f", name, vals[-1], z, score)
                    push(name, service, "firing", vals[-1], score)
            elif prev > 0:
                state[name] = prev - 1
                if state[name] == 0:
                    push(name, service, "resolved", vals[-1], score)
        except Exception as exc:  # noqa: BLE001
            log.warning("anomaly %s failed: %s", name, exc)
    for name, (expr, threshold) in FORECAST_SERIES.items():
        try:
            vals = query_range(expr, 7200, 60)
            if len(vals) < 10:
                continue
            fc = forecast(vals)
            G_FC.labels(name).set(float(fc[-1]))
            hit = np.where(fc >= threshold)[0]
            G_TTT.labels(name).set(float((hit[0] + 1) * 60) if len(hit) else NO_BREACH)
        except Exception as exc:  # noqa: BLE001
            log.warning("forecast %s failed: %s", name, exc)
    G_CYCLE.set(time.time() - t0)


if __name__ == "__main__":
    start_http_server(8082)
    log.info("analytics started (cycle=%ss, z>=%s)", INTERVAL, Z_THRESHOLD)
    st: dict = {}
    while True:
        cycle(st)
        time.sleep(INTERVAL)

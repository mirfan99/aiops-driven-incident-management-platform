"""demo-app: the monitored workload (slides 11, 12, 15).

- Prometheus metrics (RED), OpenTelemetry traces -> Collector -> Jaeger
- Circuit breaker around the "inventory" dependency + load shedding
- Token-protected fault injection endpoint (used by the chaos service)
"""
import asyncio
import hmac
import os
import random
import time

from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import JSONResponse, Response
from opentelemetry import trace
from opentelemetry.exporter.otlp.proto.grpc.trace_exporter import OTLPSpanExporter
from opentelemetry.instrumentation.fastapi import FastAPIInstrumentor
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import BatchSpanProcessor
from prometheus_client import CONTENT_TYPE_LATEST, Counter, Gauge, Histogram, generate_latest


def secret(name: str, default: str = "") -> str:
    path = os.getenv(f"{name}_FILE")
    if path and os.path.exists(path):
        with open(path) as fh:
            return fh.read().strip()
    return os.getenv(name, default)


CHAOS_TOKEN = secret("CHAOS_TOKEN")
MAX_INFLIGHT = int(os.getenv("MAX_INFLIGHT", "40"))
OTLP_ENDPOINT = os.getenv("OTEL_EXPORTER_OTLP_ENDPOINT", "")

# ---------------------------------------------------------------- metrics
REQS = Counter("demo_http_requests_total", "HTTP requests", ["route", "status"])
LAT = Histogram(
    "demo_http_request_duration_seconds", "Request latency", ["route"],
    buckets=(0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5),
)
INFLIGHT = Gauge("demo_inflight_requests", "In-flight requests")
SHED = Counter("demo_load_shed_total", "Requests rejected by load shedding")
CIRCUIT = Gauge("demo_circuit_state", "0=closed 1=half-open 2=open", ["dependency"])
MEM_LEAK = Gauge("demo_leaked_bytes", "Bytes held by memory-leak fault")

# ---------------------------------------------------------------- tracing
if OTLP_ENDPOINT:
    provider = TracerProvider(resource=Resource.create({"service.name": "demo-app"}))
    provider.add_span_processor(BatchSpanProcessor(OTLPSpanExporter(endpoint=OTLP_ENDPOINT, insecure=True)))
    trace.set_tracer_provider(provider)
tracer = trace.get_tracer("demo-app")


# ---------------------------------------------------------------- faults
class Faults:
    def __init__(self) -> None:
        self.until = 0.0
        self.error_rate = 0.0
        self.latency_ms = 0
        self.dep_down = False
        self.leak: list[bytes] = []

    def active(self) -> bool:
        if time.time() > self.until and (self.error_rate or self.latency_ms or self.dep_down):
            self.clear()
        return bool(self.error_rate or self.latency_ms or self.dep_down)

    def clear(self) -> None:
        self.error_rate, self.latency_ms, self.dep_down, self.until = 0.0, 0, False, 0.0
        self.leak.clear()
        MEM_LEAK.set(0)


faults = Faults()


# ---------------------------------------------------------------- circuit breaker
class CircuitOpen(Exception):
    pass


class Breaker:
    def __init__(self, name: str, threshold: int = 5, reset_after: float = 15.0) -> None:
        self.name, self.threshold, self.reset_after = name, threshold, reset_after
        self.failures, self.opened_at, self.state = 0, 0.0, "closed"
        CIRCUIT.labels(name).set(0)

    def _set(self, state: str) -> None:
        self.state = state
        CIRCUIT.labels(self.name).set({"closed": 0, "half": 1, "open": 2}[state])

    async def call(self, fn):
        if self.state == "open":
            if time.time() - self.opened_at < self.reset_after:
                raise CircuitOpen(self.name)
            self._set("half")
        try:
            result = await fn()
        except Exception:
            self.failures += 1
            if self.state == "half" or self.failures >= self.threshold:
                self.opened_at = time.time()
                self._set("open")
            raise
        self.failures = 0
        self._set("closed")
        return result


inventory_breaker = Breaker("inventory")


async def fetch_inventory() -> dict:
    faults.active()
    await asyncio.sleep(0.02 + faults.latency_ms / 1000)
    if faults.dep_down or random.random() < faults.error_rate:
        raise RuntimeError("inventory dependency failed")
    return {"sku": "A-100", "stock": random.randint(1, 50)}


# ---------------------------------------------------------------- app
app = FastAPI(title="demo-app", docs_url=None, redoc_url=None, openapi_url=None)
if OTLP_ENDPOINT:
    FastAPIInstrumentor.instrument_app(app, excluded_urls="metrics,healthz")
_inflight = 0


@app.middleware("http")
async def guard(request: Request, call_next):
    """Load shedding + RED metrics. Route label comes from the matched route
    template (never the raw path) so attackers cannot explode metric cardinality."""
    global _inflight
    if request.url.path in ("/metrics", "/healthz"):
        return await call_next(request)
    if _inflight >= MAX_INFLIGHT:
        SHED.inc()
        REQS.labels("shed", "503").inc()
        return JSONResponse({"error": "overloaded"}, status_code=503, headers={"Retry-After": "1"})
    _inflight += 1
    INFLIGHT.set(_inflight)
    start, status, route_label = time.perf_counter(), 500, "unmatched"
    try:
        response = await call_next(request)
        status = response.status_code
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Cache-Control"] = "no-store"
        return response
    finally:
        route = request.scope.get("route")
        route_label = route.path if route else "unmatched"
        _inflight -= 1
        INFLIGHT.set(_inflight)
        REQS.labels(route_label, str(status)).inc()
        LAT.labels(route_label).observe(time.perf_counter() - start)


@app.get("/healthz")
async def healthz():
    return {"status": "ok"}


@app.get("/metrics")
async def metrics():
    MEM_LEAK.set(sum(len(b) for b in faults.leak))
    return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)


@app.get("/")
async def index():
    return {"service": "demo-app", "faults_active": faults.active()}


@app.get("/checkout")
async def checkout():
    with tracer.start_as_current_span("checkout"):
        try:
            with tracer.start_as_current_span("inventory.lookup"):
                item = await inventory_breaker.call(fetch_inventory)
        except CircuitOpen:
            return JSONResponse({"error": "inventory unavailable (circuit open)"}, status_code=503)
        except Exception:
            return JSONResponse({"error": "upstream failure"}, status_code=502)
        return {"ok": True, "item": item}


def _auth(authorization: str | None) -> None:
    expected = f"Bearer {CHAOS_TOKEN}"
    if not CHAOS_TOKEN or not authorization or not hmac.compare_digest(authorization, expected):
        raise HTTPException(status_code=401, detail="unauthorized")


@app.post("/chaos")
async def inject(body: dict, authorization: str | None = Header(default=None)):
    """Fault injection, bounded in magnitude and duration."""
    _auth(authorization)
    kind = str(body.get("fault", ""))
    duration = max(1, min(int(body.get("duration", 30)), 300))
    faults.until = time.time() + duration
    if kind == "error_burst":
        faults.error_rate = max(0.0, min(float(body.get("rate", 0.8)), 1.0))
    elif kind == "latency":
        faults.latency_ms = max(0, min(int(body.get("ms", 1500)), 5000))
    elif kind == "dependency_down":
        faults.dep_down = True
    elif kind == "memory_leak":
        faults.leak.append(b"x" * (min(int(body.get("mb", 16)), 64) * 1024 * 1024))
    else:
        raise HTTPException(status_code=400, detail="unknown fault")
    return {"injected": kind, "duration": duration}


@app.delete("/chaos")
async def clear(authorization: str | None = Header(default=None)):
    _auth(authorization)
    faults.clear()
    return {"cleared": True}

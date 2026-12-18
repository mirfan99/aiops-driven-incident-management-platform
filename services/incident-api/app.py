"""incident-api: correlation + incident lifecycle + real-time security (slides 5, 10, 14).

Inputs  : Alertmanager, Falco (via Falcosidekick), analytics anomalies
Outputs : incidents with dependency-aware root cause, auto-remediation requests,
          PagerDuty / Opsgenie pages (optional), tamper-evident audit log, Prometheus metrics.
"""
import hashlib
import hmac
import json
import os
import sqlite3
import threading
import time
import uuid
from collections import defaultdict, deque

import httpx
from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse, PlainTextResponse, Response
from prometheus_client import CONTENT_TYPE_LATEST, Counter, Gauge, Histogram, generate_latest


def secret(name: str, default: str = "") -> str:
    path = os.getenv(f"{name}_FILE")
    if path and os.path.exists(path):
        with open(path) as fh:
            return fh.read().strip()
    return os.getenv(name, default)


API_TOKEN = secret("API_TOKEN")
REMEDIATOR_TOKEN = secret("REMEDIATOR_TOKEN")
if not API_TOKEN:
    raise SystemExit("API_TOKEN is required")

DB_PATH = os.getenv("DB_PATH", "/data/incidents.db")
REMEDIATOR_URL = os.getenv("REMEDIATOR_URL", "http://remediator:8080")
WINDOW = int(os.getenv("CORRELATION_WINDOW_SECONDS", "300"))
AUTO_REMEDIATE = os.getenv("AUTO_REMEDIATE", "true").lower() == "true"
PD_KEY = secret("PAGERDUTY_ROUTING_KEY")
OPSGENIE_KEY = secret("OPSGENIE_API_KEY")
RATE_PER_MIN = int(os.getenv("RATE_LIMIT_PER_MIN", "300"))
MAX_BODY = int(os.getenv("MAX_BODY_BYTES", "262144"))
AUTH_FAIL_LIMIT, AUTH_BLOCK_SECONDS = 5, 300

# service -> services it depends on (used for root-cause analysis)
DEPENDENCIES: dict[str, list[str]] = json.loads(os.getenv(
    "DEPENDENCY_GRAPH", '{"demo-app":["inventory"],"analytics":["prometheus"],"incident-api":["remediator"]}'))
# alert name -> playbook ; service -> container allowed as remediation target
PLAYBOOKS: dict[str, str] = json.loads(os.getenv(
    "PLAYBOOKS", '{"InstanceDown":"restart_container","HighErrorRate":"restart_container","SLOFastBurn":"restart_container","CircuitBreakerOpen":"restart_container"}'))
TARGETS: dict[str, str] = json.loads(os.getenv(
    "REMEDIATION_TARGETS", '{"demo-app":"aiops-demo-app","inventory":"aiops-demo-app"}'))

SEV = {"low": 0, "medium": 1, "high": 2, "critical": 3}
FALCO_SEV = {"emergency": "critical", "alert": "critical", "critical": "critical", "error": "high",
             "warning": "medium", "notice": "low", "informational": "low", "debug": "low"}

# --------------------------------------------------------------------------- metrics
M_INCIDENTS = Counter("aiops_incidents_total", "Incidents opened", ["severity", "source"])
M_OPEN = Gauge("aiops_open_incidents", "Currently open incidents")
M_MTTR = Histogram("aiops_incident_mttr_seconds", "Time to recovery", buckets=(10, 30, 60, 120, 300, 600, 1800, 3600))
M_SECURITY = Counter("aiops_security_events_total", "Security events", ["source", "severity"])
M_AUTHFAIL = Counter("aiops_auth_failures_total", "Rejected authentication attempts")
M_RATELIMIT = Counter("aiops_rate_limited_total", "Requests rejected by rate limiting")
M_REMEDIATION = Counter("aiops_remediations_total", "Auto-remediation attempts", ["playbook", "result"])

# --------------------------------------------------------------------------- storage
_lock = threading.RLock()
_db = sqlite3.connect(DB_PATH, check_same_thread=False, isolation_level=None)
_db.row_factory = sqlite3.Row
_db.executescript("""
PRAGMA journal_mode=WAL;
CREATE TABLE IF NOT EXISTS incidents(id TEXT PRIMARY KEY, status TEXT NOT NULL, created REAL NOT NULL, data TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, actor TEXT, action TEXT, detail TEXT, prev TEXT, hash TEXT);
""")


def audit(actor: str, action: str, detail: dict) -> None:
    """Hash-chained audit log: editing or deleting any row breaks verification."""
    with _lock:
        row = _db.execute("SELECT hash FROM audit ORDER BY id DESC LIMIT 1").fetchone()
        prev = row["hash"] if row else "GENESIS"
        ts, blob = time.time(), json.dumps(detail, sort_keys=True)
        digest = hashlib.sha256(f"{prev}|{ts}|{actor}|{action}|{blob}".encode()).hexdigest()
        _db.execute("INSERT INTO audit(ts,actor,action,detail,prev,hash) VALUES(?,?,?,?,?,?)",
                    (ts, actor, action, blob, prev, digest))


def save(inc: dict) -> None:
    inc["updated"] = time.time()
    _db.execute("INSERT OR REPLACE INTO incidents(id,status,created,data) VALUES(?,?,?,?)",
                (inc["id"], inc["status"], inc["created"], json.dumps(inc)))
    M_OPEN.set(_db.execute("SELECT COUNT(*) FROM incidents WHERE status!='closed'").fetchone()[0])


def load(iid: str) -> dict | None:
    row = _db.execute("SELECT data FROM incidents WHERE id=?", (iid,)).fetchone()
    return json.loads(row["data"]) if row else None


def open_incidents() -> list[dict]:
    rows = _db.execute("SELECT data FROM incidents WHERE status!='closed' ORDER BY created DESC").fetchall()
    return [json.loads(r["data"]) for r in rows]


# --------------------------------------------------------------------------- correlation / RCA
def closure(service: str, seen: set | None = None) -> set:
    seen = seen if seen is not None else set()
    for dep in DEPENDENCIES.get(service, []):
        if dep not in seen:
            seen.add(dep)
            closure(dep, seen)
    return seen


def related(a: str, b: str) -> bool:
    return a == b or b in closure(a) or a in closure(b)


def root_cause(inc: dict) -> str:
    """Dependency-graph + temporal RCA: the root cause is the affected service that
    does not depend on any other affected service; ties broken by first-seen time."""
    services = inc["services"]
    candidates = [s for s in services if not (closure(s) & set(services))] or services
    first_seen = {}
    for e in inc["timeline"]:
        if e.get("service") in candidates:
            first_seen.setdefault(e["service"], e["ts"])
    return min(candidates, key=lambda s: first_seen.get(s, float("inf")))


# --------------------------------------------------------------------------- ingestion
def ingest(ev: dict) -> str | None:
    """ev: source, name, service, severity, summary, status(firing|resolved), security(bool)"""
    ev.setdefault("status", "firing")
    ev["ts"] = time.time()
    key = f"{ev['source']}:{ev['name']}:{ev['service']}"
    new_incident, remediate_for = None, None
    with _lock:
        if ev["status"] == "resolved":
            for inc in open_incidents():
                if key in inc["active"]:
                    inc["active"].remove(key)
                    inc["timeline"].append({**ev, "event": "resolved"})
                    if not inc["active"] and not inc["security"] and inc["status"] != "closed":
                        _recover(inc)
                    save(inc)
                    return inc["id"]
            return None

        inc = next((i for i in open_incidents()
                    if time.time() - i["updated"] <= WINDOW
                    and i["security"] == ev.get("security", False)
                    and any(related(ev["service"], s) for s in i["services"])), None)
        if inc is None:
            inc = {"id": uuid.uuid4().hex[:8], "title": ev["summary"][:120], "severity": ev["severity"],
                   "status": "detected", "created": time.time(), "updated": time.time(), "recovered": None,
                   "closed": None, "services": [], "active": [], "timeline": [], "remediations": [],
                   "security": bool(ev.get("security", False)), "root_cause": ev["service"]}
            new_incident = inc
            M_INCIDENTS.labels(ev["severity"], ev["source"]).inc()
        if ev["service"] not in inc["services"]:
            inc["services"].append(ev["service"])
        if key not in inc["active"]:
            inc["active"].append(key)
        if SEV[ev["severity"]] > SEV[inc["severity"]]:
            inc["severity"] = ev["severity"]
        inc["timeline"].append({**ev, "event": "alert"})
        inc["root_cause"] = root_cause(inc)
        if new_incident:
            inc["status"] = "responding"
        save(inc)
        audit(ev["source"], "event", {"incident": inc["id"], "name": ev["name"], "service": ev["service"]})
        playbook = PLAYBOOKS.get(ev["name"])
        target = TARGETS.get(inc["root_cause"]) or TARGETS.get(ev["service"])
        recently = any(time.time() - r["ts"] < 120 for r in inc["remediations"])
        if AUTO_REMEDIATE and playbook and target and not inc["security"] and not recently:
            remediate_for = (inc["id"], playbook, target)
            # reserve the slot synchronously so concurrent alerts cannot trigger a second restart
            inc["remediations"].append({"ts": time.time(), "playbook": playbook, "target": target, "result": "pending"})
            save(inc)
    if new_incident:
        threading.Thread(target=notify, args=(new_incident, "trigger"), daemon=True).start()
    if remediate_for:
        threading.Thread(target=remediate, args=remediate_for, daemon=True).start()
    return inc["id"]


def _recover(inc: dict) -> None:
    inc["recovered"] = time.time()
    inc["status"] = "closed"
    inc["closed"] = inc["recovered"]
    M_MTTR.observe(inc["recovered"] - inc["created"])
    audit("system", "recovered", {"incident": inc["id"], "mttr_s": round(inc["recovered"] - inc["created"], 1)})
    threading.Thread(target=notify, args=(inc, "resolve"), daemon=True).start()


def remediate(iid: str, playbook: str, target: str) -> None:
    """Calls the allow-listed remediator. Never raises into the request path."""
    result = "error"
    try:
        r = httpx.post(f"{REMEDIATOR_URL}/run", timeout=45,
                       headers={"Authorization": f"Bearer {REMEDIATOR_TOKEN}"},
                       json={"incident_id": iid, "playbook": playbook, "target": target})
        result = "success" if r.status_code == 200 else f"http_{r.status_code}"
    except Exception as exc:  # noqa: BLE001
        result = f"error:{type(exc).__name__}"
    M_REMEDIATION.labels(playbook, "success" if result == "success" else "failed").inc()
    with _lock:
        inc = load(iid)
        if inc:
            pending = next((r for r in reversed(inc["remediations"]) if r["result"] == "pending"), None)
            if pending:
                pending["result"] = result
            else:
                inc["remediations"].append({"ts": time.time(), "playbook": playbook, "target": target, "result": result})
            if inc["status"] == "responding":
                inc["status"] = "mitigating"
            save(inc)
        audit("incident-api", "remediation", {"incident": iid, "playbook": playbook, "target": target, "result": result})


def notify(inc: dict, action: str) -> None:
    try:
        if PD_KEY:
            httpx.post("https://events.pagerduty.com/v2/enqueue", timeout=10, json={
                "routing_key": PD_KEY, "event_action": action, "dedup_key": inc["id"],
                "payload": {"summary": inc["title"], "source": "aiops-platform",
                            "severity": {"high": "error", "medium": "warning", "low": "info"}.get(inc["severity"], inc["severity"])}})
        if OPSGENIE_KEY and action == "trigger":
            httpx.post("https://api.opsgenie.com/v2/alerts", timeout=10,
                       headers={"Authorization": f"GenieKey {OPSGENIE_KEY}"},
                       json={"message": inc["title"], "alias": inc["id"], "priority": "P1" if inc["severity"] == "critical" else "P3"})
    except Exception:  # noqa: BLE001
        pass


# --------------------------------------------------------------------------- real-time API security
_fails: dict[str, deque] = defaultdict(deque)
_blocked: dict[str, float] = {}
_hits: dict[str, deque] = defaultdict(deque)


def _security_event(name: str, severity: str, summary: str, ip: str) -> None:
    M_SECURITY.labels("incident-api", severity).inc()
    ingest({"source": "self-security", "name": name, "service": "incident-api", "severity": severity,
            "summary": summary, "security": True, "labels": {"client_ip": ip}})


async def require_auth(request: Request) -> None:
    ip = request.client.host if request.client else "unknown"
    now = time.time()
    if _blocked.get(ip, 0) > now:
        raise HTTPException(status_code=403, detail="temporarily blocked")
    hits = _hits[ip]
    hits.append(now)
    while hits and hits[0] < now - 60:
        hits.popleft()
    if len(hits) > RATE_PER_MIN:
        M_RATELIMIT.inc()
        raise HTTPException(status_code=429, detail="rate limit exceeded")
    supplied = request.headers.get("authorization", "")
    if not hmac.compare_digest(supplied.encode(), f"Bearer {API_TOKEN}".encode()):
        M_AUTHFAIL.inc()
        window = _fails[ip]
        window.append(now)
        while window and window[0] < now - 60:
            window.popleft()
        if len(window) >= AUTH_FAIL_LIMIT:
            _blocked[ip] = now + AUTH_BLOCK_SECONDS
            window.clear()
            _security_event("AuthBruteForce", "high",
                            f"{AUTH_FAIL_LIMIT} failed authentications from {ip} in 60s; blocked {AUTH_BLOCK_SECONDS}s", ip)
        raise HTTPException(status_code=401, detail="unauthorized")


app = FastAPI(title="incident-api", docs_url=None, redoc_url=None, openapi_url=None)


@app.middleware("http")
async def limits_and_headers(request: Request, call_next):
    if int(request.headers.get("content-length") or 0) > MAX_BODY:
        return JSONResponse({"detail": "payload too large"}, status_code=413)
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Cache-Control"] = "no-store"
    return response


@app.get("/healthz")
async def healthz():
    return {"status": "ok"}


@app.get("/metrics")
async def metrics():
    return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)


@app.post("/webhook/alertmanager", dependencies=[Depends(require_auth)])
async def alertmanager(payload: dict):
    ids = set()
    for a in payload.get("alerts", [])[:100]:
        labels, ann = a.get("labels", {}), a.get("annotations", {})
        sev = labels.get("severity", "medium")
        iid = ingest({"source": "alertmanager", "name": labels.get("alertname", "unknown"),
                      "service": labels.get("service") or labels.get("job", "unknown"),
                      "severity": sev if sev in SEV else "medium",
                      "summary": ann.get("summary") or labels.get("alertname", "alert"),
                      "status": "resolved" if a.get("status") == "resolved" else "firing"})
        if iid:
            ids.add(iid)
    return {"incidents": sorted(ids)}


@app.post("/webhook/falco", dependencies=[Depends(require_auth)])
async def falco(payload: dict):
    sev = FALCO_SEV.get(str(payload.get("priority", "notice")).lower(), "medium")
    fields = payload.get("output_fields", {}) or {}
    service = str(fields.get("container.name", "host")).lstrip("/").removeprefix("aiops-") or "host"
    M_SECURITY.labels("falco", sev).inc()
    iid = ingest({"source": "falco", "name": str(payload.get("rule", "falco"))[:80], "service": service,
                  "severity": sev, "summary": str(payload.get("output", ""))[:300], "security": True})
    return {"incident": iid}


@app.post("/webhook/anomaly", dependencies=[Depends(require_auth)])
async def anomaly(payload: dict):
    metric = str(payload.get("metric", "unknown"))[:60]
    iid = ingest({"source": "anomaly", "name": f"Anomaly:{metric}", "service": str(payload.get("service", "demo-app")),
                  "severity": "medium", "status": "resolved" if payload.get("status") == "resolved" else "firing",
                  "summary": f"ML anomaly on {metric}: value={payload.get('value')} score={payload.get('score')}"})
    return {"incident": iid}


@app.get("/incidents", dependencies=[Depends(require_auth)])
async def list_incidents(limit: int = 50):
    rows = _db.execute("SELECT data FROM incidents ORDER BY created DESC LIMIT ?", (min(limit, 200),)).fetchall()
    return [json.loads(r["data"]) for r in rows]


@app.get("/incidents/{iid}", dependencies=[Depends(require_auth)])
async def get_incident(iid: str):
    inc = load(iid)
    if not inc:
        raise HTTPException(status_code=404, detail="not found")
    return inc


@app.post("/incidents/{iid}/resolve", dependencies=[Depends(require_auth)])
async def resolve(iid: str):
    with _lock:
        inc = load(iid)
        if not inc:
            raise HTTPException(status_code=404, detail="not found")
        if inc["status"] != "closed":
            inc["active"] = []
            _recover(inc)
            save(inc)
        audit("analyst", "manual_resolve", {"incident": iid})
    return {"status": "closed"}


@app.get("/incidents/{iid}/report", dependencies=[Depends(require_auth)], response_class=PlainTextResponse)
async def report(iid: str):
    """Reporting + lessons learned (slide 10): markdown post-incident review."""
    inc = load(iid)
    if not inc:
        raise HTTPException(status_code=404, detail="not found")
    fmt = lambda t: time.strftime("%H:%M:%S", time.gmtime(t))  # noqa: E731
    mttr = (inc["recovered"] - inc["created"]) if inc["recovered"] else None
    lines = [f"# Incident {inc['id']}: {inc['title']}", "",
             f"- Severity: {inc['severity']}  |  Status: {inc['status']}  |  Security: {inc['security']}",
             f"- Affected services: {', '.join(inc['services'])}",
             f"- Probable root cause: **{inc['root_cause']}** (dependency graph + first-seen ordering)",
             f"- MTTR: {round(mttr, 1)}s" if mttr is not None else "- MTTR: not yet recovered", "", "## Timeline (UTC)"]
    lines += [f"- {fmt(e['ts'])} {e['event']}: {e['name']} on {e['service']} ({e['source']})" for e in inc["timeline"]]
    lines += ["", "## Remediation"] + ([f"- {fmt(r['ts'])} {r['playbook']} -> {r['target']}: {r['result']}"
                                          for r in inc["remediations"]] or ["- none executed"])
    lines += ["", "## Lessons learned", "- [ ] Was detection faster than user impact?",
              "- [ ] Should this playbook be promoted to fully automatic?", "- [ ] Which alert or SLO needs tuning?"]
    return "\n".join(lines)


@app.get("/audit/verify", dependencies=[Depends(require_auth)])
async def verify_audit():
    prev, count = "GENESIS", 0
    for r in _db.execute("SELECT * FROM audit ORDER BY id"):
        expect = hashlib.sha256(f"{prev}|{r['ts']}|{r['actor']}|{r['action']}|{r['detail']}".encode()).hexdigest()
        if r["prev"] != prev or r["hash"] != expect:
            return {"valid": False, "broken_at": r["id"]}
        prev, count = r["hash"], count + 1
    return {"valid": True, "entries": count}

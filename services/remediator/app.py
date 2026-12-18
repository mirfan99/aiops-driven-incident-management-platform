"""Safe demo remediation: clears the bounded fault state in the demo workload.
No Docker socket or host-level privileges are mounted into this container.
"""
import hmac, os, time
from collections import defaultdict, deque
import requests
from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel, Field
from prometheus_client import Counter, CONTENT_TYPE_LATEST, generate_latest
from fastapi.responses import Response

def secret(name, default=""):
    path=os.getenv(name+"_FILE")
    if path and os.path.exists(path): return open(path).read().strip()
    return os.getenv(name, default)
TOKEN=secret("REMEDIATOR_TOKEN")
CHAOS_TOKEN=secret("CHAOS_TOKEN")
APP=os.getenv("DEMO_APP_URL","http://demo-app:8080")
COOLDOWN=int(os.getenv("COOLDOWN_SECONDS","60"))
RUNS=Counter("remediator_runs_total","Safe recovery executions",["result"])
LAST=defaultdict(float)
app=FastAPI(title="AIOps safe remediator",docs_url=None,redoc_url=None,openapi_url=None)
class Job(BaseModel):
    incident_id:str=Field(pattern=r"^[a-f0-9]{8}$")
    playbook:str=Field(pattern=r"^recover_demo_workload$")
    target:str=Field(pattern=r"^aiops-demo-app$")
def auth(value):
    if not TOKEN or not hmac.compare_digest(value or "", "Bearer "+TOKEN): raise HTTPException(401,"unauthorized")
@app.get("/healthz")
def health(): return {"status":"ok","mode":"application-scoped-recovery"}
@app.get("/metrics")
def metrics(): return Response(generate_latest(),media_type=CONTENT_TYPE_LATEST)
@app.post("/run")
def run(job:Job,authorization:str|None=Header(default=None)):
    auth(authorization)
    now=time.time()
    if now-LAST[job.target]<COOLDOWN: RUNS.labels("cooldown").inc(); raise HTTPException(429,"recovery cooldown active")
    LAST[job.target]=now
    try:
        r=requests.delete(APP+"/chaos",headers={"Authorization":"Bearer "+CHAOS_TOKEN},timeout=5)
        r.raise_for_status()
        # verify the workload responds after recovery
        h=requests.get(APP+"/healthz",timeout=5); h.raise_for_status()
    except requests.RequestException as exc:
        RUNS.labels("failed").inc(); raise HTTPException(502,"recovery or health verification failed") from exc
    RUNS.labels("success").inc()
    return {"incident_id":job.incident_id,"playbook":job.playbook,"target":job.target,"result":"fault state cleared; health check passed"}

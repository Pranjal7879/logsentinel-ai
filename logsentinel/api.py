"""HTTP API: upload a log file, get findings and an incident report back."""

import os
from functools import lru_cache

from fastapi import Depends, FastAPI, File, HTTPException, Query, UploadFile

from logsentinel.analyzer import analyze
from logsentinel.models import AnalysisResult
from logsentinel.triage import ClaudeTriage, RuleTriage, Triage, TriageError

MAX_UPLOAD_BYTES = int(os.getenv("LOGSENTINEL_MAX_UPLOAD_MB", "20")) * 1024 * 1024

app = FastAPI(
    title="LogSentinel AI",
    version="0.1.0",
    description="Detects attacks in SSH and web server logs with deterministic rules, then triages them with Claude.",
)


@lru_cache
def get_triage() -> Triage:
    if os.getenv("LOGSENTINEL_TRIAGE", "claude") == "rules":
        return RuleTriage()
    return ClaudeTriage(model=os.getenv("LOGSENTINEL_MODEL", "claude-opus-5-5"))


@app.get("/health")
def health() -> dict:
    return {"status": "ok"}


@app.post("/analyze", response_model=AnalysisResult)
async def analyze_upload(
    file: UploadFile = File(...),
    log_type: str = Query("auto", pattern="^(auto|auth|http)$"),
    triage: Triage = Depends(get_triage),
) -> AnalysisResult:
    data = await file.read(MAX_UPLOAD_BYTES + 1)
    if len(data) > MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail="log file too large")
    lines = data.decode("utf-8", errors="replace").splitlines()
    try:
        return analyze(lines, log_type, triage)
    except ValueError as e:
        raise HTTPException(status_code=422, detail=str(e)) from e
    except TriageError:
        # Detection still worked; return findings with the offline report instead of failing.
        return analyze(lines, log_type, RuleTriage())

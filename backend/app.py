#!/usr/bin/env python3
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Dict, Literal, Optional

from fastapi import Body, FastAPI, File, Form, HTTPException, Query, UploadFile
from fastapi.responses import JSONResponse, Response
from fastapi.staticfiles import StaticFiles

from .exporters import build_ai_corpus_zip, corpus_filename

ROOT = Path(__file__).resolve().parents[1]
RUNNER = ROOT / "runner" / "run_ghidra_export.py"

app = FastAPI(title="Ghidra Semantic Disassembler", version="0.9.0")
FRONTEND = ROOT / "frontend"
if FRONTEND.exists():
    app.mount("/ui", StaticFiles(directory=str(FRONTEND), html=True), name="ui")

JOBS = {}
JOBS_LOCK = threading.Lock()


def _set_job(job_id: str, **updates):
    with JOBS_LOCK:
        job = JOBS.setdefault(job_id, {})
        job.update(updates)
        job["updated_at"] = time.time()


def _get_job(job_id: str):
    with JOBS_LOCK:
        return dict(JOBS.get(job_id) or {})


def _run_analysis_job(job_id: str, sample_path: Path, tmpdir: Path, ghidra_path: Optional[str], timeout: int, keep_artifacts: bool):
    out_path = tmpdir / "semantic_disasm.json"
    raw_path = tmpdir / "ghidra_raw.json"
    ghidra_bin = ghidra_path or os.environ.get("GHIDRA_HEADLESS", "analyzeHeadless")
    cmd = [
        sys.executable,
        str(RUNNER),
        "--sample", str(sample_path),
        "--out", str(out_path),
        "--raw-out", str(raw_path),
        "--timeout", str(timeout),
    ]
    if ghidra_bin:
        cmd.extend(["--ghidra", ghidra_bin])
    try:
        _set_job(job_id, status="running", progress=8, message="Sample uploaded. Starting Ghidra headless analysis.")
        proc = subprocess.Popen(cmd, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        start = time.time()
        # Ghidra does not expose fine-grained progress here, so progress is phase/time based.
        while proc.poll() is None:
            elapsed = time.time() - start
            estimated = min(82, 12 + int((elapsed / max(timeout, 1)) * 70))
            _set_job(job_id, progress=estimated, message="Ghidra analysis/export is running.")
            time.sleep(1.0)
        stdout, stderr = proc.communicate()
        if proc.returncode != 0:
            _set_job(job_id, status="failed", progress=100, message="Analysis failed.", error={
                "error": "analysis_failed",
                "stdout": stdout[-6000:],
                "stderr": stderr[-6000:],
            })
            return
        _set_job(job_id, progress=92, message="Semantic enrichment completed. Loading result.")
        result = json.loads(out_path.read_text(encoding="utf-8"))
        if keep_artifacts:
            result.setdefault("artifacts", {})["workdir"] = str(tmpdir)
        _set_job(job_id, status="completed", progress=100, message="Analysis completed.", result=result)
    except Exception as e:
        _set_job(job_id, status="failed", progress=100, message="Analysis failed.", error={"error": type(e).__name__, "message": str(e)})
    finally:
        if not keep_artifacts:
            shutil.rmtree(tmpdir, ignore_errors=True)

@app.get("/health")
def health():
    return {
        "status": "ok",
        "service": "ghidra-semantic-disassembler",
        "runner": str(RUNNER),
        "ghidra_headless_default": os.environ.get("GHIDRA_HEADLESS", "analyzeHeadless"),
    }


@app.post("/exports/ai-corpus")
def export_ai_corpus(
    analysis: Dict[str, Any] = Body(...),
    mode: Literal["compact", "full"] = Query(default="compact"),
):
    """Package an enriched static result without sending it to an AI service."""
    try:
        content = build_ai_corpus_zip(analysis, mode)
        filename = corpus_filename(analysis, mode)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail={"error": "invalid_ai_corpus_input", "message": str(exc)})
    return Response(
        content=content,
        media_type="application/zip",
        headers={
            "Content-Disposition": 'attachment; filename="%s"' % filename,
            "Cache-Control": "no-store",
            "X-AI-Corpus-Schema": "ghidra.semantic_ai_corpus.v1",
        },
    )


@app.post("/analyze_async")
async def analyze_async(
    file: UploadFile = File(...),
    ghidra_path: Optional[str] = Form(default=None),
    keep_artifacts: bool = Form(default=False),
    timeout: int = Form(default=900),
):
    tmpdir = Path(tempfile.mkdtemp(prefix="ghidra-semantic-api-"))
    safe_name = Path(file.filename or f"sample_{uuid.uuid4().hex}").name
    sample_path = tmpdir / safe_name
    with sample_path.open("wb") as f:
        shutil.copyfileobj(file.file, f)
    job_id = uuid.uuid4().hex
    _set_job(job_id, status="queued", progress=3, message="Queued analysis job.", created_at=time.time(), sample_name=safe_name)
    t = threading.Thread(target=_run_analysis_job, args=(job_id, sample_path, tmpdir, ghidra_path, timeout, keep_artifacts), daemon=True)
    t.start()
    return {"job_id": job_id, "status_url": f"/jobs/{job_id}"}


@app.get("/jobs/{job_id}")
def job_status(job_id: str):
    job = _get_job(job_id)
    if not job:
        raise HTTPException(status_code=404, detail={"error": "job_not_found"})
    return job

@app.post("/analyze")
async def analyze(
    file: UploadFile = File(...),
    ghidra_path: Optional[str] = Form(default=None),
    keep_artifacts: bool = Form(default=False),
    timeout: int = Form(default=900),
):
    tmpdir = Path(tempfile.mkdtemp(prefix="ghidra-semantic-api-"))
    try:
        safe_name = Path(file.filename or f"sample_{uuid.uuid4().hex}").name
        sample_path = tmpdir / safe_name
        with sample_path.open("wb") as f:
            shutil.copyfileobj(file.file, f)

        out_path = tmpdir / "semantic_disasm.json"
        raw_path = tmpdir / "ghidra_raw.json"
        cmd = [
            sys.executable,
            str(RUNNER),
            "--sample", str(sample_path),
            "--out", str(out_path),
            "--raw-out", str(raw_path),
            "--timeout", str(timeout),
        ]
        if ghidra_path:
            cmd.extend(["--ghidra", ghidra_path])
        elif os.environ.get("GHIDRA_HEADLESS"):
            cmd.extend(["--ghidra", os.environ["GHIDRA_HEADLESS"]])

        proc = subprocess.run(cmd, text=True, capture_output=True, timeout=timeout + 60)
        if proc.returncode != 0:
            raise HTTPException(status_code=500, detail={
                "error": "analysis_failed",
                "stdout": proc.stdout[-4000:],
                "stderr": proc.stderr[-4000:],
            })
        result = json.loads(out_path.read_text(encoding="utf-8"))
        if keep_artifacts:
            result.setdefault("artifacts", {})["workdir"] = str(tmpdir)
        return JSONResponse(result)
    finally:
        if not keep_artifacts:
            shutil.rmtree(tmpdir, ignore_errors=True)

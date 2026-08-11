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

from fastapi import Body, FastAPI, File, Form, Header, HTTPException, Query, UploadFile
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles

from .exporters import AI_CORPUS_SCHEMA_VERSION, build_ai_corpus_zip, corpus_filename

ROOT = Path(__file__).resolve().parents[1]
RUNNER = ROOT / "runner" / "run_ghidra_export.py"


def _env_int(name: str, default: int, minimum: int) -> int:
    try:
        return max(minimum, int(os.environ.get(name, str(default))))
    except (TypeError, ValueError):
        return max(minimum, default)


try:
    DEFAULT_ANALYSIS_TIMEOUT = max(60, int(os.environ.get("GHIDRA_ANALYSIS_TIMEOUT", "1800")))
except ValueError:
    DEFAULT_ANALYSIS_TIMEOUT = 1800
MAX_ANALYSIS_TIMEOUT = _env_int("GHIDRA_MAX_ANALYSIS_TIMEOUT", 3600, 60)
DEFAULT_ANALYSIS_TIMEOUT = min(DEFAULT_ANALYSIS_TIMEOUT, MAX_ANALYSIS_TIMEOUT)
MIN_ANALYSIS_TIMEOUT = 60
MAX_UPLOAD_BYTES = _env_int("GHIDRA_MAX_UPLOAD_BYTES", 256 * 1024 * 1024, 1024 * 1024)
MAX_JOBS = _env_int("GHIDRA_MAX_JOBS", 128, 8)
JOB_TTL_SECONDS = _env_int("GHIDRA_JOB_TTL_SECONDS", 3600, 300)
MAX_CONCURRENT_ANALYSES = _env_int("GHIDRA_MAX_CONCURRENT_ANALYSES", 1, 1)
ALLOW_KEEP_ARTIFACTS = os.environ.get("GHIDRA_ALLOW_KEEP_ARTIFACTS", "0").lower() in {"1", "true", "yes"}
API_KEY = os.environ.get("GHIDRA_API_KEY", "")
RESULTS_DIR = Path(tempfile.gettempdir()) / "ghidra-semantic-results"
RESULTS_DIR.mkdir(parents=True, exist_ok=True)

app = FastAPI(title="Ghidra Semantic Disassembler", version="0.9.0")
FRONTEND = ROOT / "frontend"
if FRONTEND.exists():
    app.mount("/ui", StaticFiles(directory=str(FRONTEND), html=True), name="ui")

JOBS = {}
JOBS_LOCK = threading.Lock()
JOB_PROCESSES = {}
ANALYSIS_SLOTS = threading.BoundedSemaphore(MAX_CONCURRENT_ANALYSES)


def _authorize(x_api_key: Optional[str]) -> None:
    if API_KEY and x_api_key != API_KEY:
        raise HTTPException(status_code=401, detail={"error": "invalid_api_key"})


def _cleanup_jobs() -> None:
    now = time.time()
    with JOBS_LOCK:
        expired = [job_id for job_id, job in JOBS.items() if now - float(job.get("updated_at") or job.get("created_at") or now) > JOB_TTL_SECONDS]
        if len(JOBS) - len(expired) > MAX_JOBS:
            inactive = sorted(
                ((job_id, job) for job_id, job in JOBS.items() if job_id not in expired and job.get("status") in {"completed", "failed", "cancelled"}),
                key=lambda pair: float(pair[1].get("updated_at") or 0),
            )
            expired.extend(job_id for job_id, _ in inactive[:len(JOBS) - len(expired) - MAX_JOBS])
        for job_id in set(expired):
            job = JOBS.pop(job_id, {})
            JOB_PROCESSES.pop(job_id, None)
            result_path = job.get("result_path")
            if result_path:
                try:
                    Path(result_path).unlink()
                except OSError:
                    pass


def _public_job(job_id: str, job: Dict[str, Any]) -> Dict[str, Any]:
    public = {key: value for key, value in job.items() if key not in {"result_path", "cancel_requested"}}
    if job.get("status") == "completed" and job.get("result_path"):
        public["result_url"] = "/jobs/%s/result" % job_id
    return public


def _terminate_process_tree(proc: subprocess.Popen) -> None:
    if proc.poll() is not None:
        return
    if os.name == "nt":
        subprocess.run(["taskkill", "/PID", str(proc.pid), "/T", "/F"], capture_output=True, text=True, timeout=10)
    else:
        import signal
        try:
            os.killpg(proc.pid, signal.SIGTERM)
        except ProcessLookupError:
            return


def _save_upload(upload: UploadFile, destination: Path) -> int:
    total = 0
    with destination.open("wb") as stream:
        while True:
            chunk = upload.file.read(1024 * 1024)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_UPLOAD_BYTES:
                raise HTTPException(status_code=413, detail={"error": "upload_too_large", "max_bytes": MAX_UPLOAD_BYTES})
            stream.write(chunk)
    return total


def _validate_options(ghidra_path: Optional[str], timeout: int, keep_artifacts: bool) -> None:
    if ghidra_path:
        raise HTTPException(status_code=422, detail={"error": "client_ghidra_path_disabled", "message": "Configure GHIDRA_HEADLESS on the server."})
    if timeout < MIN_ANALYSIS_TIMEOUT or timeout > MAX_ANALYSIS_TIMEOUT:
        raise HTTPException(status_code=422, detail={"error": "invalid_timeout", "min": MIN_ANALYSIS_TIMEOUT, "max": MAX_ANALYSIS_TIMEOUT})
    if keep_artifacts and not ALLOW_KEEP_ARTIFACTS:
        raise HTTPException(status_code=422, detail={"error": "keep_artifacts_disabled"})


def _set_job(job_id: str, **updates):
    with JOBS_LOCK:
        job = JOBS.setdefault(job_id, {})
        job.update(updates)
        job["updated_at"] = time.time()


def _get_job(job_id: str):
    with JOBS_LOCK:
        return dict(JOBS.get(job_id) or {})


def _analysis_error(stdout: str, stderr: str) -> Dict[str, Any]:
    combined = "%s\n%s" % (stdout or "", stderr or "")
    payload: Dict[str, Any] = {
        "error": "analysis_failed",
        "stdout": (stdout or "")[-6000:],
        "stderr": (stderr or "")[-8000:],
    }
    if "OutOfMemoryError" in combined or "Java heap space" in combined:
        payload.update({
            "error": "ghidra_heap_exhausted",
            "stage": "decompiler_export",
            "guidance": "The standard exporter checkpoints core results before bounded targeted High P-code enrichment. If no checkpoint was recovered, check the Ghidra log for the function that exhausted the heap.",
        })
    return payload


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
        if _get_job(job_id).get("cancel_requested"):
            _set_job(job_id, status="cancelled", progress=100, message="Analysis cancelled.")
            return
        _set_job(job_id, status="running", progress=8, message="Sample uploaded. Starting Ghidra headless analysis.")
        popen_kwargs = {"text": True, "stdout": subprocess.PIPE, "stderr": subprocess.PIPE}
        if os.name == "nt":
            popen_kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
        else:
            popen_kwargs["start_new_session"] = True
        proc = subprocess.Popen(cmd, **popen_kwargs)
        with JOBS_LOCK:
            JOB_PROCESSES[job_id] = proc
        start = time.time()
        # Ghidra does not expose fine-grained progress here, so progress is phase/time based.
        while proc.poll() is None:
            if _get_job(job_id).get("cancel_requested"):
                _terminate_process_tree(proc)
                break
            elapsed = time.time() - start
            estimated = min(82, 12 + int((elapsed / max(timeout, 1)) * 70))
            _set_job(job_id, progress=estimated, message="Ghidra analysis/export is running.")
            time.sleep(1.0)
        stdout, stderr = proc.communicate()
        if _get_job(job_id).get("cancel_requested"):
            _set_job(job_id, status="cancelled", progress=100, message="Analysis cancelled.")
            return
        if proc.returncode != 0:
            _set_job(job_id, status="failed", progress=100, message="Analysis failed.", error=_analysis_error(stdout, stderr))
            return
        _set_job(job_id, progress=92, message="Semantic enrichment completed. Finalizing result.")
        result_path = RESULTS_DIR / (job_id + ".json")
        shutil.copyfile(str(out_path), str(result_path))
        _set_job(job_id, status="completed", progress=100, message="Analysis completed.", result_path=str(result_path))
    except Exception as e:
        _set_job(job_id, status="failed", progress=100, message="Analysis failed.", error={"error": type(e).__name__, "message": str(e)})
    finally:
        with JOBS_LOCK:
            JOB_PROCESSES.pop(job_id, None)
        ANALYSIS_SLOTS.release()
        if not keep_artifacts:
            shutil.rmtree(tmpdir, ignore_errors=True)
        _cleanup_jobs()

@app.get("/health")
def health(x_api_key: Optional[str] = Header(default=None, alias="X-API-Key")):
    _authorize(x_api_key)
    return {
        "status": "ok",
        "service": "ghidra-semantic-disassembler",
        "runner": str(RUNNER),
        "ghidra_headless_default": os.environ.get("GHIDRA_HEADLESS", "analyzeHeadless"),
        "export_mode": "standard",
        "analysis_timeout_default": DEFAULT_ANALYSIS_TIMEOUT,
    }


@app.post("/exports/ai-corpus")
def export_ai_corpus(
    analysis: Dict[str, Any] = Body(...),
    mode: Literal["compact", "full"] = Query(default="compact"),
    x_api_key: Optional[str] = Header(default=None, alias="X-API-Key"),
):
    """Package an enriched static result without sending it to an AI service."""
    _authorize(x_api_key)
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
            "X-AI-Corpus-Schema": AI_CORPUS_SCHEMA_VERSION,
        },
    )


@app.post("/analyze_async")
async def analyze_async(
    file: UploadFile = File(...),
    ghidra_path: Optional[str] = Form(default=None),
    keep_artifacts: bool = Form(default=False),
    timeout: int = Form(default=DEFAULT_ANALYSIS_TIMEOUT),
    x_api_key: Optional[str] = Header(default=None, alias="X-API-Key"),
):
    _authorize(x_api_key)
    _validate_options(ghidra_path, timeout, keep_artifacts)
    _cleanup_jobs()
    if not ANALYSIS_SLOTS.acquire(blocking=False):
        raise HTTPException(status_code=429, detail={"error": "analysis_capacity_reached", "max_concurrent": MAX_CONCURRENT_ANALYSES})
    tmpdir = Path(tempfile.mkdtemp(prefix="ghidra-semantic-api-"))
    try:
        safe_name = Path(file.filename or f"sample_{uuid.uuid4().hex}").name
        sample_path = tmpdir / safe_name
        upload_size = _save_upload(file, sample_path)
        job_id = uuid.uuid4().hex
        _set_job(job_id, status="queued", progress=3, message="Queued analysis job.", created_at=time.time(), sample_name=safe_name, sample_size=upload_size, export_mode="standard")
        t = threading.Thread(target=_run_analysis_job, args=(job_id, sample_path, tmpdir, None, timeout, keep_artifacts), daemon=True)
        t.start()
        return {"job_id": job_id, "status_url": f"/jobs/{job_id}", "cancel_url": f"/jobs/{job_id}/cancel"}
    except Exception:
        ANALYSIS_SLOTS.release()
        shutil.rmtree(tmpdir, ignore_errors=True)
        raise


@app.get("/jobs/{job_id}")
def job_status(job_id: str, x_api_key: Optional[str] = Header(default=None, alias="X-API-Key")):
    _authorize(x_api_key)
    _cleanup_jobs()
    job = _get_job(job_id)
    if not job:
        raise HTTPException(status_code=404, detail={"error": "job_not_found"})
    return _public_job(job_id, job)


@app.get("/jobs/{job_id}/result")
def job_result(job_id: str, x_api_key: Optional[str] = Header(default=None, alias="X-API-Key")):
    _authorize(x_api_key)
    _cleanup_jobs()
    job = _get_job(job_id)
    if not job:
        raise HTTPException(status_code=404, detail={"error": "job_not_found"})
    if job.get("status") != "completed" or not job.get("result_path"):
        raise HTTPException(status_code=409, detail={"error": "result_not_ready", "status": job.get("status")})
    result_path = Path(job["result_path"])
    if not result_path.is_file():
        raise HTTPException(status_code=410, detail={"error": "result_expired"})
    return FileResponse(str(result_path), media_type="application/json", filename="%s_semantic_disasm.json" % Path(job.get("sample_name") or "sample").stem)


@app.post("/jobs/{job_id}/cancel")
def cancel_job(job_id: str, x_api_key: Optional[str] = Header(default=None, alias="X-API-Key")):
    _authorize(x_api_key)
    job = _get_job(job_id)
    if not job:
        raise HTTPException(status_code=404, detail={"error": "job_not_found"})
    if job.get("status") in {"completed", "failed", "cancelled"}:
        return _public_job(job_id, job)
    _set_job(job_id, cancel_requested=True, message="Cancellation requested.")
    with JOBS_LOCK:
        proc = JOB_PROCESSES.get(job_id)
    if proc is not None:
        _terminate_process_tree(proc)
    _set_job(job_id, status="cancelled", progress=100, message="Analysis cancelled.")
    return _public_job(job_id, _get_job(job_id))

@app.post("/analyze")
async def analyze(
    file: UploadFile = File(...),
    ghidra_path: Optional[str] = Form(default=None),
    keep_artifacts: bool = Form(default=False),
    timeout: int = Form(default=DEFAULT_ANALYSIS_TIMEOUT),
    x_api_key: Optional[str] = Header(default=None, alias="X-API-Key"),
):
    _authorize(x_api_key)
    _validate_options(ghidra_path, timeout, keep_artifacts)
    if not ANALYSIS_SLOTS.acquire(blocking=False):
        raise HTTPException(status_code=429, detail={"error": "analysis_capacity_reached", "max_concurrent": MAX_CONCURRENT_ANALYSES})
    tmpdir = Path(tempfile.mkdtemp(prefix="ghidra-semantic-api-"))
    try:
        safe_name = Path(file.filename or f"sample_{uuid.uuid4().hex}").name
        sample_path = tmpdir / safe_name
        _save_upload(file, sample_path)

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
        if os.environ.get("GHIDRA_HEADLESS"):
            cmd.extend(["--ghidra", os.environ["GHIDRA_HEADLESS"]])

        proc = subprocess.run(cmd, text=True, capture_output=True, timeout=timeout + 60)
        if proc.returncode != 0:
            raise HTTPException(status_code=500, detail=_analysis_error(proc.stdout, proc.stderr))
        result = json.loads(out_path.read_text(encoding="utf-8"))
        if keep_artifacts:
            result.setdefault("artifacts", {})["workdir"] = str(tmpdir)
        return JSONResponse(result)
    finally:
        ANALYSIS_SLOTS.release()
        if not keep_artifacts:
            shutil.rmtree(tmpdir, ignore_errors=True)

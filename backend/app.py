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
from runner.execution_support import (
    analysis_progress, analysis_watchdog_budget, inspect_ghidra_environment,
)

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
SEMANTIC_ENRICHMENT_TIMEOUT = _env_int("SEMANTIC_ENRICHMENT_TIMEOUT", 900, 120)
RUNNER_WATCHDOG_GRACE_SECONDS = _env_int("GHIDRA_RUNNER_WATCHDOG_GRACE_SECONDS", 60, 5)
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


def _server_preflight() -> Dict[str, Any]:
    try:
        return inspect_ghidra_environment(
            os.environ.get("GHIDRA_HEADLESS", ""),
            ROOT / "ghidra_scripts" / "ExportSemanticDisasm.py",
            os.environ.get("GHIDRA_JAVA_HOME") or os.environ.get("JAVA_HOME", ""),
            os.environ.get("GHIDRA_DISTRIBUTION_SHA256", ""),
        )
    except Exception as exc:
        return {
            "status": "failed", "failures": ["server_preflight_exception"],
            "warnings": [], "error_type": type(exc).__name__, "message": str(exc),
        }


SERVER_PREFLIGHT = _server_preflight()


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


def _terminate_process_tree(proc: subprocess.Popen, force: bool = False, grace_seconds: int = 5) -> None:
    if proc.poll() is not None:
        return
    if os.name == "nt":
        subprocess.run(["taskkill", "/PID", str(proc.pid), "/T", "/F"], capture_output=True, text=True, timeout=10)
    else:
        import signal
        try:
            os.killpg(proc.pid, signal.SIGKILL if force else signal.SIGTERM)
        except ProcessLookupError:
            return
    if force:
        return
    try:
        proc.wait(timeout=max(1, grace_seconds))
    except subprocess.TimeoutExpired:
        _terminate_process_tree(proc, force=True)


def _runner_popen(cmd) -> subprocess.Popen:
    kwargs = {"text": True, "stdout": subprocess.PIPE, "stderr": subprocess.PIPE}
    if os.name == "nt":
        kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
    else:
        kwargs["start_new_session"] = True
    return subprocess.Popen(cmd, **kwargs)


def _bounded_communicate(proc: subprocess.Popen, timeout: int = 10):
    try:
        return proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        _terminate_process_tree(proc, force=True)
        try:
            return proc.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            return "", "Process tree did not close its output pipes after forced termination."


def _read_phase_events(path: Optional[Path], limit: int = 64):
    if path is None or not path.is_file():
        return []
    events = []
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()[-max(1, limit):]
    except OSError:
        return []
    for line in lines:
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(event, dict) and event.get("phase"):
            events.append(event)
    return events


def _phase_message(phase: str) -> str:
    return {
        "runner_started": "Runner started.",
        "repository_probe_started": "Recording repository provenance.",
        "preflight_started": "Validating Ghidra, Java, and Jython.",
        "preflight_completed": "Environment validated.",
        "pe_metadata_started": "Parsing bounded file metadata.",
        "go_environment_assessed": "Assessing Go analysis compatibility.",
        "sample_hash_started": "Hashing uploaded sample.",
        "raw_cache_lookup_started": "Checking native raw-export cache.",
        "ghidra_started": "Ghidra analysis/export is running.",
        "ghidra_exited": "Ghidra exited; validating the raw checkpoint.",
        "raw_export_ready": "Raw export is ready.",
        "enrichment_started": "Semantic enrichment is running.",
        "enrichment_exited": "Semantic enrichment completed.",
        "done": "Analysis completed.",
    }.get(phase, "Runner phase: %s" % phase)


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
    if SERVER_PREFLIGHT.get("status") != "ready":
        raise HTTPException(status_code=503, detail={
            "error": "analysis_environment_not_ready", "preflight": SERVER_PREFLIGHT,
            "message": "Restart the backend after configuring GHIDRA_HEADLESS, GHIDRA_JAVA_HOME, and Jython.",
        })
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


def _analysis_error(stdout: str, stderr: str, phase_log: Optional[Path] = None) -> Dict[str, Any]:
    combined = "%s\n%s" % (stdout or "", stderr or "")
    payload: Dict[str, Any] = {
        "error": "analysis_failed",
        "stdout": (stdout or "")[-6000:],
        "stderr": (stderr or "")[-8000:],
        "runner_phases": _read_phase_events(phase_log),
    }
    if "OutOfMemoryError" in combined or "Java heap space" in combined:
        payload.update({
            "error": "ghidra_heap_exhausted",
            "stage": "decompiler_export",
            "guidance": "The standard exporter checkpoints core results before bounded targeted High P-code enrichment. If no checkpoint was recovered, check the Ghidra log for the function that exhausted the heap.",
        })
    if "go_analysis_environment_unsupported" in combined:
        payload.update({
            "error": "go_analysis_environment_unsupported",
            "stage": "sample_environment_gate",
            "guidance": "Use Ghidra 12.1.2 + JDK 21 + the version-matched Jython extension for Go analysis.",
        })
    return payload


def _run_analysis_job(job_id: str, sample_path: Path, tmpdir: Path, ghidra_path: Optional[str], timeout: int, keep_artifacts: bool):
    out_path = tmpdir / "semantic_disasm.json"
    raw_path = tmpdir / "ghidra_raw.json"
    phase_path = tmpdir / "runner_phases.jsonl"
    ghidra_bin = ghidra_path or os.environ.get("GHIDRA_HEADLESS", "analyzeHeadless")
    cmd = [
        sys.executable,
        str(RUNNER),
        "--sample", str(sample_path),
        "--out", str(out_path),
        "--raw-out", str(raw_path),
        "--phase-log", str(phase_path),
        "--timeout", str(timeout),
    ]
    if ghidra_bin:
        cmd.extend(["--ghidra", ghidra_bin])
    try:
        if _get_job(job_id).get("cancel_requested"):
            _set_job(job_id, status="cancelled", progress=100, message="Analysis cancelled.")
            return
        _set_job(job_id, status="running", progress=8, message="Sample uploaded. Starting Ghidra headless analysis.")
        proc = _runner_popen(cmd)
        with JOBS_LOCK:
            JOB_PROCESSES[job_id] = proc
        start = time.time()
        budget = analysis_watchdog_budget(
            timeout, SEMANTIC_ENRICHMENT_TIMEOUT, RUNNER_WATCHDOG_GRACE_SECONDS,
        )
        watchdog_expired = False
        # These are explicit time-budget phases, not claimed engine telemetry.
        while proc.poll() is None:
            if _get_job(job_id).get("cancel_requested"):
                _terminate_process_tree(proc)
                break
            elapsed = time.time() - start
            estimate = analysis_progress(elapsed, budget)
            if estimate["watchdog_expired"]:
                watchdog_expired = True
                _terminate_process_tree(proc)
                break
            phase_events = _read_phase_events(phase_path)
            latest_phase = str(phase_events[-1].get("phase")) if phase_events else estimate["phase"]
            phase_floor = {
                "ghidra_started": 12, "ghidra_exited": 82, "raw_export_ready": 83,
                "enrichment_started": 84, "enrichment_exited": 92, "done": 99,
            }.get(latest_phase, 0)
            _set_job(
                job_id, progress=max(estimate["progress"], phase_floor), phase=latest_phase,
                message=_phase_message(latest_phase) if phase_events else estimate["message"],
                runner_phase_event=phase_events[-1] if phase_events else None,
                elapsed_seconds=estimate["elapsed_seconds"],
                hard_limit_seconds=estimate["hard_limit_seconds"],
            )
            time.sleep(1.0)
        stdout, stderr = _bounded_communicate(proc)
        if _get_job(job_id).get("cancel_requested"):
            _set_job(job_id, status="cancelled", progress=100, message="Analysis cancelled.")
            return
        if watchdog_expired:
            error = _analysis_error(stdout, stderr, phase_path)
            error.update({
                "error": "analysis_watchdog_timeout", "stage": "runner",
                "configured_budget": budget,
                "guidance": "The runner exceeded the combined Ghidra, enrichment, and cleanup budgets and its complete process group was terminated.",
            })
            _set_job(job_id, status="failed", progress=100, message="Analysis watchdog timeout.", error=error)
            return
        if proc.returncode != 0:
            _set_job(
                job_id, status="failed", progress=100, message="Analysis failed.",
                error=_analysis_error(stdout, stderr, phase_path),
            )
            return
        _set_job(job_id, progress=92, message="Semantic enrichment completed. Finalizing result.")
        result_path = RESULTS_DIR / (job_id + ".json")
        shutil.copyfile(str(out_path), str(result_path))
        _set_job(job_id, status="completed", progress=100, message="Analysis completed.", result_path=str(result_path))
    except Exception as e:
        _set_job(job_id, status="failed", progress=100, message="Analysis failed.", error={
            "error": type(e).__name__, "message": str(e),
            "runner_phases": _read_phase_events(phase_path),
        })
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
        "semantic_enrichment_timeout": SEMANTIC_ENRICHMENT_TIMEOUT,
        "runner_watchdog_grace_seconds": RUNNER_WATCHDOG_GRACE_SECONDS,
        "analysis_ready": SERVER_PREFLIGHT.get("status") == "ready",
        "preflight": SERVER_PREFLIGHT,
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
        phase_path = tmpdir / "runner_phases.jsonl"
        cmd = [
            sys.executable,
            str(RUNNER),
            "--sample", str(sample_path),
            "--out", str(out_path),
            "--raw-out", str(raw_path),
            "--phase-log", str(phase_path),
            "--timeout", str(timeout),
        ]
        if os.environ.get("GHIDRA_HEADLESS"):
            cmd.extend(["--ghidra", os.environ["GHIDRA_HEADLESS"]])

        budget = analysis_watchdog_budget(
            timeout, SEMANTIC_ENRICHMENT_TIMEOUT, RUNNER_WATCHDOG_GRACE_SECONDS,
        )
        proc = _runner_popen(cmd)
        try:
            stdout, stderr = proc.communicate(timeout=budget["hard_limit_seconds"])
        except subprocess.TimeoutExpired:
            _terminate_process_tree(proc)
            stdout, stderr = _bounded_communicate(proc)
            detail = _analysis_error(stdout, stderr, phase_path)
            detail.update({
                "error": "analysis_watchdog_timeout", "stage": "runner",
                "configured_budget": budget,
            })
            raise HTTPException(status_code=504, detail=detail)
        if proc.returncode != 0:
            raise HTTPException(status_code=500, detail=_analysis_error(stdout, stderr, phase_path))
        result = json.loads(out_path.read_text(encoding="utf-8"))
        if keep_artifacts:
            result.setdefault("artifacts", {})["workdir"] = str(tmpdir)
        return JSONResponse(result)
    finally:
        ANALYSIS_SLOTS.release()
        if not keep_artifacts:
            shutil.rmtree(tmpdir, ignore_errors=True)

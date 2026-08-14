#!/usr/bin/env python3
"""Run Ghidra Headless and FridaScope semantic enrichment.

This runner is designed to be called by FridaScope backend or manually.
It creates a temporary Ghidra project, imports the sample, runs the Ghidra Jython/Python
export script, then runs the Python semantic enrichment layer.
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import signal
import shutil
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path
from typing import List, Optional

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from backend.pe_metadata import parse_pe_metadata

SCRIPT_DIR = ROOT / "ghidra_scripts"
ENRICHER = ROOT / "backend" / "semantic_enricher.py"
EXPORT_SCRIPT = "ExportSemanticDisasm.py"
ACTIVE_PROCESS: Optional[subprocess.Popen] = None


def sha256_file(path: Path) -> Optional[str]:
    try:
        digest = hashlib.sha256()
        with path.open("rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(chunk)
        return digest.hexdigest()
    except OSError:
        return None


def probe(cmd: List[str], cwd: Optional[Path] = None) -> subprocess.CompletedProcess:
    """Run a bounded read-only provenance probe without affecting ACTIVE_PROCESS."""
    try:
        return subprocess.run(
            cmd, cwd=str(cwd) if cwd else None, text=True,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=10,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return subprocess.CompletedProcess(cmd, 127, "", str(exc))


def repository_state() -> dict:
    commit = probe(["git", "rev-parse", "HEAD"], ROOT)
    status = probe(["git", "status", "--porcelain=v1", "--untracked-files=normal"], ROOT)
    status_lines = [line for line in status.stdout.splitlines() if line.strip()]
    return {
        "commit": commit.stdout.strip() or None,
        "git_dirty": bool(status_lines) if status.returncode == 0 else None,
        "status_probe_ok": status.returncode == 0,
        "dirty_path_count": len(status_lines),
        "dirty_paths_sample": status_lines[:64],
    }


def launcher_identity(value: str) -> dict:
    requested = Path(value)
    resolved = requested.resolve() if requested.exists() else None
    return {
        "requested_path": value,
        "resolved_path": str(resolved) if resolved else None,
        "launcher_sha256": sha256_file(resolved) if resolved and resolved.is_file() else None,
    }


def update_json_environment(path: Path, runner_environment: dict) -> None:
    payload = json.loads(path.read_text(encoding="utf-8"))
    environment = payload.setdefault("analysis_environment", {})
    environment["runner"] = runner_environment
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    temporary.replace(path)


def terminate_process_tree(proc: subprocess.Popen, force: bool = False) -> None:
    if proc.poll() is not None:
        return
    if os.name == "nt":
        subprocess.run(
            ["taskkill", "/PID", str(proc.pid), "/T", "/F"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=10,
        )
    else:
        try:
            os.killpg(proc.pid, signal.SIGKILL if force else signal.SIGTERM)
        except ProcessLookupError:
            pass


def handle_shutdown(signum, frame) -> None:
    if ACTIVE_PROCESS is not None:
        terminate_process_tree(ACTIVE_PROCESS, force=True)
    raise SystemExit(128 + int(signum))


def run(cmd: List[str], cwd: Optional[Path] = None, timeout: Optional[int] = None) -> subprocess.CompletedProcess:
    global ACTIVE_PROCESS
    popen_kwargs = {
        "cwd": str(cwd) if cwd else None,
        "text": True,
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
    }
    # analyzeHeadless is a shell launcher. Killing only that shell on timeout
    # can leave Java/native decompiler descendants holding stdout/stderr pipes,
    # which makes subprocess.run().communicate() wait forever. Give each command
    # its own POSIX process group so timeout cleanup covers the complete tree.
    if os.name != "nt":
        popen_kwargs["start_new_session"] = True
    proc = subprocess.Popen(cmd, **popen_kwargs)
    ACTIVE_PROCESS = proc
    try:
        stdout, stderr = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        terminate_process_tree(proc)
        try:
            stdout, stderr = proc.communicate(timeout=8)
        except subprocess.TimeoutExpired:
            terminate_process_tree(proc, force=True)
            try:
                stdout, stderr = proc.communicate(timeout=8)
            except subprocess.TimeoutExpired:
                stdout, stderr = "", "Process tree did not close its output pipes after SIGKILL."
        raise RuntimeError(
            "Command timed out after %s seconds and its process group was terminated.\n"
            "cmd: %s\nstdout_tail:\n%s\nstderr_tail:\n%s"
            % (timeout, " ".join(cmd), (stdout or "")[-8000:], (stderr or "")[-8000:])
        )
    finally:
        ACTIVE_PROCESS = None
    completed = subprocess.CompletedProcess(cmd, proc.returncode, stdout, stderr)
    if completed.returncode != 0:
        raise RuntimeError(
            "Command failed\n"
            f"cmd: {' '.join(cmd)}\n"
            f"returncode: {completed.returncode}\n"
            f"stdout:\n{completed.stdout}\n"
            f"stderr:\n{completed.stderr}\n"
        )
    return completed


def mark_checkpoint_degraded(raw_path: Path, warning: str) -> None:
    """Preserve a completed core checkpoint when targeted enrichment dies."""
    payload = json.loads(raw_path.read_text(encoding="utf-8"))
    deep = payload.setdefault("deep_analysis", {})
    deep.update({
        "status": "partial",
        "interrupted": True,
        "warning": warning[-4000:],
    })
    payload.setdefault("export_warnings", []).append({
        "stage": "targeted_high_pcode",
        "message": "Deep enrichment stopped after the core checkpoint; returning usable core analysis.",
        "detail": warning[-4000:],
    })
    payload.setdefault("export_budget", {})["deep_interrupted_after_core_checkpoint"] = True
    temporary = raw_path.with_suffix(raw_path.suffix + ".tmp")
    temporary.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    temporary.replace(raw_path)


def main() -> int:
    run_started = time.monotonic()
    run_started_utc = dt.datetime.now(dt.timezone.utc).isoformat()
    signal.signal(signal.SIGTERM, handle_shutdown)
    if hasattr(signal, "SIGINT"):
        signal.signal(signal.SIGINT, handle_shutdown)
    ap = argparse.ArgumentParser(description="Run Ghidra headless semantic disassembly export")
    ap.add_argument("--ghidra", default=os.environ.get("GHIDRA_HEADLESS", "analyzeHeadless"), help="Path to Ghidra analyzeHeadless")
    ap.add_argument("--sample", required=True, help="Input PE/sample path")
    ap.add_argument("--workdir", default=os.environ.get("GHIDRA_WORKDIR", ""), help="Working directory for temporary Ghidra projects")
    ap.add_argument("--out", required=True, help="Enriched semantic JSON output path")
    ap.add_argument("--raw-out", default="", help="Optional raw Ghidra JSON output path")
    ap.add_argument("--pe-metadata-out", default="", help="Optional durable PE metadata sidecar path")
    ap.add_argument("--project-name", default="", help="Optional Ghidra project name")
    ap.add_argument("--timeout", type=int, default=int(os.environ.get("GHIDRA_ANALYSIS_TIMEOUT", "1800")), help="Ghidra timeout seconds")
    ap.add_argument("--keep-project", action="store_true", help="Do not delete temporary Ghidra project")
    args = ap.parse_args()
    repository_snapshot = repository_state()

    sample = Path(args.sample).resolve()
    if not sample.exists():
        raise FileNotFoundError(sample)

    out = Path(args.out).resolve()
    out.parent.mkdir(parents=True, exist_ok=True)

    if args.workdir:
        workdir = Path(args.workdir).resolve()
        workdir.mkdir(parents=True, exist_ok=True)
        temp_created = False
    else:
        workdir = Path(tempfile.mkdtemp(prefix="ghidra-semantic-"))
        temp_created = True

    project_name = args.project_name or f"case_{uuid.uuid4().hex[:12]}"
    raw_out = Path(args.raw_out).resolve() if args.raw_out else out.with_name(out.stem + ".ghidra_raw.json")
    default_pe_name = (
        raw_out.name[:-len(".ghidra_raw.json")] + ".pe.json"
        if raw_out.name.endswith(".ghidra_raw.json") else raw_out.stem + ".pe.json"
    )
    pe_metadata_out = (
        Path(args.pe_metadata_out).resolve() if args.pe_metadata_out
        else raw_out.with_name(default_pe_name)
    )
    pe_metadata_out.parent.mkdir(parents=True, exist_ok=True)

    try:
        cmd = [
            args.ghidra,
            str(workdir),
            project_name,
            "-import",
            str(sample),
            "-scriptPath",
            str(SCRIPT_DIR),
            "-postScript",
            EXPORT_SCRIPT,
            str(raw_out),
        ]
        if not args.keep_project:
            cmd.append("-deleteProject")

        ghidra_warning = ""
        ghidra_started = time.monotonic()
        try:
            ghidra_proc = run(cmd, timeout=args.timeout)
        except RuntimeError as exc:
            # ExportSemanticDisasm writes an atomic core checkpoint before the
            # bounded High P-code pass. A deep-pass OOM/timeout must degrade the
            # result, not discard already completed pseudocode/CFG/call data.
            if not raw_out.exists() or raw_out.stat().st_size == 0:
                raise
            ghidra_warning = str(exc)
            mark_checkpoint_degraded(raw_out, ghidra_warning)
            ghidra_proc = subprocess.CompletedProcess(cmd, 1, "", ghidra_warning)
        ghidra_elapsed = round(time.monotonic() - ghidra_started, 3)

        if not raw_out.exists():
            raise RuntimeError(
                "Ghidra export did not create raw JSON output.\n"
                f"expected_raw_output: {raw_out}\n"
                f"sample: {sample}\n"
                f"script_dir: {SCRIPT_DIR}\n"
                f"export_script: {EXPORT_SCRIPT}\n"
                f"cmd: {' '.join(cmd)}\n\n"
                f"ghidra_stdout_tail:\n{ghidra_proc.stdout[-8000:]}\n\n"
                f"ghidra_stderr_tail:\n{ghidra_proc.stderr[-8000:]}\n"
            )

        if raw_out.stat().st_size == 0:
            raise RuntimeError(f"Ghidra export created an empty raw JSON file: {raw_out}")

        runner_environment = {
            "run_started_utc": run_started_utc,
            "ghidra_wall_seconds": ghidra_elapsed,
            "configured_timeout_seconds": args.timeout,
            "repository": repository_snapshot,
            "ghidra_launcher": launcher_identity(args.ghidra),
            "exporter": {
                "path": str(SCRIPT_DIR / EXPORT_SCRIPT),
                "sha256": sha256_file(SCRIPT_DIR / EXPORT_SCRIPT),
            },
            "rule_pack_source": {
                "path": str(ROOT / "backend" / "rules" / "default.yaml"),
                "sha256": sha256_file(ROOT / "backend" / "rules" / "default.yaml"),
            },
        }
        update_json_environment(raw_out, runner_environment)

        # PE structure parsing is independent of Ghidra and bounded. It adds
        # headers, entropy, TLS/resource and overlay facts without extending
        # decompiler work or copying raw embedded payloads into the result.
        pe_metadata_out.write_text(
            json.dumps(parse_pe_metadata(sample), indent=2, ensure_ascii=False),
            encoding="utf-8",
        )
        enrichment_timeout = max(120, min(args.timeout, int(os.environ.get("SEMANTIC_ENRICHMENT_TIMEOUT", "900"))))
        enrichment_started = time.monotonic()
        run([
            sys.executable, str(ENRICHER), "--input", str(raw_out), "--out", str(out),
            "--pe-metadata", str(pe_metadata_out),
        ], timeout=enrichment_timeout)
        runner_environment["enrichment_wall_seconds"] = round(time.monotonic() - enrichment_started, 3)
        runner_environment["total_wall_seconds"] = round(time.monotonic() - run_started, 3)
        update_json_environment(raw_out, runner_environment)
        update_json_environment(out, runner_environment)

        meta = {
            "status": "success_degraded" if ghidra_warning else "success",
            "sample": str(sample),
            "raw_output": str(raw_out),
            "pe_metadata_output": str(pe_metadata_out),
            "semantic_output": str(out),
            "export_mode": "standard",
            "ghidra_stdout_tail": ghidra_proc.stdout[-4000:],
            "ghidra_stderr_tail": ghidra_proc.stderr[-4000:],
        }
        if ghidra_warning:
            meta["warning"] = "Targeted High P-code enrichment failed after the core checkpoint; core analysis was returned."
        print(json.dumps(meta, indent=2))
        return 0
    finally:
        if temp_created and not args.keep_project:
            shutil.rmtree(workdir, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())

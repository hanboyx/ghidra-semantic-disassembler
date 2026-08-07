#!/usr/bin/env python3
"""Run Ghidra Headless and FridaScope semantic enrichment.

This runner is designed to be called by FridaScope backend or manually.
It creates a temporary Ghidra project, imports the sample, runs the Ghidra Jython/Python
export script, then runs the Python semantic enrichment layer.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT_DIR = ROOT / "ghidra_scripts"
ENRICHER = ROOT / "backend" / "semantic_enricher.py"
EXPORT_SCRIPT = "ExportSemanticDisasm.py"


def run(cmd: list[str], cwd: Path | None = None, timeout: int | None = None) -> subprocess.CompletedProcess:
    proc = subprocess.run(cmd, cwd=str(cwd) if cwd else None, text=True, capture_output=True, timeout=timeout)
    if proc.returncode != 0:
        raise RuntimeError(
            "Command failed\n"
            f"cmd: {' '.join(cmd)}\n"
            f"returncode: {proc.returncode}\n"
            f"stdout:\n{proc.stdout}\n"
            f"stderr:\n{proc.stderr}\n"
        )
    return proc


def main() -> int:
    ap = argparse.ArgumentParser(description="Run Ghidra headless semantic disassembly export")
    ap.add_argument("--ghidra", default=os.environ.get("GHIDRA_HEADLESS", "analyzeHeadless"), help="Path to Ghidra analyzeHeadless")
    ap.add_argument("--sample", required=True, help="Input PE/sample path")
    ap.add_argument("--workdir", default=os.environ.get("GHIDRA_WORKDIR", ""), help="Working directory for temporary Ghidra projects")
    ap.add_argument("--out", required=True, help="Enriched semantic JSON output path")
    ap.add_argument("--raw-out", default="", help="Optional raw Ghidra JSON output path")
    ap.add_argument("--project-name", default="", help="Optional Ghidra project name")
    ap.add_argument("--timeout", type=int, default=900, help="Ghidra timeout seconds")
    ap.add_argument("--keep-project", action="store_true", help="Do not delete temporary Ghidra project")
    args = ap.parse_args()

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

        ghidra_proc = run(cmd, timeout=args.timeout)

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

        run([sys.executable, str(ENRICHER), "--input", str(raw_out), "--out", str(out)])

        meta = {
            "status": "success",
            "sample": str(sample),
            "raw_output": str(raw_out),
            "semantic_output": str(out),
            "ghidra_stdout_tail": ghidra_proc.stdout[-4000:],
            "ghidra_stderr_tail": ghidra_proc.stderr[-4000:],
        }
        print(json.dumps(meta, indent=2))
        return 0
    finally:
        if temp_created and not args.keep_project:
            shutil.rmtree(workdir, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())

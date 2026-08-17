#!/usr/bin/env python3
"""Re-enrich hash-pinned raw captures and enforce the frozen finding tuple.

This gate intentionally starts from Ghidra raw JSON, not an already enriched
semantic result. It therefore detects output changes in the enricher while
reusing a single expensive native capture.
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Mapping, Tuple

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from backend.benchmark import compare_golden_findings


REPORT_SCHEMA = "fridascope.golden_reenrichment_report.v1"


def load_json(path: Path) -> Dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8-sig"))


def capture_plan(
    raw_dir: Path, cases: Mapping[str, Any], golden: Mapping[str, Any],
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    cases_by_id = {str(row.get("id") or ""): row for row in cases.get("cases") or []}
    plan: List[Dict[str, Any]] = []
    missing: List[Dict[str, Any]] = []
    for case_id in sorted((golden.get("samples") or {}).keys()):
        case = cases_by_id.get(case_id)
        if not case:
            missing.append({"case_id": case_id, "reason": "case_definition_missing"})
            continue
        stem = Path(str(case.get("filename") or "")).stem
        raw_path = raw_dir / (stem + ".ghidra_raw.json")
        pe_path = raw_dir / (stem + ".pe.json")
        absent = [str(path) for path in (raw_path, pe_path) if not path.is_file()]
        if absent:
            missing.append({
                "case_id": case_id, "reason": "native_capture_input_missing",
                "paths": absent,
            })
            continue
        plan.append({
            "case_id": case_id, "raw": raw_path, "pe": pe_path,
            "expected_sha256": str(
                ((golden.get("source_artifacts") or {}).get(case_id) or {}).get("sample_sha256") or ""
            ).lower(),
        })
    return plan, missing


def verify(
    raw_dir: Path, output_dir: Path, cases_path: Path, golden_path: Path,
    python_executable: str,
) -> Tuple[Dict[str, Any], int]:
    cases = load_json(cases_path)
    golden = load_json(golden_path)
    plan, missing = capture_plan(raw_dir, cases, golden)
    output_dir.mkdir(parents=True, exist_ok=True)
    comparisons = []
    for row in plan:
        raw_payload = load_json(row["raw"])
        observed_sha = str((raw_payload.get("sample") or {}).get("sha256") or "").lower()
        if not row["expected_sha256"] or observed_sha != row["expected_sha256"]:
            comparisons.append({
                "case_id": row["case_id"], "matches": False,
                "reason": "sample_sha256_mismatch",
                "expected": row["expected_sha256"] or None,
                "observed": observed_sha or None,
            })
            continue
        semantic_path = output_dir / (row["case_id"] + ".semantic.json")
        process = subprocess.run([
            python_executable, str(ROOT / "backend" / "semantic_enricher.py"),
            "--input", str(row["raw"]), "--pe-metadata", str(row["pe"]),
            "--out", str(semantic_path),
        ], cwd=str(ROOT), text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
        if process.returncode != 0:
            comparisons.append({
                "case_id": row["case_id"], "matches": False,
                "reason": "reenrichment_failed", "returncode": process.returncode,
                "stderr_tail": process.stderr[-4000:],
            })
            continue
        result = load_json(semantic_path)
        comparison = compare_golden_findings(
            result, (golden.get("samples") or {}).get(row["case_id"]) or [],
        )
        comparisons.append({"case_id": row["case_id"], **comparison})
    passed = not missing and len(comparisons) == len(golden.get("samples") or {}) and all(
        item.get("matches") for item in comparisons
    )
    report = {
        "schema_version": REPORT_SCHEMA,
        "status": "passed" if passed else "failed",
        "input_contract": "native_ghidra_raw_plus_pe_sidecar",
        "frozen_fields": list(golden.get("frozen_fields") or []),
        "required_case_count": len(golden.get("samples") or {}),
        "compared_case_count": len(comparisons),
        "missing_inputs": missing,
        "comparisons": comparisons,
    }
    return report, 0 if passed else 1


def main() -> int:
    parser = argparse.ArgumentParser(description="Re-enrich native raw captures and enforce frozen finding tuples")
    parser.add_argument("--raw-dir", required=True)
    parser.add_argument("--output-dir", required=True)
    parser.add_argument("--cases", default=str(ROOT / "benchmarks" / "raw_capture" / "cases.json"))
    parser.add_argument("--golden", default=str(ROOT / "benchmarks" / "golden" / "v12-finding-tuples.json"))
    parser.add_argument("--python", default=sys.executable)
    parser.add_argument("--report", required=True)
    args = parser.parse_args()
    report, status = verify(
        Path(args.raw_dir).resolve(), Path(args.output_dir).resolve(),
        Path(args.cases).resolve(), Path(args.golden).resolve(), args.python,
    )
    report_path = Path(args.report).resolve()
    report_path.parent.mkdir(parents=True, exist_ok=True)
    temporary = report_path.with_suffix(report_path.suffix + ".tmp")
    temporary.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    temporary.replace(report_path)
    print(json.dumps(report, indent=2, ensure_ascii=False))
    return status


if __name__ == "__main__":
    raise SystemExit(main())

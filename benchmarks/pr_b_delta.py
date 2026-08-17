#!/usr/bin/env python3
"""Measure PR-B deltas on the same trusted captures without claiming native proof."""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import sys
import zipfile
from collections import Counter
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Tuple


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

from benchmark import RULE_TO_BEHAVIORS, _ground_truth
from semantic_enricher import FORMAT_TOKEN_RE, _observable_policy, is_runtime_api_name


FROZEN_FIELDS = ("id", "rule_id", "severity", "confidence", "function", "addresses", "evidence_scope")
APPROVED_TUPLE_CHANGES = {
    "malware-great-rat": {
        "process_injection:interprocedural:FUN_00412c14": {
            "field": "confidence", "before": 86, "after": 80,
            "reason": "1/4 rule groups value-linked; deterministic partial-link penalty",
        }
    }
}


def _read_table(archive: zipfile.ZipFile, name: str) -> List[Dict[str, Any]]:
    return json.loads(archive.read(name)).get("records") or []


def _tuple(row: Mapping[str, Any]) -> Tuple[Any, ...]:
    return (
        row.get("id"), row.get("rule_id"), row.get("severity"), row.get("confidence"),
        row.get("function"), tuple(sorted(row.get("addresses") or [])), row.get("evidence_scope"),
    )


def _calibrated_findings(rows: Iterable[Mapping[str, Any]]) -> List[Dict[str, Any]]:
    output = []
    for source in rows:
        row = dict(source)
        model = dict(row.get("confidence_model") or {})
        if model.get("parameter_or_return_link") and ":interprocedural:" in str(row.get("id") or ""):
            required = int(model.get("required_group_count") or 0)
            linked = int(model.get("parameter_linked_group_count") or 0)
            if required > 0 and linked < required:
                penalty = int(math.ceil((1.0 - linked / float(required)) * 8.0))
                row["confidence"] = max(40, int(row.get("confidence") or 0) - penalty)
        output.append(row)
    return output


def _observable_projection(rows: Iterable[Mapping[str, Any]]) -> List[Dict[str, Any]]:
    rows = list(rows)
    source_values = {
        str(row.get("source_address") or ""): str(row.get("value") or "")
        for row in rows if row.get("kind") == "url"
    }
    template_sources = {
        str(row.get("source_address") or "")
        for row in rows
        if row.get("kind") == "url" and FORMAT_TOKEN_RE.search(str(row.get("value") or ""))
    }
    output = []
    for source in rows:
        row = dict(source)
        kind = str(row.get("kind") or "")
        value = str(row.get("value") or "")
        if kind == "domain" and str(row.get("source_address") or "") in template_sources:
            kind = "dga_template_candidate"
        # Old captures recorded the extracted URL substring, so a surrounding
        # format token may be unavailable. Keep the projection conservative:
        # reclassify only when the stored observable itself contains a token.
        projected_kind, confidence, role, tags = _observable_policy(
            kind, value, int(row.get("confidence") or 0), str(row.get("role") or "artifact"),
            source_values.get(str(row.get("source_address") or ""), value),
        )
        row.update({
            "kind": projected_kind, "confidence": confidence, "role": role,
            "classification_tags": tags, "dual_use_service": "dual_use_service" in tags,
        })
        output.append(row)
    return output


def _behavior_metrics(findings: Iterable[Mapping[str, Any]], case: Mapping[str, Any]) -> Dict[str, Any]:
    behavior_rows = [row for row in findings if row.get("finding_scope") != "runtime_context" and not row.get("exclude_from_rollups")]
    expected = {behavior for behavior, status in _ground_truth(case).items() if status == "present"}
    allowed = expected | set(case.get("allowed_behaviors") or [])
    predicted = set()
    for row in behavior_rows:
        predicted.update(RULE_TO_BEHAVIORS.get(str(row.get("rule_id") or ""), set()))
    tp = expected & predicted
    unexpected = predicted - allowed
    report = {
        "precision": round(len(tp) / float(len(tp) + len(unexpected)), 4) if tp or unexpected else 1.0,
        "recall": round(len(tp) / float(len(expected)), 4) if expected else 1.0,
        "unexpected_behaviors": sorted(unexpected),
    }
    return report


def measure(corpus: Path, case: Mapping[str, Any]) -> Dict[str, Any]:
    with zipfile.ZipFile(corpus) as archive:
        manifest = json.loads(archive.read("manifest.json"))
        findings_before = _read_table(archive, "findings.json")
        rollups = _read_table(archive, "behavior-rollups.json")
        observables_before = _read_table(archive, "observables.json")
        functions = [json.loads(line) for line in archive.read("functions.jsonl").splitlines() if line.strip()]
    findings_after = _calibrated_findings(findings_before)
    observables_after = _observable_projection(observables_before)
    api_before = Counter()
    api_after = Counter()
    for function in functions:
        if function.get("code_class") in {"compiler_runtime", "import_thunk", "system_api"}:
            continue
        api_before.update(function.get("imports") or [])
        api_after.update(api for api in function.get("imports") or [] if not is_runtime_api_name(api))
    skipped = [row for row in functions if (row.get("deep_analysis") or {}).get("status", "").startswith("skipped_")]
    selected_budget_skips = [
        row for row in functions
        if (row.get("deep_analysis") or {}).get("status") in {"skipped_operation_budget", "skipped_time_budget"}
    ]
    tuple_before = {_tuple(row) for row in findings_before}
    tuple_after = {_tuple(row) for row in findings_after}
    report = {
        "case_id": case.get("id"), "artifact": corpus.name,
        "artifact_sha256": hashlib.sha256(corpus.read_bytes()).hexdigest(),
        "sample_sha256": (manifest.get("sample") or {}).get("sha256"),
        "capture_provenance": manifest.get("capture_provenance") or "trusted_full_v4_plus_session_capture",
        "before": {
            "finding_count": len(findings_before), "rollup_count": len(rollups),
            "instances_by_rule": dict(sorted(Counter(row.get("rule_id") for row in findings_before).items())),
            "runtime_finding_count": sum(row.get("finding_scope") == "runtime_context" for row in findings_before),
            "observable_distribution": dict(sorted(Counter("%s:%s" % (row.get("kind"), row.get("role")) for row in observables_before).items())),
            "resolved_ioc_count": sum(row.get("role") == "ioc" for row in observables_before),
            "dual_use_service_count": sum(bool(row.get("dual_use_service")) for row in observables_before),
            "api_index_count": len(api_before),
            "confidence_distribution": dict(sorted(Counter(row.get("confidence") for row in findings_before).items())),
            **_behavior_metrics(findings_before, case),
        },
        "after": {
            "finding_count": len(findings_after), "rollup_count": len(rollups),
            "instances_by_rule": dict(sorted(Counter(row.get("rule_id") for row in findings_after).items())),
            "runtime_finding_count": sum(row.get("finding_scope") == "runtime_context" for row in findings_after),
            "observable_distribution": dict(sorted(Counter("%s:%s" % (row.get("kind"), row.get("role")) for row in observables_after).items())),
            "resolved_ioc_count": sum(row.get("role") == "ioc" for row in observables_after),
            "dual_use_service_count": sum(bool(row.get("dual_use_service")) for row in observables_after),
            "api_index_count": len(api_after),
            "confidence_distribution": dict(sorted(Counter(row.get("confidence") for row in findings_after).items())),
            **_behavior_metrics(findings_after, case),
        },
        "api_index_removed": sorted(set(api_before) - set(api_after)),
        "finding_tuple_changes": {
            "removed": [list(row) for row in sorted(tuple_before - tuple_after, key=repr)],
            "added": [list(row) for row in sorted(tuple_after - tuple_before, key=repr)],
        },
        "high_pcode": {
            "coverage_before_percent": (manifest.get("quality") or {}).get("high_pcode_coverage_percent"),
            "coverage_after_percent": None,
            "after_status": "not_observed_requires_native_export",
            "skipped_high_signal_before_count": sum(
                int((row.get("deep_analysis") or {}).get("score") or 0) >= 900 for row in selected_budget_skips
            ),
            "skipped_high_signal_after_count": None,
        },
    }
    report["delta"] = {
        "finding_count": report["after"]["finding_count"] - report["before"]["finding_count"],
        "rollup_count": report["after"]["rollup_count"] - report["before"]["rollup_count"],
        "runtime_finding_count": report["after"]["runtime_finding_count"] - report["before"]["runtime_finding_count"],
        "api_index_count": report["after"]["api_index_count"] - report["before"]["api_index_count"],
        "resolved_ioc_count": report["after"]["resolved_ioc_count"] - report["before"]["resolved_ioc_count"],
        "dual_use_service_count": report["after"]["dual_use_service_count"] - report["before"]["dual_use_service_count"],
        "precision": round(report["after"]["precision"] - report["before"]["precision"], 4),
        "recall": round(report["after"]["recall"] - report["before"]["recall"], 4),
        "unexpected_new_fp_behaviors": sorted(
            set(report["after"]["unexpected_behaviors"]) - set(report["before"]["unexpected_behaviors"])
        ),
    }
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--results-dir", required=True)
    parser.add_argument("--ground-truth", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--baseline-out", help="Write immutable input metrics before applying PR-B policy")
    args = parser.parse_args()
    truth = json.loads(Path(args.ground_truth).read_text(encoding="utf-8"))
    cases = {str(row.get("result_file")): row for row in truth.get("cases") or []}
    reports = [
        measure(path, cases[path.name]) for path in sorted(Path(args.results_dir).glob("*.zip"))
        if path.name in cases
    ]
    unapproved = []
    for report in reports:
        approved = APPROVED_TUPLE_CHANGES.get(str(report.get("case_id")), {})
        removed = report["finding_tuple_changes"]["removed"]
        added = report["finding_tuple_changes"]["added"]
        observed_ids = {str(row[0]) for row in removed + added}
        for finding_id in sorted(observed_ids - set(approved)):
            unapproved.append({"case_id": report.get("case_id"), "finding_id": finding_id})
        for finding_id in sorted(set(approved) - observed_ids):
            unapproved.append({"case_id": report.get("case_id"), "finding_id": finding_id, "reason": "approved_delta_not_observed"})
    output = {
        "schema_version": "fridascope.pr_b_delta.v1",
        "recipe": "same trusted capture; deterministic policy projection",
        "native_export_required_for": ["high_pcode_coverage_after", "skipped_high_signal_after_count"],
        "cases": reports,
        "unapproved_finding_tuple_changes": unapproved,
    }
    if args.baseline_out:
        baseline = {
            "schema_version": "fridascope.pr_b_baseline.v1",
            "recipe": output["recipe"],
            "cases": [
                {
                    "case_id": row["case_id"], "artifact": row["artifact"],
                    "artifact_sha256": row["artifact_sha256"],
                    "sample_sha256": row["sample_sha256"], "capture_provenance": row["capture_provenance"],
                    **row["before"],
                    "high_pcode": {
                        "coverage_percent": row["high_pcode"]["coverage_before_percent"],
                        "skipped_high_signal_count": row["high_pcode"]["skipped_high_signal_before_count"],
                    },
                }
                for row in reports
            ],
        }
        Path(args.baseline_out).write_text(json.dumps(baseline, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    Path(args.out).write_text(json.dumps(output, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return 1 if unapproved else 0


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Behavior-level benchmark for semantic result documents.

Ground truth uses analyst behavior labels, not rule IDs.  The rule-to-behavior
projection is versioned independently so rules can be split or renamed without
rewriting the analyst labels for every sample.
"""
from __future__ import annotations

import argparse
import json
from collections import Counter
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Set


BENCHMARK_SCHEMA_VERSION = "fridascope.semantic_benchmark.v1"

RULE_TO_BEHAVIORS: Dict[str, Set[str]] = {
    "dynamic_api_resolution": {"dynamic_api_resolution"},
    "process_injection": {"process_injection"},
    "remote_write_staging": {"process_injection_staging"},
    "process_hollowing": {"process_hollowing"},
    "unpacking_shellcode": {"unpacking"},
    "memory_exec_transition": {"executable_memory"},
    "registry_persistence": {"registry_persistence"},
    "http_c2": {"network_http"},
    "socket_network": {"network_socket"},
    "crypto_config": {"crypto_config"},
    "anti_debug": {"anti_debug"},
    "exception_anti_analysis": {"exception_anti_analysis"},
    "debug_privilege": {"privilege_enablement"},
    "embedded_resource_drop": {"resource_drop"},
    "uac_policy_tamper": {"security_policy_tamper"},
    "timestamp_manipulation": {"timestamp_manipulation"},
    "process_launch": {"process_execution"},
    "file_enumeration": {"file_discovery"},
    "download_execute": {"download_execute"},
    "process_discovery": {"process_discovery"},
    "process_termination": {"process_discovery", "process_termination"},
    "analysis_tool_window_detection": {"environment_evasion"},
    "veh_exception_evasion": {"exception_anti_analysis"},
}


def _finding_behaviors(finding: Mapping[str, Any]) -> Set[str]:
    explicit = finding.get("benchmark_behaviors") or []
    if explicit:
        return {str(item) for item in explicit}
    return set(RULE_TO_BEHAVIORS.get(str(finding.get("rule_id") or ""), set()))


def _trivial_origin(origin: Mapping[str, Any]) -> bool:
    kind = str(origin.get("origin_kind") or "")
    quality = str(origin.get("identity_quality") or "")
    return kind in {"constant", "unresolved"} or bool(origin.get("identity_collision")) or (
        kind == "register" and quality in {"", "unversioned"}
    )


def _instruction_call_sites(result: Mapping[str, Any]) -> Dict[str, Mapping[str, Any]]:
    sites = {}
    for instruction in result.get("instructions") or []:
        mnemonic = str(instruction.get("mnemonic") or "").lower()
        flow_type = str(instruction.get("flow_type") or "").lower()
        if instruction.get("address") and (
            mnemonic.startswith("call") or mnemonic == "jmp" or "call" in flow_type or "jump" in flow_type
        ):
            sites[str(instruction["address"])] = instruction
    return sites


def _api_name(value: Any) -> str:
    text = str(value or "").replace("::", "!").split("!")[-1].lower()
    for prefix in ("__imp_", "_imp__"):
        text = text.replace(prefix, "")
    return text.lstrip("_").split("@")[0]


def evaluate_result(result: Mapping[str, Any], case: Mapping[str, Any]) -> Dict[str, Any]:
    findings = list(result.get("findings") or [])
    behavior_findings = [
        finding for finding in findings
        if finding.get("finding_scope") != "runtime_context" and not finding.get("exclude_from_rollups")
    ]
    expected = {str(item) for item in case.get("expected_behaviors") or []}
    allowed = expected | {str(item) for item in case.get("allowed_behaviors") or []}
    predicted: Set[str] = set()
    for finding in behavior_findings:
        predicted.update(_finding_behaviors(finding))
    true_positive = predicted & expected
    missing = expected - predicted
    unexpected = predicted - allowed
    precision = len(true_positive) / float(len(true_positive) + len(unexpected)) if true_positive or unexpected else 1.0
    recall = len(true_positive) / float(len(expected)) if expected else 1.0

    by_rule = Counter(str(item.get("rule_id") or "unknown") for item in behavior_findings)
    duplicate_excess = sum(max(0, count - int(case.get("max_findings_per_behavior", 1))) for count in by_rule.values())
    runtime_count = sum(1 for item in findings if item.get("finding_scope") == "runtime_context")

    invalid_breakpoints: List[Dict[str, Any]] = []
    call_sites = _instruction_call_sites(result)
    for finding in findings:
        for evidence in finding.get("evidence_calls") or []:
            address = str(evidence.get("address") or "")
            instruction = call_sites.get(address)
            function_mismatch = bool(
                instruction and evidence.get("function") and instruction.get("function")
                and evidence.get("function") != instruction.get("function")
            )
            instruction_api = instruction.get("resolved_api") or instruction.get("resolved_target") if instruction else None
            api_mismatch = bool(evidence.get("api") and instruction_api and _api_name(evidence.get("api")) != _api_name(instruction_api))
            if (
                evidence.get("source") not in {"instruction_call", "direct_high_pcode_call_site"}
                or not address or instruction is None or function_mismatch or api_mismatch
            ):
                invalid_breakpoints.append({"finding": finding.get("id"), "evidence": evidence})

    for candidate in result.get("breakpoint_candidates") or []:
        if candidate.get("semantic_fallback"):
            continue
        address = str(candidate.get("address") or "")
        instruction = call_sites.get(address)
        instruction_api = instruction.get("resolved_api") or instruction.get("resolved_target") if instruction else None
        if (
            instruction is None
            or (candidate.get("function") and instruction.get("function") and candidate.get("function") != instruction.get("function"))
            or (candidate.get("api") and instruction_api and _api_name(candidate.get("api")) != _api_name(instruction_api))
        ):
            invalid_breakpoints.append({"breakpoint_candidate": candidate})

    parameter_attribution_leaks = []
    for finding in findings:
        finding_function = finding.get("function")
        for binding in finding.get("parameter_evidence") or []:
            if not finding_function or binding.get("caller") != finding_function:
                parameter_attribution_leaks.append({"finding": finding.get("id"), "binding": binding})

    trivial_shared = []
    for row in (result.get("pcode_analysis") or {}).get("shared_value_evidence") or []:
        origin = row.get("origin") or {}
        origin_id = str(row.get("origin_varnode") or "")
        if _trivial_origin(origin) or origin_id.startswith(("const:", "const-use:", "unversioned:register:")):
            trivial_shared.append(row)

    identity_collisions = list((result.get("pcode_analysis") or {}).get("identity_collisions") or [])

    thresholds = case.get("thresholds") or {}
    failures = []
    if recall < float(thresholds.get("min_recall", 1.0)):
        failures.append("recall_below_threshold")
    if precision < float(thresholds.get("min_precision", 1.0)):
        failures.append("precision_below_threshold")
    if runtime_count > int(thresholds.get("max_runtime_findings", 0)):
        failures.append("runtime_finding_limit_exceeded")
    if duplicate_excess > int(thresholds.get("max_duplicate_excess", 0)):
        failures.append("duplicate_behavior_limit_exceeded")
    if invalid_breakpoints:
        failures.append("non_call_site_breakpoint_evidence")
    if parameter_attribution_leaks:
        failures.append("parameter_evidence_attribution_leak")
    if trivial_shared:
        failures.append("trivial_shared_origin_evidence")
    if identity_collisions:
        failures.append("varnode_identity_collision")

    return {
        "case_id": case.get("id"),
        "sample_sha256": (result.get("sample") or {}).get("sha256"),
        "expected_behaviors": sorted(expected),
        "predicted_behaviors": sorted(predicted),
        "true_positive_behaviors": sorted(true_positive),
        "missing_behaviors": sorted(missing),
        "unexpected_behaviors": sorted(unexpected),
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "runtime_finding_count": runtime_count,
        "duplicate_excess": duplicate_excess,
        "invalid_breakpoint_count": len(invalid_breakpoints),
        "parameter_attribution_leak_count": len(parameter_attribution_leaks),
        "trivial_shared_origin_count": len(trivial_shared),
        "identity_collision_count": len(identity_collisions),
        "passed": not failures,
        "failures": failures,
    }


def evaluate_suite(results: Mapping[str, Mapping[str, Any]], cases: Iterable[Mapping[str, Any]]) -> Dict[str, Any]:
    reports = []
    missing_results = []
    for case in cases:
        result_name = str(case.get("result_file") or "")
        result = results.get(result_name)
        if result is None:
            missing_results.append({"case_id": case.get("id"), "result_file": result_name})
            continue
        reports.append(evaluate_result(result, case))
    return {
        "schema_version": BENCHMARK_SCHEMA_VERSION,
        "case_count": len(reports),
        "passed_count": sum(1 for item in reports if item["passed"]),
        "failed_count": sum(1 for item in reports if not item["passed"]),
        "missing_results": missing_results,
        "cases": reports,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Evaluate semantic results against behavior-level ground truth")
    parser.add_argument("--ground-truth", required=True)
    parser.add_argument("--results-dir", required=True)
    parser.add_argument("--out")
    args = parser.parse_args()
    truth = json.loads(Path(args.ground_truth).read_text(encoding="utf-8"))
    results_dir = Path(args.results_dir)
    results = {
        path.name: json.loads(path.read_text(encoding="utf-8"))
        for path in results_dir.glob("*.json")
    }
    report = evaluate_suite(results, truth.get("cases") or [])
    rendered = json.dumps(report, indent=2, ensure_ascii=False) + "\n"
    if args.out:
        Path(args.out).write_text(rendered, encoding="utf-8")
    else:
        print(rendered, end="")
    return 1 if report["failed_count"] or report["missing_results"] else 0


if __name__ == "__main__":
    raise SystemExit(main())

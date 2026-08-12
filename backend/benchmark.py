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
from typing import Any, Dict, Iterable, List, Mapping, Optional, Set


BENCHMARK_SCHEMA_VERSION = "fridascope.semantic_benchmark.v2"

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
    "keylogging_stealer": {"input_capture"},
    "screenshot_capture": {"screen_capture"},
    "download_execute": {"download_execute"},
    "process_discovery": {"process_discovery"},
    "process_termination": {"process_discovery", "process_termination"},
    "analysis_tool_window_detection": {"environment_evasion"},
    "veh_exception_evasion": {"exception_anti_analysis"},
    "composite_evasion": {"environment_evasion"},
}


def _finding_behaviors(finding: Mapping[str, Any]) -> Set[str]:
    explicit = finding.get("benchmark_behaviors") or []
    if explicit:
        return {str(item) for item in explicit}
    return set(RULE_TO_BEHAVIORS.get(str(finding.get("rule_id") or ""), set()))


ASSESSABILITY_RANK = {"not_assessable": 0, "partially_assessable": 1, "assessable": 2}


def _ground_truth(case: Mapping[str, Any]) -> Dict[str, str]:
    declared = case.get("ground_truth") or {}
    if declared:
        return {str(behavior): str(status) for behavior, status in declared.items()}
    output = {str(item): "present" for item in case.get("expected_behaviors") or []}
    for item in case.get("expected_absent_behaviors") or []:
        output[str(item)] = "absent"
    return output


def _observed_behavior_assessability(result: Mapping[str, Any]) -> Dict[str, str]:
    output: Dict[str, str] = {}
    for row in result.get("rule_assessability") or []:
        status = str(row.get("status") or "not_assessable")
        for behavior in RULE_TO_BEHAVIORS.get(str(row.get("rule_id") or ""), set()):
            current = output.get(behavior, "not_assessable")
            if behavior not in output or ASSESSABILITY_RANK.get(status, 0) > ASSESSABILITY_RANK.get(current, 0):
                output[behavior] = status
    return output


def _trivial_origin(origin: Mapping[str, Any]) -> bool:
    kind = str(origin.get("origin_kind") or "")
    quality = str(origin.get("identity_quality") or "")
    register_name = str(origin.get("register_name") or origin.get("high_name") or "").lower().lstrip("$%")
    return kind in {"constant", "unresolved"} or bool(origin.get("identity_collision")) or bool(
        origin.get("is_stack_or_frame_pointer")
    ) or register_name in {"sp", "esp", "rsp", "spl", "bp", "ebp", "rbp", "bpl"} or (
        kind == "register" and quality in {"", "unversioned"}
    ) or (
        kind == "function_input" and (
            quality != "high_symbol" or origin.get("high_symbol_id") is None
            or str(origin.get("high_name") or "").upper() in {"", "UNNAMED"}
        )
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
    ground_truth = _ground_truth(case)
    expected = {behavior for behavior, status in ground_truth.items() if status == "present"}
    allowed = expected | {str(item) for item in case.get("allowed_behaviors") or []}
    predicted: Set[str] = set()
    for finding in behavior_findings:
        predicted.update(_finding_behaviors(finding))
    true_positive = predicted & expected
    missing = expected - predicted
    unexpected = predicted - allowed
    precision = len(true_positive) / float(len(true_positive) + len(unexpected)) if true_positive or unexpected else 1.0
    recall = len(true_positive) / float(len(expected)) if expected else 1.0

    expected_assessability = {
        str(behavior): str(status)
        for behavior, status in (case.get("expected_assessability") or {}).items()
    }
    observed_assessability = _observed_behavior_assessability(result)
    # Legacy fixtures predate assessability and remain explicitly assessable.
    if not result.get("rule_assessability"):
        observed_assessability.update({behavior: "assessable" for behavior in expected})
    fully_assessable_expected = {
        behavior for behavior in expected
        if expected_assessability.get(behavior, "assessable") == "assessable"
    }
    partially_assessable_expected = {
        behavior for behavior in expected
        if expected_assessability.get(behavior) == "partially_assessable"
    }
    assessable_true_positive = predicted & fully_assessable_expected
    assessable_recall = (
        len(assessable_true_positive) / float(len(fully_assessable_expected))
        if fully_assessable_expected else 1.0
    )
    partial_true_positive = predicted & partially_assessable_expected
    partial_recall = (
        len(partial_true_positive) / float(len(partially_assessable_expected))
        if partially_assessable_expected else 1.0
    )
    assessability_mismatches = []
    false_assessable_misses = []
    false_not_assessable = []
    for behavior in sorted(expected):
        expected_status = expected_assessability.get(behavior, "assessable")
        observed_status = observed_assessability.get(behavior, "not_assessable")
        if expected_status != observed_status:
            assessability_mismatches.append({
                "behavior": behavior, "expected": expected_status, "observed": observed_status,
            })
        if observed_status == "assessable" and behavior not in predicted:
            false_assessable_misses.append(behavior)
        if expected_status == "assessable" and observed_status == "not_assessable":
            false_not_assessable.append(behavior)
    not_assessable_count = sum(
        observed_assessability.get(behavior, "not_assessable") == "not_assessable"
        for behavior in expected
    )
    not_assessable_rate = not_assessable_count / float(len(expected)) if expected else 0.0
    expected_scope = dict(case.get("expected_scope") or {})
    sample_class = result.get("sample_class") or {}
    observed_scope = {
        "packing_status": ((sample_class.get("packing") or {}).get("status")),
        "code_visibility_class": sample_class.get("code_visibility_class"),
        "api_visibility_class": sample_class.get("api_visibility_class"),
        "coverage_overall": ((result.get("coverage_verdict") or {}).get("overall")),
    }
    scope_mismatches = [
        {"field": key, "expected": expected_value, "observed": observed_scope.get(key)}
        for key, expected_value in sorted(expected_scope.items())
        if observed_scope.get(key) != expected_value
    ]

    by_rule = Counter(str(item.get("rule_id") or "unknown") for item in behavior_findings)
    duplicate_excess = sum(max(0, count - int(case.get("max_findings_per_behavior", 1))) for count in by_rule.values())
    runtime_count = sum(1 for item in findings if item.get("finding_scope") == "runtime_context")
    total_finding_count = len(findings)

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
    invalid_parameter_depths = []
    for finding in findings:
        finding_function = finding.get("function")
        for binding in finding.get("parameter_evidence") or []:
            if not finding_function or binding.get("caller") != finding_function:
                parameter_attribution_leaks.append({"finding": finding.get("id"), "binding": binding})
            try:
                chain_depth = int(binding.get("chain_depth"))
            except (TypeError, ValueError):
                chain_depth = -1
            if chain_depth < 0 or chain_depth > 3:
                invalid_parameter_depths.append({"finding": finding.get("id"), "binding": binding})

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
    if assessable_recall < float(thresholds.get("min_assessable_recall", thresholds.get("min_recall", 1.0))):
        failures.append("assessable_recall_below_threshold")
    # Partial coverage has its own explicit contract.  It deliberately defaults
    # to zero rather than inheriting the full-assessability recall requirement.
    if partial_recall < float(thresholds.get("min_partial_recall", 0.0)):
        failures.append("partial_recall_below_threshold")
    if precision < float(thresholds.get("min_precision", 1.0)):
        failures.append("precision_below_threshold")
    if runtime_count > int(thresholds.get("max_runtime_findings", 0)):
        failures.append("runtime_finding_limit_exceeded")
    if total_finding_count > int(thresholds.get("max_total_findings", 2 ** 31 - 1)):
        failures.append("total_finding_limit_exceeded")
    if duplicate_excess > int(thresholds.get("max_duplicate_excess", 0)):
        failures.append("duplicate_behavior_limit_exceeded")
    if invalid_breakpoints:
        failures.append("non_call_site_breakpoint_evidence")
    if parameter_attribution_leaks:
        failures.append("parameter_evidence_attribution_leak")
    if invalid_parameter_depths:
        failures.append("parameter_evidence_depth_invalid")
    if trivial_shared:
        failures.append("trivial_shared_origin_evidence")
    if identity_collisions:
        failures.append("varnode_identity_collision")
    if len(false_assessable_misses) > int(thresholds.get("max_false_assessable_misses", 0)):
        failures.append("silent_false_assessable_miss")
    if len(false_not_assessable) > int(thresholds.get("max_false_not_assessable", 0)):
        failures.append("false_not_assessable_limit_exceeded")
    if len(assessability_mismatches) > int(thresholds.get("max_assessability_mismatches", 0)):
        failures.append("assessability_mismatch")
    if scope_mismatches:
        failures.append("scope_detection_mismatch")

    return {
        "case_id": case.get("id"),
        "sample_sha256": (result.get("sample") or {}).get("sha256"),
        "expected_behaviors": sorted(expected),
        "ground_truth": dict(sorted(ground_truth.items())),
        "predicted_behaviors": sorted(predicted),
        "true_positive_behaviors": sorted(true_positive),
        "missing_behaviors": sorted(missing),
        "unexpected_behaviors": sorted(unexpected),
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "assessable_recall": round(assessable_recall, 4),
        "partial_recall": round(partial_recall, 4),
        "fully_assessable_expected_count": len(fully_assessable_expected),
        "partially_assessable_expected_count": len(partially_assessable_expected),
        "expected_assessability": dict(sorted(expected_assessability.items())),
        "observed_assessability": dict(sorted(observed_assessability.items())),
        "assessability_mismatches": assessability_mismatches,
        "false_assessable_misses": false_assessable_misses,
        "false_not_assessable": false_not_assessable,
        "not_assessable_rate": round(not_assessable_rate, 4),
        "expected_scope": expected_scope,
        "observed_scope": observed_scope,
        "scope_mismatches": scope_mismatches,
        "runtime_finding_count": runtime_count,
        "total_finding_count": total_finding_count,
        "duplicate_excess": duplicate_excess,
        "invalid_breakpoint_count": len(invalid_breakpoints),
        "parameter_attribution_leak_count": len(parameter_attribution_leaks),
        "invalid_parameter_depth_count": len(invalid_parameter_depths),
        "trivial_shared_origin_count": len(trivial_shared),
        "identity_collision_count": len(identity_collisions),
        "passed": not failures,
        "failures": failures,
    }


def evaluate_suite(
    results: Mapping[str, Mapping[str, Any]],
    cases: Iterable[Mapping[str, Any]],
    required_result_schema: Optional[str] = None,
) -> Dict[str, Any]:
    reports = []
    missing_results = []
    stale_results = []
    for case in cases:
        result_name = str(case.get("result_file") or "")
        result = results.get(result_name)
        if result is None:
            missing_results.append({"case_id": case.get("id"), "result_file": result_name})
            continue
        observed_schema = str(result.get("schema_version") or "")
        if required_result_schema and observed_schema != required_result_schema:
            stale_results.append({
                "case_id": case.get("id"),
                "result_file": result_name,
                "required_schema": required_result_schema,
                "observed_schema": observed_schema or None,
            })
            continue
        reports.append(evaluate_result(result, case))
    return {
        "schema_version": BENCHMARK_SCHEMA_VERSION,
        "case_count": len(reports),
        "passed_count": sum(1 for item in reports if item["passed"]),
        "failed_count": sum(1 for item in reports if not item["passed"]),
        "missing_results": missing_results,
        "stale_results": stale_results,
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
    report = evaluate_suite(
        results,
        truth.get("cases") or [],
        required_result_schema=truth.get("required_result_schema"),
    )
    rendered = json.dumps(report, indent=2, ensure_ascii=False) + "\n"
    if args.out:
        Path(args.out).write_text(rendered, encoding="utf-8")
    else:
        print(rendered, end="")
    return 1 if report["failed_count"] or report["missing_results"] or report["stale_results"] else 0


if __name__ == "__main__":
    raise SystemExit(main())

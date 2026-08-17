#!/usr/bin/env python3
"""Behavior-level benchmark for semantic result documents.

Ground truth uses analyst behavior labels, not rule IDs.  The rule-to-behavior
projection is versioned independently so rules can be split or renamed without
rewriting the analyst labels for every sample.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import zipfile
from collections import Counter
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Set, Tuple


BENCHMARK_SCHEMA_VERSION = "fridascope.semantic_benchmark.v3"
CORPUS_SCHEMA_VERSION = "ghidra.semantic_ai_corpus.v5"
SESSION_SCHEMA_VERSION = "fridascope.session.v2"
NATIVE_CAPTURE_PROVENANCE = "native_v12_export"
FULL_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")

# Benchmarking needs the complete evidence surface.  A projected session is a
# UI hand-off document, and compact corpora intentionally omit instructions.
REQUIRED_RESULT_FIELDS: Dict[str, type] = {
    "sample": dict,
    "rule_pack": dict,
    "sample_class": dict,
    "channel_visibility": dict,
    "analysis_limitations": list,
    "coverage_verdict": dict,
    "rule_assessability": list,
    "findings": list,
    "finding_instances": list,
    "behavior_rollups": list,
    "instructions": list,
    "pcode_analysis": dict,
    "breakpoint_candidates": list,
}

# This list is the explicit, reviewable detection freeze for PR-A.  Fields not
# listed here are measurement/navigation metadata and may evolve in PR-A.
GOLDEN_FINDING_FIELDS: Tuple[str, ...] = (
    "id", "rule_id", "severity", "confidence", "function", "addresses", "evidence_scope",
)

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
    # Low-level capability facts remain visible to analysts but do not assert
    # collection behavior without polling/storage/exfiltration evidence.
    "input_state_access": set(),
    "clipboard_access": set(),
    "screenshot_capture": {"screen_capture"},
    "download_execute": {"download_execute"},
    "process_discovery": {"process_discovery"},
    "process_termination": {"process_discovery", "process_termination"},
    "analysis_tool_window_detection": {"environment_evasion"},
    "veh_exception_evasion": {"exception_anti_analysis"},
    "thread_context_anti_debug": {"anti_debug"},
    "timing_yield_evasion": {"timing_evasion"},
    "seh_control_flow_evasion": {"exception_anti_analysis"},
    "go_process_execution": {"process_execution"},
    "go_http_request": {"network_http"},
    "go_file_write": {"file_write"},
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
    """Index genuine CALLs and unconditional JMP tail transfers.

    The mnemonic is deliberately authoritative.  Broad Ghidra FlowType labels
    and resolved references are useful metadata, but are not proof that a Jcc
    instruction invokes the referenced API.
    """
    sites = {}
    for instruction in result.get("instructions") or []:
        mnemonic = str(instruction.get("mnemonic") or "").lower()
        if instruction.get("address") and (mnemonic.startswith("call") or mnemonic == "jmp"):
            sites[str(instruction["address"])] = instruction
    return sites


def _instruction_sites(result: Mapping[str, Any]) -> Dict[str, Mapping[str, Any]]:
    return {
        str(instruction["address"]): instruction
        for instruction in result.get("instructions") or [] if instruction.get("address")
    }


def _breakpoint_problem(
    candidate: Mapping[str, Any], result: Mapping[str, Any],
    all_sites: Mapping[str, Mapping[str, Any]], call_sites: Mapping[str, Mapping[str, Any]],
    findings_by_id: Mapping[str, Mapping[str, Any]],
) -> Optional[str]:
    kind = str(candidate.get("breakpoint_kind") or "")
    address = str(candidate.get("address") or "")
    instruction = all_sites.get(address)
    if not address or instruction is None:
        return "instruction_not_found"
    if str(candidate.get("function") or "") != str(instruction.get("function") or ""):
        return "authoritative_function_mismatch"
    if kind == "semantic_api":
        if address not in call_sites:
            return "semantic_api_not_call_or_jump"
        instruction_api = (
            instruction.get("control_transfer_target")
            or instruction.get("resolved_api")
            or instruction.get("resolved_target")
        )
        if candidate.get("api") and instruction_api and _api_name(candidate.get("api")) != _api_name(instruction_api):
            return "semantic_api_target_mismatch"
        finding_id = str(candidate.get("anchor_finding_id") or "")
        finding = findings_by_id.get(finding_id)
        if not finding:
            return "semantic_api_missing_anchor_finding"
        if candidate.get("anchor_function") != finding.get("function"):
            return "semantic_api_anchor_function_mismatch"
        return None
    if kind == "entry_point":
        sample_entry = str((result.get("sample") or {}).get("entry_point") or "")
        if not instruction.get("is_function_entry") and address != sample_entry:
            return "entry_point_not_function_entry"
        return None
    if kind in {"main_transition", "itinerary_call"}:
        return None if address in call_sites else "%s_not_call_or_jump" % kind
    if kind == "unresolved_control_transfer":
        if address not in call_sites:
            return "unresolved_transfer_not_call_or_jump"
        if (
            instruction.get("control_transfer_target")
            or instruction.get("resolved_api")
            or instruction.get("resolved_target")
            or instruction.get("call_transition")
        ):
            return "unresolved_transfer_has_static_target"
        return None
    if kind == "tls_callback":
        return None if instruction.get("is_function_entry") else "tls_callback_not_function_entry"
    return "unknown_breakpoint_kind"


def _api_name(value: Any) -> str:
    text = str(value or "").replace("::", "!").split("!")[-1].lower()
    for prefix in ("__imp_", "_imp__"):
        text = text.replace(prefix, "")
    return text.lstrip("_").split("@")[0]


def _jsonl(data: bytes) -> List[Dict[str, Any]]:
    return [json.loads(line) for line in data.decode("utf-8").splitlines() if line.strip()]


def load_result_artifact(path: Path) -> Dict[str, Any]:
    """Load a complete semantic JSON or a full corpus v5 archive.

    FridaScope sessions are intentionally rejected: they are bounded UI
    projections and do not carry assembly/P-code required by invariants.
    """
    if path.suffix.lower() == ".json":
        result = json.loads(path.read_text(encoding="utf-8"))
        if result.get("schema_version") == SESSION_SCHEMA_VERSION:
            raise ValueError("fridascope_session_is_not_a_benchmark_artifact")
        result["_benchmark_artifact"] = {"kind": "semantic_json", "path": path.name}
        return result
    if path.suffix.lower() != ".zip":
        raise ValueError("unsupported_benchmark_artifact")
    with zipfile.ZipFile(path) as archive:
        archive_names = archive.namelist()
        names = set(archive_names)
        if len(names) != len(archive_names):
            raise ValueError("corpus_has_duplicate_paths")
        required_files = {
            "manifest.json", "analysis-scope.json", "assembly.jsonl", "functions.jsonl", "findings.json",
            "behavior-rollups.json", "evidence-graph.json", "breakpoint-candidates.json",
            "dynamic-api.json", "observables.json", "attack.json",
        }
        missing_files = sorted(required_files - names)
        if missing_files:
            raise ValueError("corpus_missing_files:" + ",".join(missing_files))
        manifest = json.loads(archive.read("manifest.json"))
        if manifest.get("schema_version") != CORPUS_SCHEMA_VERSION:
            raise ValueError("unsupported_corpus_schema:%s" % (manifest.get("schema_version") or "missing"))
        if manifest.get("mode") != "full":
            raise ValueError("benchmark_requires_full_corpus")
        manifest_files = manifest.get("files") or []
        hashed_paths = {str(row.get("path") or "") for row in manifest_files if isinstance(row, Mapping)}
        unhashed_required = sorted((required_files - {"manifest.json"}) - hashed_paths)
        if unhashed_required:
            raise ValueError("manifest_missing_hashes:" + ",".join(unhashed_required))
        for row in manifest_files:
            if not isinstance(row, Mapping):
                raise ValueError("manifest_invalid_file_record")
            name = str(row.get("path") or "")
            if not name or name not in names:
                raise ValueError("manifest_file_missing:%s" % name)
            content = archive.read(name)
            expected_size = row.get("size")
            if expected_size is None or len(content) != int(expected_size):
                raise ValueError("manifest_size_mismatch:%s" % name)
            if hashlib.sha256(content).hexdigest() != str(row.get("sha256") or ""):
                raise ValueError("manifest_sha256_mismatch:%s" % name)
        scope = json.loads(archive.read("analysis-scope.json"))
        evidence = json.loads(archive.read("evidence-graph.json"))
        findings = json.loads(archive.read("findings.json")).get("records") or []
        rollups = json.loads(archive.read("behavior-rollups.json")).get("records") or []
        breakpoints = json.loads(archive.read("breakpoint-candidates.json")).get("records") or []
        dynamic_api = json.loads(archive.read("dynamic-api.json"))
        observables = json.loads(archive.read("observables.json")).get("records") or []
        attack = json.loads(archive.read("attack.json"))
        return {
            "schema_version": manifest.get("source_schema_version"),
            "capture_provenance": manifest.get("capture_provenance") or "unknown",
            "analysis_environment": scope.get("analysis_environment") or manifest.get("analysis_environment") or {},
            "analyzer_observations": scope.get("analyzer_observations") or {},
            "export_budget": scope.get("export_budget") or {},
            "deep_analysis": scope.get("deep_analysis") or {},
            "sample": manifest.get("sample") or {},
            "rule_pack": manifest.get("rule_pack") or attack.get("rule_pack") or {},
            "sample_class": scope.get("sample_class") or {},
            "channel_visibility": scope.get("channel_visibility") or {},
            "analysis_limitations": scope.get("analysis_limitations") or [],
            "coverage_verdict": scope.get("coverage_verdict") or {},
            "rule_assessability": scope.get("rule_assessability") or [],
            "findings": findings,
            "finding_instances": findings,
            "behavior_rollups": rollups,
            "instructions": _jsonl(archive.read("assembly.jsonl")),
            "pcode_analysis": evidence.get("pcode_analysis") or {},
            "evidence_graph": evidence.get("evidence_graph") or {},
            "breakpoint_candidates": breakpoints,
            "dynamic_api_resolutions": dynamic_api.get("resolutions") or [],
            "dynamic_api_invocations": dynamic_api.get("invocations") or [],
            "observables": observables,
            "corpus_scope": manifest.get("scope") or {},
            "_benchmark_artifact": {
                "kind": "full_corpus", "path": path.name,
                "corpus_schema_version": manifest.get("schema_version"),
                "capture_provenance": manifest.get("capture_provenance") or "unknown",
            },
        }


def validate_complete_result(result: Mapping[str, Any]) -> List[str]:
    reasons: List[str] = []
    for field, expected_type in REQUIRED_RESULT_FIELDS.items():
        if field not in result:
            reasons.append("missing_field:%s" % field)
        elif not isinstance(result.get(field), expected_type):
            reasons.append("wrong_type:%s:%s" % (field, expected_type.__name__))
    if isinstance(result.get("channel_visibility"), Mapping):
        required_channels = {
            "code_visibility", "direct_api_calls", "direct_cfg", "plaintext_strings",
            "dynamic_api_resolution", "dynamic_api_invocations", "high_pcode",
        }
        for channel in sorted(required_channels - set(result.get("channel_visibility") or {})):
            reasons.append("missing_channel:%s" % channel)
        for channel, row in (result.get("channel_visibility") or {}).items():
            if not isinstance(row, Mapping) or not row.get("behavioral_coverage") or not row.get("parse_integrity"):
                reasons.append("invalid_channel:%s" % channel)
    findings = result.get("findings")
    instances = result.get("finding_instances")
    if isinstance(findings, list) and isinstance(instances, list):
        if [row.get("id") for row in findings] != [row.get("id") for row in instances]:
            reasons.append("finding_instances_mismatch")
    if isinstance(result.get("rule_assessability"), list) and not result.get("rule_assessability"):
        reasons.append("empty_rule_assessability")
    elif isinstance(result.get("rule_assessability"), list):
        for index, row in enumerate(result.get("rule_assessability") or []):
            if not isinstance(row, Mapping) or not row.get("rule_id") or row.get("status") not in ASSESSABILITY_RANK:
                reasons.append("invalid_rule_assessability:%d" % index)
    if isinstance(result.get("coverage_verdict"), Mapping) and not result.get("coverage_verdict"):
        reasons.append("empty_coverage_verdict")
    elif isinstance(result.get("coverage_verdict"), Mapping) and not result.get("coverage_verdict", {}).get("overall"):
        reasons.append("coverage_verdict_missing_overall")
    sample = result.get("sample") or {}
    if isinstance(sample, Mapping) and not sample.get("sha256"):
        reasons.append("sample_missing_sha256")
    rule_pack = result.get("rule_pack") or {}
    if isinstance(rule_pack, Mapping):
        if not rule_pack.get("version"):
            reasons.append("rule_pack_missing_version")
        if not rule_pack.get("content_sha256"):
            reasons.append("rule_pack_missing_content_sha256")
    sample_class = result.get("sample_class") or {}
    if isinstance(sample_class, Mapping):
        if not (sample_class.get("packing") or {}).get("status"):
            reasons.append("sample_class_missing_packing_status")
        for field in ("code_visibility_class", "api_visibility_class"):
            if not sample_class.get(field):
                reasons.append("sample_class_missing:%s" % field)
    pcode = result.get("pcode_analysis") or {}
    if isinstance(pcode, Mapping):
        for field in ("shared_value_evidence", "identity_collisions", "stats"):
            if field not in pcode:
                reasons.append("pcode_analysis_missing:%s" % field)
    return reasons


def finding_golden_tuple(finding: Mapping[str, Any]) -> Tuple[Any, ...]:
    return (
        finding.get("id"), finding.get("rule_id"), finding.get("severity"),
        finding.get("confidence"), finding.get("function"),
        tuple(sorted(str(address) for address in (finding.get("addresses") or []))),
        finding.get("evidence_scope"),
    )


def compare_golden_findings(result: Mapping[str, Any], expected_rows: Sequence[Mapping[str, Any]]) -> Dict[str, Any]:
    observed = sorted((finding_golden_tuple(row) for row in result.get("findings") or []), key=repr)
    expected = sorted((finding_golden_tuple(row) for row in expected_rows), key=repr)
    return {
        "frozen_fields": list(GOLDEN_FINDING_FIELDS),
        "matches": observed == expected,
        "expected_count": len(expected),
        "observed_count": len(observed),
        "missing": [list(row) for row in sorted(set(expected) - set(observed), key=repr)],
        "unexpected": [list(row) for row in sorted(set(observed) - set(expected), key=repr)],
    }


def _evaluate_closure_profile(
    name: str,
    profile: Mapping[str, Any],
    cases: Sequence[Mapping[str, Any]],
    results: Mapping[str, Mapping[str, Any]],
    reports_by_case: Mapping[str, Mapping[str, Any]],
    invalid_case_reasons: Mapping[str, Sequence[str]],
    golden_mismatch_ids: Set[str],
    default_provenance: str,
) -> Dict[str, Any]:
    """Evaluate a replaceable capability profile, not a fixed malware list."""
    required_provenance = str(profile.get("required_capture_provenance") or default_provenance)
    require_full_sha256 = bool(profile.get("require_full_sample_sha256", True))
    require_clean_repository = bool(profile.get("require_clean_repository", True))
    require_all_candidates = bool(profile.get("require_all_candidates", False))
    required_capabilities = {
        str(capability): int(count)
        for capability, count in (profile.get("required_capabilities") or {}).items()
    }
    required_case_ids = {str(value) for value in profile.get("required_case_ids") or []}
    candidates = [
        case for case in cases
        if name in {str(value) for value in case.get("closure_profiles") or []}
    ]
    capability_counts: Counter[str] = Counter()
    eligible_case_ids: List[str] = []
    candidate_status: List[Dict[str, Any]] = []
    blockers: List[Dict[str, Any]] = []
    for case in candidates:
        case_id = str(case.get("id") or "")
        reasons = list(invalid_case_reasons.get(case_id) or [])
        result_name = str(case.get("result_file") or "")
        result = results.get(result_name) or {}
        report = reports_by_case.get(case_id)
        if report is not None and not report.get("passed"):
            reasons.append("benchmark_case_failed")
        if case_id in golden_mismatch_ids:
            reasons.append("golden_mismatch")
        observed_provenance = str(result.get("capture_provenance") or "unknown")
        if observed_provenance != required_provenance:
            reasons.append("capture_provenance_mismatch")
        expected_sha = str(case.get("sha256") or "")
        observed_sha = str((result.get("sample") or {}).get("sha256") or "")
        if require_full_sha256:
            if not FULL_SHA256_RE.fullmatch(expected_sha):
                reasons.append("ground_truth_full_sha256_missing")
            elif not FULL_SHA256_RE.fullmatch(observed_sha):
                reasons.append("result_full_sha256_missing")
            elif expected_sha.lower() != observed_sha.lower():
                reasons.append("sample_sha256_mismatch")
        elif expected_sha and not observed_sha.lower().startswith(expected_sha.lower()):
            reasons.append("sample_sha256_mismatch")
        repository = ((result.get("analysis_environment") or {}).get("runner") or {}).get("repository") or {}
        if require_clean_repository and repository.get("git_dirty") is not False:
            reasons.append("clean_repository_not_proven")
        reasons = sorted(set(reasons))
        row = {
            "case_id": case_id,
            "capabilities": sorted({str(value) for value in case.get("capabilities") or []}),
            "eligible": not reasons,
            "reasons": reasons,
        }
        candidate_status.append(row)
        if reasons:
            if require_all_candidates or case_id in required_case_ids:
                blockers.append({"type": "case_ineligible", **row})
            continue
        eligible_case_ids.append(case_id)
        capability_counts.update(row["capabilities"])
    for case_id in sorted(required_case_ids - set(eligible_case_ids)):
        if not any(item.get("case_id") == case_id for item in blockers):
            blockers.append({"type": "required_case_missing_or_ineligible", "case_id": case_id})
    capability_coverage = {}
    for capability, required_count in sorted(required_capabilities.items()):
        observed_count = int(capability_counts.get(capability, 0))
        capability_coverage[capability] = {"required": required_count, "observed": observed_count}
        if observed_count < required_count:
            blockers.append({
                "type": "capability_coverage_missing", "capability": capability,
                "required": required_count, "observed": observed_count,
            })
    minimum_case_count = int(profile.get("minimum_case_count", 0))
    if len(eligible_case_ids) < minimum_case_count:
        blockers.append({
            "type": "minimum_case_count_not_met", "required": minimum_case_count,
            "observed": len(eligible_case_ids),
        })
    return {
        "description": profile.get("description"),
        "required_capture_provenance": required_provenance,
        "require_full_sample_sha256": require_full_sha256,
        "require_clean_repository": require_clean_repository,
        "candidate_count": len(candidates),
        "eligible_case_count": len(eligible_case_ids),
        "eligible_case_ids": sorted(eligible_case_ids),
        "capability_coverage": capability_coverage,
        "candidate_status": candidate_status,
        "eligible": not blockers,
        "blockers": blockers,
    }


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
        "toolchain_name": ((sample_class.get("toolchain") or {}).get("name")),
        "toolchain_status": ((sample_class.get("toolchain") or {}).get("status")),
        "code_visibility_class": sample_class.get("code_visibility_class"),
        "api_visibility_class": sample_class.get("api_visibility_class"),
        "coverage_overall": ((result.get("coverage_verdict") or {}).get("overall")),
    }
    scope_mismatches = [
        {"field": key, "expected": expected_value, "observed": observed_scope.get(key)}
        for key, expected_value in sorted(expected_scope.items())
        if observed_scope.get(key) != expected_value
    ]
    expected_channels = dict(case.get("expected_channel_visibility") or {})
    observed_channels = result.get("channel_visibility") or {}
    channel_visibility_mismatches = []
    for channel, expected_status in sorted(expected_channels.items()):
        observed = observed_channels.get(channel)
        observed_status = (
            observed.get("behavioral_coverage") if isinstance(observed, Mapping) else observed
        )
        if observed_status != expected_status:
            channel_visibility_mismatches.append({
                "channel": channel, "expected": expected_status, "observed": observed_status,
            })

    by_rule = Counter(str(item.get("rule_id") or "unknown") for item in behavior_findings)
    rollups_by_rule = Counter(
        str(item.get("rule_id") or item.get("behavior") or "unknown")
        for item in result.get("behavior_rollups") or []
    )
    sites_by_rule: Dict[str, Set[Tuple[str, Tuple[str, ...]]]] = {}
    signatures = Counter()
    for item in behavior_findings:
        rule_id = str(item.get("rule_id") or "unknown")
        addresses = tuple(sorted(str(value) for value in item.get("addresses") or []))
        site = (str(item.get("function") or ""), addresses)
        sites_by_rule.setdefault(rule_id, set()).add(site)
        signatures[(rule_id, *site, str(item.get("evidence_scope") or ""))] += 1
    site_counts_by_rule = {rule_id: len(sites) for rule_id, sites in sites_by_rule.items()}
    # Duplicate means the same semantic instance was emitted more than once.
    # Multiple independent sites of one behavior are analyst signal, not an FP.
    duplicate_excess = sum(max(0, count - 1) for count in signatures.values())
    site_budgets = {str(key): int(value) for key, value in (case.get("max_sites_per_rule") or {}).items()}
    noise_excess_by_rule = {
        rule_id: max(0, count - site_budgets[rule_id])
        for rule_id, count in site_counts_by_rule.items() if rule_id in site_budgets
    }
    noise_excess = sum(noise_excess_by_rule.values())
    runtime_count = sum(1 for item in findings if item.get("finding_scope") == "runtime_context")
    total_finding_count = len(findings)
    expected_metrics = dict(case.get("expected_metrics") or {})
    observed_metrics = {
        "dynamic_api_resolution_finding_count": int(by_rule.get("dynamic_api_resolution", 0)),
        "pcode_function_count": int(((result.get("pcode_analysis") or {}).get("stats") or {}).get("function_count") or 0),
        "full_corpus_function_count": (
            int((result.get("corpus_scope") or {}).get("included_function_count") or 0)
            if (result.get("_benchmark_artifact") or {}).get("kind") == "full_corpus"
            else len(result.get("functions") or [])
        ),
    }
    metric_mismatches = []
    for field in ("pcode_function_count", "full_corpus_function_count"):
        if field in expected_metrics and observed_metrics.get(field) != int(expected_metrics[field]):
            metric_mismatches.append({
                "field": field, "expected": int(expected_metrics[field]), "observed": observed_metrics.get(field),
            })
    resolver_max = expected_metrics.get("dynamic_api_resolution_finding_count_max")
    if resolver_max is not None and observed_metrics["dynamic_api_resolution_finding_count"] > int(resolver_max):
        metric_mismatches.append({
            "field": "dynamic_api_resolution_finding_count_max", "expected_max": int(resolver_max),
            "observed": observed_metrics["dynamic_api_resolution_finding_count"],
        })

    invalid_breakpoints: List[Dict[str, Any]] = []
    all_sites = _instruction_sites(result)
    call_sites = _instruction_call_sites(result)
    for finding in findings:
        for evidence in finding.get("evidence_calls") or []:
            address = str(evidence.get("address") or "")
            instruction = call_sites.get(address)
            function_mismatch = bool(
                instruction and evidence.get("function") and instruction.get("function")
                and evidence.get("function") != instruction.get("function")
            )
            instruction_api = (
                instruction.get("control_transfer_target")
                or instruction.get("resolved_api")
                or instruction.get("resolved_target")
            ) if instruction else None
            api_mismatch = bool(evidence.get("api") and instruction_api and _api_name(evidence.get("api")) != _api_name(instruction_api))
            if (
                evidence.get("source") not in {"instruction_call", "direct_high_pcode_call_site"}
                or not address or instruction is None or function_mismatch or api_mismatch
            ):
                invalid_breakpoints.append({"finding": finding.get("id"), "evidence": evidence})

    findings_by_id = {str(finding.get("id")): finding for finding in findings if finding.get("id")}
    for candidate in result.get("breakpoint_candidates") or []:
        problem = _breakpoint_problem(candidate, result, all_sites, call_sites, findings_by_id)
        if problem:
            invalid_breakpoints.append({"breakpoint_candidate": candidate, "reason": problem})

    parameter_attribution_leaks = []
    invalid_parameter_depths = []
    invalid_finding_depths = []
    for finding in findings:
        finding_function = finding.get("function")
        legacy_scope = str(finding.get("legacy_evidence_scope") or finding.get("evidence_scope") or "")
        expected_linked = (
            legacy_scope.startswith("bounded_interprocedural")
            or ":interprocedural:" in str(finding.get("id") or "")
        )
        try:
            finding_depth = int(finding.get("chain_depth"))
        except (TypeError, ValueError):
            finding_depth = -1
        if (expected_linked and finding_depth < 1) or (not expected_linked and finding_depth != 0):
            invalid_finding_depths.append({
                "finding": finding.get("id"), "chain_depth": finding.get("chain_depth"),
                "expected": ">=1" if expected_linked else "0",
            })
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
        failures.append("exact_duplicate_limit_exceeded")
    if noise_excess > int(thresholds.get("max_noise_excess", 0)):
        failures.append("behavior_site_noise_limit_exceeded")
    if invalid_breakpoints:
        failures.append("non_call_site_breakpoint_evidence")
    if parameter_attribution_leaks:
        failures.append("parameter_evidence_attribution_leak")
    if invalid_parameter_depths:
        failures.append("parameter_evidence_depth_invalid")
    if invalid_finding_depths:
        failures.append("finding_chain_depth_invalid")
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
    if channel_visibility_mismatches:
        failures.append("channel_visibility_mismatch")
    if metric_mismatches:
        failures.append("acceptance_metric_mismatch")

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
        "expected_channel_visibility": expected_channels,
        "channel_visibility_mismatches": channel_visibility_mismatches,
        "expected_metrics": expected_metrics,
        "observed_metrics": observed_metrics,
        "metric_mismatches": metric_mismatches,
        "runtime_finding_count": runtime_count,
        "total_finding_count": total_finding_count,
        "behavior_presence": sorted(predicted),
        "instances_per_rule": dict(sorted(by_rule.items())),
        "sites_per_rule": dict(sorted(site_counts_by_rule.items())),
        "rollups_per_rule": dict(sorted(rollups_by_rule.items())),
        "duplicate_excess": duplicate_excess,
        "exact_duplicate_count": duplicate_excess,
        "noise_excess": noise_excess,
        "noise_excess_by_rule": dict(sorted(noise_excess_by_rule.items())),
        "invalid_breakpoint_count": len(invalid_breakpoints),
        "parameter_attribution_leak_count": len(parameter_attribution_leaks),
        "invalid_parameter_depth_count": len(invalid_parameter_depths),
        "invalid_finding_depth_count": len(invalid_finding_depths),
        "trivial_shared_origin_count": len(trivial_shared),
        "identity_collision_count": len(identity_collisions),
        "passed": not failures,
        "failures": failures,
    }


def evaluate_suite(
    results: Mapping[str, Mapping[str, Any]],
    cases: Iterable[Mapping[str, Any]],
    required_result_schema: Optional[str] = None,
    load_errors: Optional[Mapping[str, str]] = None,
    golden: Optional[Mapping[str, Any]] = None,
    closure_required_provenance: str = NATIVE_CAPTURE_PROVENANCE,
    closure_profiles: Optional[Mapping[str, Mapping[str, Any]]] = None,
    suite_id: str = "benchmark",
) -> Dict[str, Any]:
    cases = list(cases)
    reports = []
    missing_results = []
    stale_results = []
    incomplete_results = []
    golden_mismatches = []
    closure_blockers = []
    invalid_case_reasons: Dict[str, List[str]] = {}
    for case in cases:
        case_id = str(case.get("id") or "")
        result_name = str(case.get("result_file") or "")
        result = results.get(result_name)
        if result is None:
            if load_errors and result_name in load_errors:
                incomplete_results.append({
                    "case_id": case.get("id"), "result_file": result_name,
                    "reasons": [load_errors[result_name]],
                })
                invalid_case_reasons[case_id] = [load_errors[result_name]]
            else:
                missing_results.append({"case_id": case.get("id"), "result_file": result_name})
                invalid_case_reasons[case_id] = ["missing_result"]
            continue
        observed_schema = str(result.get("schema_version") or "")
        if required_result_schema and observed_schema != required_result_schema:
            stale_results.append({
                "case_id": case.get("id"),
                "result_file": result_name,
                "required_schema": required_result_schema,
                "observed_schema": observed_schema or None,
            })
            invalid_case_reasons[case_id] = ["stale_result_schema"]
            continue
        incomplete_reasons = validate_complete_result(result)
        if incomplete_reasons:
            incomplete_results.append({
                "case_id": case.get("id"), "result_file": result_name,
                "reasons": incomplete_reasons,
            })
            invalid_case_reasons[case_id] = list(incomplete_reasons)
            continue
        observed_provenance = str(result.get("capture_provenance") or "unknown")
        if observed_provenance != closure_required_provenance:
            closure_blockers.append({
                "case_id": case.get("id"), "result_file": result_name,
                "required_capture_provenance": closure_required_provenance,
                "observed_capture_provenance": observed_provenance,
            })
        if golden:
            golden_rows = (golden.get("samples") or {}).get(str(case.get("id")))
            if golden_rows is not None:
                comparison = compare_golden_findings(result, golden_rows)
                source = (golden.get("source_artifacts") or {}).get(str(case.get("id"))) or {}
                expected_sha = str(source.get("sample_sha256") or "")
                observed_sha = str((result.get("sample") or {}).get("sha256") or "")
                if expected_sha and observed_sha != expected_sha:
                    comparison["matches"] = False
                    comparison["sample_sha256_mismatch"] = {
                        "expected": expected_sha, "observed": observed_sha or None,
                    }
                if not comparison["matches"]:
                    golden_mismatches.append({
                        "case_id": case.get("id"), "result_file": result_name, **comparison,
                    })
        reports.append(evaluate_result(result, case))
    reports_by_case = {str(item.get("case_id") or ""): item for item in reports}
    golden_mismatch_ids = {str(item.get("case_id") or "") for item in golden_mismatches}
    profile_reports = {
        str(name): _evaluate_closure_profile(
            str(name), profile, cases, results, reports_by_case,
            invalid_case_reasons, golden_mismatch_ids, closure_required_provenance,
        )
        for name, profile in (closure_profiles or {}).items()
    }
    legacy_wave_closure = {
        "required_capture_provenance": closure_required_provenance,
        "eligible": not any((
            missing_results, stale_results, incomplete_results, closure_blockers,
            golden_mismatches, [item for item in reports if not item["passed"]],
        )),
        "blockers": closure_blockers,
    }
    return {
        "schema_version": BENCHMARK_SCHEMA_VERSION,
        "suite_id": suite_id,
        "case_count": len(reports),
        "passed_count": sum(1 for item in reports if item["passed"]),
        "failed_count": sum(1 for item in reports if not item["passed"]),
        "missing_results": missing_results,
        "stale_results": stale_results,
        "incomplete_results": incomplete_results,
        "golden_mismatches": golden_mismatches,
        "closure_profiles": profile_reports,
        "wave_closure": profile_reports.get("wave_closure", legacy_wave_closure),
        "native_core": profile_reports.get("native_core", legacy_wave_closure),
        "cases": reports,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Evaluate semantic results against behavior-level ground truth")
    parser.add_argument("--ground-truth", required=True)
    parser.add_argument("--results-dir", required=True)
    parser.add_argument("--golden")
    parser.add_argument("--closure-check", action="store_true", help="Fail unless every case is a native v12 capture")
    parser.add_argument("--closure-profile", help="Fail unless the named capability-based closure profile is eligible")
    parser.add_argument("--out")
    args = parser.parse_args()
    truth = json.loads(Path(args.ground_truth).read_text(encoding="utf-8"))
    results_dir = Path(args.results_dir)
    results: Dict[str, Dict[str, Any]] = {}
    load_errors: Dict[str, str] = {}
    for path in sorted([*results_dir.glob("*.json"), *results_dir.glob("*.zip")]):
        try:
            results[path.name] = load_result_artifact(path)
        except (OSError, ValueError, KeyError, json.JSONDecodeError, zipfile.BadZipFile) as exc:
            load_errors[path.name] = str(exc)
    golden = json.loads(Path(args.golden).read_text(encoding="utf-8")) if args.golden else None
    report = evaluate_suite(
        results,
        truth.get("cases") or [],
        required_result_schema=truth.get("required_result_schema"),
        load_errors=load_errors,
        golden=golden,
        closure_required_provenance=truth.get("closure_required_capture_provenance") or NATIVE_CAPTURE_PROVENANCE,
        closure_profiles=truth.get("closure_profiles") or {},
        suite_id=str(truth.get("suite_id") or Path(args.ground_truth).stem),
    )
    rendered = json.dumps(report, indent=2, ensure_ascii=False) + "\n"
    if args.out:
        Path(args.out).write_text(rendered, encoding="utf-8")
    else:
        print(rendered, end="")
    failed = any((
        report["failed_count"], report["missing_results"], report["stale_results"],
        report["incomplete_results"], report["golden_mismatches"],
    ))
    if args.closure_check and not report["wave_closure"]["eligible"]:
        failed = True
    if args.closure_profile:
        profile = (report.get("closure_profiles") or {}).get(args.closure_profile)
        # A capability profile deliberately permits an obsolete external case
        # to be replaced by another eligible case covering the same axis.
        # Therefore its mechanical result, not unrelated missing candidates,
        # is authoritative when this option is explicitly requested.
        failed = not bool(profile and profile.get("eligible"))
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())

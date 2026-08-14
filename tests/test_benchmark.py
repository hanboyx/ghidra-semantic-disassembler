#!/usr/bin/env python3
from __future__ import annotations

import sys
import json
import tempfile
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from backend.benchmark import (
    GOLDEN_FINDING_FIELDS, compare_golden_findings, evaluate_result, evaluate_suite,
    load_result_artifact, validate_complete_result,
)
from backend.exporters.ai_corpus import build_ai_corpus_zip
from benchmarks.closure_gate import evaluate_closure_plan
from benchmarks.raw_capture.verify_golden_reenrichment import capture_plan


clean_result = {
    "sample": {"sha256": "clean"},
    "findings": [{
        "id": "dynamic_api_resolution:__crtMessageBoxW",
        "rule_id": "dynamic_api_resolution",
        "finding_scope": "runtime_context",
        "chain_depth": 0,
        "exclude_from_rollups": True,
        "evidence_calls": [],
    }],
    "pcode_analysis": {"shared_value_evidence": [], "identity_collisions": [], "stats": {}},
    "instructions": [],
}
clean_case = {
    "id": "clean", "expected_behaviors": [], "allowed_behaviors": [],
    "max_findings_per_behavior": 1,
    "thresholds": {"min_precision": 1.0, "min_recall": 1.0, "max_runtime_findings": 1, "max_duplicate_excess": 0},
}
clean_report = evaluate_result(clean_result, clean_case)
assert clean_report["passed"] and clean_report["precision"] == 1.0

malware_result = {
    "schema_version": "fridascope.semantic_disasm.v12",
    "capture_provenance": "native_v12_export",
    "sample": {"sha256": "sample"},
    "findings": [{
        "id": "uac_policy_tamper:main", "rule_id": "uac_policy_tamper",
        "finding_scope": "behavior_candidate", "chain_depth": 0, "function": "main", "evidence_calls": [{
            "address": "0x401020", "source": "instruction_call", "api": "RegSetValueExA",
        }],
    }],
    "pcode_analysis": {"shared_value_evidence": [], "identity_collisions": [], "stats": {}},
    "instructions": [{"address": "0x401020", "function": "main", "mnemonic": "CALL", "flow_type": "CALL", "resolved_api": "RegSetValueExA"}],
    "rule_pack": {"version": "test", "content_sha256": "a" * 64},
    "sample_class": {
        "packing": {"status": "not_detected"},
        "code_visibility_class": "high", "api_visibility_class": "high",
    },
    "channel_visibility": {
        key: {"behavioral_coverage": "high", "parse_integrity": "reliable"} for key in (
            "code_visibility", "direct_api_calls", "direct_cfg", "plaintext_strings",
            "dynamic_api_resolution", "dynamic_api_invocations", "high_pcode",
        )
    },
    "analysis_limitations": [],
    "coverage_verdict": {"overall": "high"},
    "rule_assessability": [{"rule_id": "uac_policy_tamper", "status": "assessable"}],
    "finding_instances": [],
    "behavior_rollups": [],
    "breakpoint_candidates": [],
}
malware_result["finding_instances"] = list(malware_result["findings"])
malware_case = {
    "id": "malware", "expected_behaviors": ["security_policy_tamper"], "allowed_behaviors": [],
    "max_findings_per_behavior": 1,
    "thresholds": {"min_precision": 1.0, "min_recall": 1.0, "max_runtime_findings": 0, "max_duplicate_excess": 0},
}
assert evaluate_result(malware_result, malware_case)["passed"]

go_scope_case = {
    **malware_case,
    "expected_scope": {"toolchain_name": "go", "toolchain_status": "detected"},
}
go_scope_result = {
    **malware_result,
    "sample_class": {**malware_result["sample_class"], "toolchain": {"name": "go", "status": "detected"}},
}
assert evaluate_result(go_scope_result, go_scope_case)["passed"]
assert "scope_detection_mismatch" in evaluate_result(malware_result, go_scope_case)["failures"]

metric_case = {
    **malware_case,
    "expected_metrics": {
        "dynamic_api_resolution_finding_count_max": 0,
        "pcode_function_count": 300,
    },
}
metric_result = {
    **malware_result,
    "pcode_analysis": {**malware_result["pcode_analysis"], "stats": {"function_count": 286}},
}
metric_report = evaluate_result(metric_result, metric_case)
assert "acceptance_metric_mismatch" in metric_report["failures"]
assert metric_report["metric_mismatches"][0]["field"] == "pcode_function_count"

bad_result = {
    **malware_result,
    "findings": [{
        **malware_result["findings"][0],
        "evidence_calls": [{"address": "0x401000", "source": "function_imports"}],
    }],
    "pcode_analysis": {"shared_value_evidence": [{
        "origin_varnode": "const:0:8", "origin": {"origin_kind": "constant"}, "uses": [],
    }]},
}
bad_report = evaluate_result(bad_result, malware_case)
assert not bad_report["passed"]
assert "non_call_site_breakpoint_evidence" in bad_report["failures"]
assert "trivial_shared_origin_evidence" in bad_report["failures"]

wrong_address_result = {
    **malware_result,
    "findings": [{
        **malware_result["findings"][0],
        "evidence_calls": [{"address": "0x401000", "source": "instruction_call", "api": "RegSetValueExA"}],
    }],
}
wrong_address_report = evaluate_result(wrong_address_result, malware_case)
assert "non_call_site_breakpoint_evidence" in wrong_address_report["failures"]

wrong_api_result = {
    **malware_result,
    "findings": [{
        **malware_result["findings"][0],
        "evidence_calls": [{"address": "0x401020", "source": "instruction_call", "api": "CreateProcessA"}],
    }],
}
assert "non_call_site_breakpoint_evidence" in evaluate_result(wrong_api_result, malware_case)["failures"]

bad_candidate_result = {
    **malware_result,
    "breakpoint_candidates": [{
        "address": "0x401000", "function": "main", "api": "RegSetValueExA",
        "breakpoint_kind": "semantic_api", "anchor_finding_id": "uac_policy_tamper:main",
        "anchor_function": "main", "semantic_fallback": False,
    }],
}
assert "non_call_site_breakpoint_evidence" in evaluate_result(bad_candidate_result, malware_case)["failures"]

semantic_candidate = {
    "address": "0x401020", "function": "main", "api": "RegSetValueExA",
    "breakpoint_kind": "semantic_api", "anchor_finding_id": "uac_policy_tamper:main",
    "anchor_function": "main", "semantic_fallback": False,
}
assert evaluate_result({**malware_result, "breakpoint_candidates": [semantic_candidate]}, malware_case)["invalid_breakpoint_count"] == 0

# Every invariant needs a case that can make it fail.  These are minimized
# regressions of native RAAS/msdsrv Jcc instructions that previously inherited
# an API-bearing successor reference and passed the broad "jump" proxy check.
for regression in (
    {"address": "0x00407627", "mnemonic": "JNZ", "flow_type": "CONDITIONAL_JUMP", "resolved_api": "IsDebuggerPresent"},
    {"address": "0x00402535", "mnemonic": "JZ", "flow_type": "CONDITIONAL_JUMP", "resolved_api": "GetKeyState"},
    {"address": "0x00402565", "mnemonic": "JNZ", "flow_type": "CONDITIONAL_JUMP", "resolved_api": "GetAsyncKeyState"},
):
    invalid_jcc_result = {
        **malware_result,
        "findings": [{**malware_result["findings"][0], "evidence_calls": []}],
        "instructions": [{**regression, "function": "main"}],
        "breakpoint_candidates": [{
            "address": regression["address"], "function": "main", "api": regression["resolved_api"],
            "breakpoint_kind": "semantic_api", "anchor_finding_id": "uac_policy_tamper:main",
            "anchor_function": "main", "semantic_fallback": False,
        }],
    }
    invalid_jcc_report = evaluate_result(invalid_jcc_result, malware_case)
    assert invalid_jcc_report["invalid_breakpoint_count"] == 1
    assert "non_call_site_breakpoint_evidence" in invalid_jcc_report["failures"]

# A data reference remains navigable metadata but is not callable evidence.
data_reference_result = {
    **malware_result,
    "findings": [{**malware_result["findings"][0], "evidence_calls": []}],
    "instructions": [{
        "address": "0x401040", "function": "main", "mnemonic": "MOV", "flow_type": "FALL_THROUGH",
        "data_reference_targets": [{"address": "0x405000", "symbol": "GetKeyState", "reference_type": "DATA"}],
    }],
    "breakpoint_candidates": [{
        "address": "0x401040", "function": "main", "api": "GetKeyState",
        "breakpoint_kind": "semantic_api", "anchor_finding_id": "uac_policy_tamper:main",
        "anchor_function": "main", "semantic_fallback": False,
    }],
}
assert evaluate_result(data_reference_result, malware_case)["invalid_breakpoint_count"] == 1

# Independent sites are measured but are not duplicates.  Byte-for-byte
# repeated semantic instances remain a hard benchmark failure.
second_site = {
    **malware_result["findings"][0], "id": "uac_policy_tamper:helper", "function": "helper",
    "addresses": ["0x401080"], "evidence_calls": [],
}
site_report = evaluate_result(
    {**malware_result, "findings": [*malware_result["findings"], second_site]}, malware_case,
)
assert site_report["instances_per_rule"]["uac_policy_tamper"] == 2
assert site_report["sites_per_rule"]["uac_policy_tamper"] == 2
assert site_report["exact_duplicate_count"] == 0

duplicate_report = evaluate_result(
    {**malware_result, "findings": [*malware_result["findings"], dict(malware_result["findings"][0])]},
    malware_case,
)
assert duplicate_report["exact_duplicate_count"] == 1
assert "exact_duplicate_limit_exceeded" in duplicate_report["failures"]
entry_result = {
    **malware_result,
    "sample": {**malware_result["sample"], "entry_point": "0x401000"},
    "instructions": [
        {"address": "0x401000", "function": "entry", "mnemonic": "PUSH", "is_function_entry": True},
        *malware_result["instructions"],
    ],
    "breakpoint_candidates": [{
        "address": "0x401000", "function": "entry", "breakpoint_kind": "entry_point", "semantic_fallback": True,
    }],
}
assert evaluate_result(entry_result, malware_case)["invalid_breakpoint_count"] == 0
route_result = {**malware_result, "breakpoint_candidates": [{
    "address": "0x401020", "function": "main", "breakpoint_kind": "itinerary_call", "semantic_fallback": True,
}]}
assert evaluate_result(route_result, malware_case)["invalid_breakpoint_count"] == 0
unresolved_result = {
    **malware_result,
    "instructions": [
        *malware_result["instructions"],
        {"address": "0x401030", "function": "main", "mnemonic": "CALL", "flow_type": "COMPUTED_CALL"},
    ],
    "breakpoint_candidates": [{
        "address": "0x401030", "function": "main", "breakpoint_kind": "unresolved_control_transfer", "semantic_fallback": True,
    }],
}
assert evaluate_result(unresolved_result, malware_case)["invalid_breakpoint_count"] == 0

leaked_parameter_result = {
    **malware_result,
    "findings": [{
        **malware_result["findings"][0], "function": "main",
        "parameter_evidence": [{"caller": "helper", "callee": "sink", "call_site": "0x401020"}],
    }],
}
leaked_parameter_report = evaluate_result(leaked_parameter_result, malware_case)
assert "parameter_evidence_attribution_leak" in leaked_parameter_report["failures"]
assert "parameter_evidence_depth_invalid" in leaked_parameter_report["failures"]

deep_parameter_result = {
    **malware_result,
    "findings": [{
        **malware_result["findings"][0], "function": "main",
        "parameter_evidence": [{"caller": "main", "callee": "sink", "call_site": "0x401020", "chain_depth": 4}],
    }],
}
deep_parameter_report = evaluate_result(deep_parameter_result, malware_case)
assert "parameter_evidence_depth_invalid" in deep_parameter_report["failures"]

bad_finding_depth = {
    **malware_result,
    "findings": [{**malware_result["findings"][0], "chain_depth": None}],
}
assert "finding_chain_depth_invalid" in evaluate_result(bad_finding_depth, malware_case)["failures"]

collision_result = {
    **malware_result,
    "pcode_analysis": {"shared_value_evidence": [], "identity_collisions": [{
        "function": "main", "origin_varnode": "register:0:8", "signatures": [
            {"kind": "high_name", "value": "first"}, {"kind": "high_name", "value": "second"},
        ],
    }]},
}
assert "varnode_identity_collision" in evaluate_result(collision_result, malware_case)["failures"]

stack_pointer_result = {
    **malware_result,
    "pcode_analysis": {"shared_value_evidence": [{
        "origin_varnode": "ast:main:99:register:32:8",
        "origin": {
            "origin_kind": "function_input", "identity_quality": "ssa_unique",
            "high_name": "UNNAMED", "register_name": "RSP",
        },
        "uses": [],
    }]},
}
assert "trivial_shared_origin_evidence" in evaluate_result(stack_pointer_result, malware_case)["failures"]

suite = evaluate_suite({"result.json": malware_result}, [{**malware_case, "result_file": "result.json"}])
assert suite["passed_count"] == 1 and suite["failed_count"] == 0 and not suite["missing_results"]
assert not suite["incomplete_results"]
assert suite["wave_closure"]["eligible"]

migrated_suite = evaluate_suite(
    {"result.json": {**malware_result, "capture_provenance": "trusted_full_v4_plus_session_capture"}},
    [{**malware_case, "result_file": "result.json"}],
)
assert not migrated_suite["wave_closure"]["eligible"]
assert migrated_suite["wave_closure"]["blockers"][0]["observed_capture_provenance"] == "trusted_full_v4_plus_session_capture"

# Capability profiles allow samples to be replaced without weakening the
# measured axis. Full identity and a clean source tree remain mandatory.
profile_sha = "b" * 64
profile_result = json.loads(json.dumps(malware_result))
profile_result["sample"]["sha256"] = profile_sha
profile_result["analysis_environment"] = {"runner": {"repository": {"git_dirty": False}}}
profile_case = {
    **malware_case,
    "result_file": "profile.json",
    "sha256": profile_sha,
    "closure_profiles": ["native_behavior"],
    "capabilities": ["behavior:dropper_chain"],
}
profile_spec = {
    "native_behavior": {
        "required_capabilities": {"behavior:dropper_chain": 1},
        "minimum_case_count": 1,
        "require_full_sample_sha256": True,
        "require_clean_repository": True,
    }
}
profile_suite = evaluate_suite(
    {"profile.json": profile_result}, [profile_case], closure_profiles=profile_spec,
    suite_id="native_behavior",
)
assert profile_suite["closure_profiles"]["native_behavior"]["eligible"]

prefix_case = {**profile_case, "sha256": profile_sha[:12]}
prefix_suite = evaluate_suite(
    {"profile.json": profile_result}, [prefix_case], closure_profiles=profile_spec,
)
assert not prefix_suite["closure_profiles"]["native_behavior"]["eligible"]
assert any(
    blocker.get("type") == "capability_coverage_missing"
    for blocker in prefix_suite["closure_profiles"]["native_behavior"]["blockers"]
)

dirty_result = json.loads(json.dumps(profile_result))
dirty_result["analysis_environment"]["runner"]["repository"]["git_dirty"] = True
dirty_suite = evaluate_suite(
    {"profile.json": dirty_result}, [profile_case], closure_profiles=profile_spec,
)
assert not dirty_suite["closure_profiles"]["native_behavior"]["eligible"]

suite_reports = {
    "native_behavior": profile_suite,
    "clean_go": {
        "suite_id": "clean_go", "closure_profiles": {"go_controls": {"eligible": True, "eligible_case_count": 6}},
    },
    "clean_msvc": {
        "suite_id": "clean_msvc", "closure_profiles": {"msvc_controls": {"eligible": False, "blockers": [{}]}},
    },
}
closure_plan = json.loads((ROOT / "benchmarks" / "closure-plan.json").read_text(encoding="utf-8"))
aggregate = evaluate_closure_plan(closure_plan, suite_reports)
assert aggregate["native_core_eligible"] is True
assert aggregate["wave_closure_eligible"] is False

stale_suite = evaluate_suite(
    {"result.json": {**malware_result, "schema_version": "fridascope.semantic_disasm.v11"}},
    [{**malware_case, "result_file": "result.json"}],
    required_result_schema="fridascope.semantic_disasm.v12",
)
assert stale_suite["case_count"] == 0
assert stale_suite["stale_results"][0]["observed_schema"] == "fridascope.semantic_disasm.v11"

incomplete = {**malware_result, "behavior_rollups": None}
incomplete_suite = evaluate_suite(
    {"result.json": incomplete}, [{**malware_case, "result_file": "result.json"}],
    required_result_schema="fridascope.semantic_disasm.v12",
)
assert incomplete_suite["case_count"] == 0
assert "wrong_type:behavior_rollups:list" in incomplete_suite["incomplete_results"][0]["reasons"]

# An empty projection cannot pass by merely claiming schema v12.
empty_projection = {"schema_version": "fridascope.semantic_disasm.v12"}
assert "missing_field:instructions" in validate_complete_result(empty_projection)
empty_list_projection = {
    **malware_result, "rule_assessability": [], "coverage_verdict": {},
}
empty_list_reasons = validate_complete_result(empty_list_projection)
assert "empty_rule_assessability" in empty_list_reasons
assert "empty_coverage_verdict" in empty_list_reasons

# Ground truth, assessability, and detection are independent.  A known-present
# behavior remains present even when static channels cannot assess it.
coverage_limited_result = {
    "sample": {"sha256": "dynamic"},
    "findings": [],
    "instructions": [],
    "pcode_analysis": {"shared_value_evidence": []},
    "rule_assessability": [{"rule_id": "process_injection", "status": "not_assessable"}],
}
coverage_limited_case = {
    "id": "dynamic-injection",
    "ground_truth": {"process_injection": "present"},
    "expected_assessability": {"process_injection": "not_assessable"},
    "allowed_behaviors": [],
    "thresholds": {
        "min_recall": 0.0, "min_assessable_recall": 1.0,
        "max_runtime_findings": 0, "max_duplicate_excess": 0,
        "max_false_assessable_misses": 0, "max_false_not_assessable": 0,
    },
}
coverage_report = evaluate_result(coverage_limited_result, coverage_limited_case)
assert coverage_report["ground_truth"]["process_injection"] == "present"
assert coverage_report["missing_behaviors"] == ["process_injection"]
assert coverage_report["observed_assessability"]["process_injection"] == "not_assessable"
assert coverage_report["not_assessable_rate"] == 1.0
assert coverage_report["false_assessable_misses"] == []
assert coverage_report["passed"]

# Partial coverage is measured independently.  It must not inherit the full
# assessability recall threshold unless the fixture explicitly opts in.
partial_result = {
    **coverage_limited_result,
    "rule_assessability": [{"rule_id": "process_injection", "status": "partially_assessable"}],
}
partial_case = {
    **coverage_limited_case,
    "expected_assessability": {"process_injection": "partially_assessable"},
}
partial_report = evaluate_result(partial_result, partial_case)
assert partial_report["assessable_recall"] == 1.0
assert partial_report["partial_recall"] == 0.0
assert partial_report["fully_assessable_expected_count"] == 0
assert partial_report["partially_assessable_expected_count"] == 1
assert partial_report["passed"]
strict_partial_report = evaluate_result(partial_result, {
    **partial_case,
    "thresholds": {**partial_case["thresholds"], "min_partial_recall": 1.0},
})
assert "partial_recall_below_threshold" in strict_partial_report["failures"]

silent_failure_result = {**coverage_limited_result, "rule_assessability": [{"rule_id": "process_injection", "status": "assessable"}]}
silent_report = evaluate_result(silent_failure_result, {
    **coverage_limited_case,
    "expected_assessability": {"process_injection": "assessable"},
})
assert "silent_false_assessable_miss" in silent_report["failures"]

wrong_partial_status = evaluate_result(partial_result, {
    **partial_case,
    "expected_assessability": {"process_injection": "assessable"},
})
assert "assessability_mismatch" in wrong_partial_status["failures"]

# The detection freeze is intentionally narrow and mechanical.
assert GOLDEN_FINDING_FIELDS == (
    "id", "rule_id", "severity", "confidence", "function", "addresses", "evidence_scope",
)
frozen_manifest = json.loads((ROOT / "benchmarks" / "golden" / "v12-finding-tuples.json").read_text(encoding="utf-8"))
assert frozen_manifest["frozen_fields"] == list(GOLDEN_FINDING_FIELDS)
assert set(frozen_manifest["samples"]) == {
    "malware-9-dropper", "malware-brbbot", "malware-great-rat",
    "malware-packed-brbbot-scope-control", "malware-dynamic-process-injection",
}
golden_rows = [dict(malware_result["findings"][0])]
metadata_only = {
    **malware_result,
    "findings": [{
        **malware_result["findings"][0], "finding_scope": "behavior_candidate",
        "anchor_function": "root", "chain_depth": 0,
    }],
}
assert compare_golden_findings(metadata_only, golden_rows)["matches"]
changed_detection = {
    **metadata_only,
    "findings": [{**metadata_only["findings"][0], "confidence": 99}],
}
assert not compare_golden_findings(changed_detection, golden_rows)["matches"]

# Full corpus v5 and complete semantic JSON hydrate to the same benchmark result.
example = json.loads((ROOT / "examples" / "sample_semantic_disasm.json").read_text(encoding="utf-8"))
example["capture_provenance"] = "native_v12_export"
example.setdefault("rule_pack", {"version": "test", "content_sha256": "a" * 64})
example.setdefault("sample_class", {
    "packing": {"status": "not_detected"},
    "code_visibility_class": "high", "api_visibility_class": "high",
})
example.setdefault("analysis_limitations", [])
example.setdefault("coverage_verdict", {"overall": "high"})
example.setdefault("finding_instances", example.get("findings") or [])
example.setdefault("behavior_rollups", [])
example.setdefault("rule_assessability", [{"rule_id": "dynamic_api_resolution", "status": "assessable"}])
example.setdefault("channel_visibility", {
    key: {"behavioral_coverage": "high", "parse_integrity": "reliable"} for key in (
        "code_visibility", "direct_api_calls", "direct_cfg", "plaintext_strings",
        "dynamic_api_resolution", "dynamic_api_invocations", "high_pcode",
    )
})
with tempfile.TemporaryDirectory() as temp_dir:
    temp_path = Path(temp_dir)
    json_path = temp_path / "result.json"
    zip_path = temp_path / "result.zip"
    json_path.write_text(json.dumps(example), encoding="utf-8")
    zip_path.write_bytes(build_ai_corpus_zip(example, "full"))
    from_json = load_result_artifact(json_path)
    from_zip = load_result_artifact(zip_path)
    assert validate_complete_result(from_json) == []
    assert validate_complete_result(from_zip) == []
    parity_case = {
        "id": "parity", "expected_behaviors": [], "allowed_behaviors": [],
        "thresholds": {"min_recall": 0.0, "min_precision": 0.0, "max_runtime_findings": 999, "max_duplicate_excess": 999},
    }
    json_report = evaluate_result(from_json, parity_case)
    zip_report = evaluate_result(from_zip, parity_case)
    assert json_report == zip_report

    compact_path = temp_path / "compact.zip"
    compact_path.write_bytes(build_ai_corpus_zip(example, "compact"))
    try:
        load_result_artifact(compact_path)
    except ValueError as exc:
        assert str(exc) == "benchmark_requires_full_corpus"
    else:
        raise AssertionError("compact corpus must not be accepted by the benchmark")

# The raw-to-golden gate must fail closed when its native inputs are absent;
# an empty directory can never be interpreted as a successful no-op run.
with tempfile.TemporaryDirectory() as temp_dir:
    raw_dir = Path(temp_dir)
    capture_cases = json.loads((ROOT / "benchmarks" / "raw_capture" / "cases.json").read_text(encoding="utf-8"))
    frozen = json.loads((ROOT / "benchmarks" / "golden" / "v12-finding-tuples.json").read_text(encoding="utf-8"))
    plan, missing = capture_plan(raw_dir, capture_cases, frozen)
    assert plan == []
    assert len(missing) == len(frozen["samples"])
    assert all(item["reason"] == "native_capture_input_missing" for item in missing)

print("ok")

#!/usr/bin/env python3
from __future__ import annotations

import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from backend.benchmark import evaluate_result, evaluate_suite


clean_result = {
    "sample": {"sha256": "clean"},
    "findings": [{
        "id": "dynamic_api_resolution:__crtMessageBoxW",
        "rule_id": "dynamic_api_resolution",
        "finding_scope": "runtime_context",
        "exclude_from_rollups": True,
        "evidence_calls": [],
    }],
    "pcode_analysis": {"shared_value_evidence": []},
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
    "sample": {"sha256": "sample"},
    "findings": [{
        "id": "uac_policy_tamper:main", "rule_id": "uac_policy_tamper",
        "finding_scope": "behavior_candidate", "evidence_calls": [{
            "address": "0x401020", "source": "instruction_call", "api": "RegSetValueExA",
        }],
    }],
    "pcode_analysis": {"shared_value_evidence": []},
    "instructions": [{"address": "0x401020", "function": "main", "mnemonic": "CALL", "flow_type": "CALL", "resolved_api": "RegSetValueExA"}],
}
malware_case = {
    "id": "malware", "expected_behaviors": ["security_policy_tamper"], "allowed_behaviors": [],
    "max_findings_per_behavior": 1,
    "thresholds": {"min_precision": 1.0, "min_recall": 1.0, "max_runtime_findings": 0, "max_duplicate_excess": 0},
}
assert evaluate_result(malware_result, malware_case)["passed"]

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
        "semantic_fallback": False,
    }],
}
assert "non_call_site_breakpoint_evidence" in evaluate_result(bad_candidate_result, malware_case)["failures"]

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

stale_suite = evaluate_suite(
    {"result.json": {**malware_result, "schema_version": "fridascope.semantic_disasm.v11"}},
    [{**malware_case, "result_file": "result.json"}],
    required_result_schema="fridascope.semantic_disasm.v12",
)
assert stale_suite["case_count"] == 0
assert stale_suite["stale_results"][0]["observed_schema"] == "fridascope.semantic_disasm.v11"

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

print("ok")

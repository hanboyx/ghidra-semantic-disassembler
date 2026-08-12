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

collision_result = {
    **malware_result,
    "pcode_analysis": {"shared_value_evidence": [], "identity_collisions": [{
        "function": "main", "origin_varnode": "register:0:8", "signatures": [
            {"kind": "high_name", "value": "first"}, {"kind": "high_name", "value": "second"},
        ],
    }]},
}
assert "varnode_identity_collision" in evaluate_result(collision_result, malware_case)["failures"]

suite = evaluate_suite({"result.json": malware_result}, [{**malware_case, "result_file": "result.json"}])
assert suite["passed_count"] == 1 and suite["failed_count"] == 0 and not suite["missing_results"]

print("ok")

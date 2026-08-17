#!/usr/bin/env python3
from __future__ import annotations

import sys
from pathlib import Path
import json


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "benchmarks"))

from pr_b_delta import APPROVED_TUPLE_CHANGES, _calibrated_findings, _observable_projection, _tuple


source = [{
    "id": "process_injection:interprocedural:FUN_00412c14",
    "rule_id": "process_injection", "severity": "high", "confidence": 86,
    "function": "FUN_00412c14", "addresses": ["0x2", "0x1"],
    "evidence_scope": "hybrid_partial_parameter",
    "confidence_model": {
        "parameter_or_return_link": True, "required_group_count": 4,
        "parameter_linked_group_count": 1,
    },
}]
after = _calibrated_findings(source)
assert source[0]["confidence"] == 86, "delta projection must not mutate its input capture"
assert after[0]["confidence"] == 80
assert _tuple(source[0])[5] == ("0x1", "0x2")
approved = APPROVED_TUPLE_CHANGES["malware-great-rat"][source[0]["id"]]
assert approved["before"] == 86 and approved["after"] == 80 and approved["reason"]

delta_doc = (ROOT / "benchmarks" / "golden" / "pr-b-delta.md").read_text(encoding="utf-8")
assert source[0]["id"] in delta_doc and "86" in delta_doc and "80" in delta_doc
baseline = json.loads((ROOT / "benchmarks" / "golden" / "pr-b-baseline.json").read_text(encoding="utf-8"))
delta = json.loads((ROOT / "benchmarks" / "golden" / "pr-b-delta.json").read_text(encoding="utf-8"))
assert baseline["schema_version"] == "fridascope.pr_b_baseline.v1"
assert delta["unapproved_finding_tuple_changes"] == []
assert all(row["delta"]["unexpected_new_fp_behaviors"] == [] for row in delta["cases"])
assert all(row["capture_provenance"] == "trusted_full_v4_plus_session_capture" for row in delta["cases"])
assert all(row["high_pcode"]["after_status"] == "not_observed_requires_native_export" for row in delta["cases"])

projected = _observable_projection([
    {"kind": "url", "value": "http://%02x.example.com", "role": "ioc", "confidence": 90, "source_address": "0x1"},
    {"kind": "domain", "value": "02x.example.com", "role": "ioc", "confidence": 80, "source_address": "0x1"},
])
assert [(row["kind"], row["role"]) for row in projected] == [
    ("url_template", "template"), ("dga_template_candidate", "template"),
]

service_projection = _observable_projection([
    {"kind": "domain", "value": "facebook.com", "role": "ioc", "confidence": 80, "source_address": "0x2"},
    {"kind": "url", "value": "http://www.google.com/webhp", "role": "ioc", "confidence": 90, "source_address": "0x3"},
    {"kind": "domain", "value": "www.google.com", "role": "ioc", "confidence": 80, "source_address": "0x3"},
])
assert service_projection[0]["role"] == "ioc" and service_projection[0]["dual_use_service"] is True
assert [row["role"] for row in service_projection[1:]] == ["connectivity_probe", "connectivity_probe"]

print("ok")

#!/usr/bin/env python3
from pathlib import Path
import hashlib
import json
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))
from semantic_enricher import (
    enrich, normalize_cfg_edge_roles, SCHEMA_VERSION, GUIDANCE, RULE_PACK, RULES,
    rule_matches, _bounded_parameter_links, calibrate_link_coverage_confidence,
    FunctionTargetIndex, resolve_internal_call_target,
)
from api_knowledge_base import BEHAVIOR_HINTS, API_KB, get_api_knowledge
from rule_loader import rule_apis
from schemas import FridaScopeSessionV2, SemanticDisasmResult

raw = json.loads((ROOT / "examples" / "sample_raw_ghidra.json").read_text())
out = enrich(raw)
SemanticDisasmResult.model_validate(out)

edge_fixture = [
    {"from": "a", "to": "b", "type": "CONDITIONAL_JUMP"},
    {"from": "a", "to": "c", "type": "FALL_THROUGH"},
    {"from": "b", "to": "d", "type": "UNCONDITIONAL_JUMP"},
]
assert [edge["branch_role"] for edge in normalize_cfg_edge_roles(edge_fixture)] == [
    "taken", "not_taken", "normal",
]

# The indexed resolver must retain exact/decorated/address semantics while
# rejecting non-control-transfer instructions. This negative case prevents a
# future speed-up from reintroducing the Jcc-as-call proxy bug.
resolver_raw = {"functions": [
    {"name": "caller", "entry": "0x401000", "end": "0x4010ff"},
    {"name": "callee", "entry": "0x402000", "end": "0x4020ff"},
]}
resolver = FunctionTargetIndex(resolver_raw)
assert resolve_internal_call_target(
    resolver_raw, {"mnemonic": "CALL", "resolved_target": "module!callee"}, resolver,
) == "callee"
assert resolve_internal_call_target(
    resolver_raw, {"mnemonic": "CALL", "operands": "0x402040"}, resolver,
) == "callee"
assert resolve_internal_call_target(
    resolver_raw, {"mnemonic": "JNZ", "operands": "0x402040"}, resolver,
) is None

# Complexity regression: repeated unresolved indirect forms may scan the
# function-name list once per unique text, never once per call site. Exact
# symbols remain indexed lookups. This is deterministic and avoids a flaky
# wall-clock assertion while guarding the former O(calls * functions) path.
scale_raw = {"functions": [
    {"name": "fn_%05d" % index, "entry": "0x%x" % (0x500000 + index * 0x20), "size": 0x10}
    for index in range(5000)
]}
scale_resolver = FunctionTargetIndex(scale_raw)
for _ in range(1000):
    assert scale_resolver.resolve_call_instruction({
        "mnemonic": "CALL", "resolved_target": "fn_04999",
    }) == "fn_04999"
for _ in range(1000):
    assert scale_resolver.resolve_call_instruction({
        "mnemonic": "CALL", "operands": "[RAX]",
    }) is None
scale_metrics = scale_resolver.metrics()
assert scale_metrics["instruction_resolution_attempt_count"] == 2000
assert scale_metrics["exact_symbol_hit_count"] == 1000
assert scale_metrics["decorated_fallback_scan_count"] == 1
assert scale_metrics["decorated_fallback_cache_hit_count"] == 999
assert scale_metrics["unresolved_instruction_count"] == 1000

# ── Schema version ────────────────────────────────────────────────────────────
# README and docs/FRIDASCOPE_INTEGRATION.md both claimed v3 while the code
# emitted v7. docs/SCHEMA.md is now the only prose copy, pinned to the constant.
assert out["schema_version"] == SCHEMA_VERSION, "emitted schema_version must be the constant"
schema_doc = (ROOT / "docs" / "SCHEMA.md").read_text(encoding="utf-8")
assert SCHEMA_VERSION in schema_doc, \
    "docs/SCHEMA.md must document the current %s" % SCHEMA_VERSION
example = json.loads((ROOT / "examples" / "sample_semantic_disasm.json").read_text(encoding="utf-8"))
assert example["schema_version"] == SCHEMA_VERSION, \
    "examples/sample_semantic_disasm.json is still %s" % example["schema_version"]
for stale in (ROOT / "README.md", ROOT / "docs" / "FRIDASCOPE_INTEGRATION.md"):
    text = stale.read_text(encoding="utf-8")
    for hit in re.findall(r"fridascope\.semantic_disasm\.v\d+", text):
        assert hit == SCHEMA_VERSION, \
            "%s names %s but the code emits %s" % (stale.name, hit, SCHEMA_VERSION)

assert out["findings"], "expected at least one finding"
assert out["findings"][0]["behavior"] == "Dynamic API Resolution"
assert out["engine"]["rule_pack_version"] == RULE_PACK["version"]
assert out["engine"]["rule_pack_content_sha256"] == RULE_PACK["content_sha256"]
assert all(item.get("evidence_scope") for item in out["findings"])
assert out["raw_stats"]["api_count"] == len(out["api_index"])
resolution_metrics = out["performance_metrics"]["call_transition_resolution"]
assert resolution_metrics["strategy"] == "indexed_exact_address_memoized_fallback"
assert resolution_metrics["function_count"] == out["raw_stats"]["function_count"]
assert resolution_metrics["instruction_resolution_attempt_count"] >= len(out["call_transitions"])

explicit_profile_rules = {
    rule["id"]: rule["evidence_profiles"] for rule in RULES
    if rule["id"] in {
        "dynamic_api_resolution", "process_injection", "registry_persistence",
        "debug_privilege", "uac_policy_tamper", "process_discovery",
        "veh_exception_evasion",
    }
}
assert len(explicit_profile_rules) == 7
assert "plaintext_strings" in explicit_profile_rules["uac_policy_tamper"][0]["requires_all"]
assert "plaintext_strings" not in explicit_profile_rules["process_discovery"][0]["requires_all"]
assert "instruction_semantics" in explicit_profile_rules["veh_exception_evasion"][0]["requires_all"]
assert any(
    "dynamic_api_invocations" in profile["requires_all"]
    for profile in explicit_profile_rules["process_injection"]
)

# Sparse/packed exports must still guide the analyst without fabricating a
# malware behavior. Structural route, breakpoints and raw IOC visibility are
# independent from semantic rule matches.
no_signal_raw = json.loads(json.dumps(raw))
no_signal_raw["imports"] = []
no_signal_raw["strings"] = [{
    "address": "0x00402000", "value": "https://fallback.example/path",
    "function": "sub_401000", "xrefs": [],
}]
for function in no_signal_raw["functions"]:
    function["imports"] = []
    function["strings"] = []
    function["callees"] = []
    function["decompiled"] = "void %s(void) { return; }" % function.get("name", "function")
    function["high_pcode"] = []
    function["high_pcode_complete"] = False
no_signal_raw["instructions"] = [
    {
        "address": "0x00401000", "mnemonic": "MOV", "operands": "eax, eax",
        "text": "MOV eax,eax", "flow_type": "FALL_THROUGH", "function": "sub_401000",
        "semantic_tags": [], "raw_pcode": [],
    },
    {
        "address": "0x00401002", "mnemonic": "RET", "operands": "",
        "text": "RET", "flow_type": "TERMINATOR", "function": "sub_401000",
        "semantic_tags": [], "raw_pcode": [],
    },
]
no_signal = enrich(no_signal_raw)
assert no_signal["findings"] == [], "structural fallback must not fabricate a behavior finding"
assert no_signal["analyst_workflow"]["mode"] == "structural_fallback"
assert no_signal["analyst_workflow"]["top_function"] == "sub_401000"
assert no_signal["behavior_chains"] and no_signal["behavior_chains"][0]["chain_kind"] == "structural_investigation"
assert no_signal["behavior_chains"][0]["confirmed_behavior"] is False
assert no_signal["breakpoint_candidates"] and no_signal["breakpoint_candidates"][0]["breakpoint_kind"] == "entry_point"
assert all(item["semantic_fallback"] for item in no_signal["breakpoint_candidates"])
assert no_signal["raw_stats"]["api_count"] == 0
assert no_signal["raw_stats"]["structural_investigation_chain_count"] == 1
assert no_signal["raw_stats"]["structural_breakpoint_candidate_count"] >= 1
assert no_signal["raw_stats"]["ioc_count"] >= 1
assert any(item["value"] == "https://fallback.example/path" for item in no_signal["ioc_function_map"])

# -- Static P-code pipeline ---------------------------------------------------
pipeline = out["pipeline"]
assert pipeline["mode"] == "static_only"
assert pipeline["input_schema_version"] == "ghidra.raw_semantic_export.v4"
assert pipeline["expected_input_schema_version"] == "ghidra.raw_semantic_export.v4"
assert pipeline["capabilities"]["raw_pcode"] is True
assert pipeline["capabilities"]["high_pcode"] is True
assert pipeline["capabilities"]["intraprocedural_origin_tracing"] is True
assert pipeline["capabilities"]["interprocedural_data_flow"] is False
assert pipeline["capabilities"]["dynamic_evidence"] is False
assert not any(stage["status"] == "failed" for stage in pipeline["stages"])

pcode = out["pcode_analysis"]
assert pcode["stats"]["raw_op_count"] == 2
assert pcode["stats"]["high_op_count"] == 3
assert all("high_pcode" not in function for function in out["functions"]), \
    "main semantic JSON must keep normalized facts, not raw High P-code arrays"
load_library = next(call for call in pcode["api_calls"] if call["api"].endswith("LoadLibraryA"))
assert load_library["address"] == "0x00401010"
assert load_library["arguments"], "expected High P-code call arguments"
assert load_library["arguments"][0]["definition_trace"] == ["0x00401008:0"]
assert any(origin.get("origin_kind") == "string" and origin.get("string") == "kernel32.dll"
           for origin in load_library["arguments"][0]["origins"]), \
    "expected COPY-traced kernel32.dll origin for LoadLibraryA argument 0"
get_proc = next(call for call in pcode["api_calls"] if call["api"].endswith("GetProcAddress"))
assert any(origin.get("origin_kind") == "call_result" and origin.get("producer_api") == "LoadLibraryA"
           for origin in get_proc["arguments"][0]["origins"]), \
    "expected LoadLibraryA return value to reach GetProcAddress argument 0"

evidence = out["evidence_graph"]
assert any(node["kind"] == "api_call" and node["provenance"]["source"] == "ghidra_high_pcode"
           for node in evidence["nodes"])
assert any(edge["kind"] == "passed_as_argument" and edge["argument_index"] == 0
           for edge in evidence["edges"])
assert any(node["kind"] == "value_origin" and node.get("producer_api") == "LoadLibraryA"
           for node in evidence["nodes"])
assert out["call_transitions"] == [], "base fixture has no internal CALL edge"

# Older raw exports remain consumable, but capability loss must be explicit.
legacy_raw = json.loads(json.dumps(raw))
legacy_raw["schema_version"] = "ghidra.raw_semantic_export.v2"
for function in legacy_raw["functions"]:
    function.pop("high_pcode", None)
    function.pop("high_pcode_complete", None)
for instruction in legacy_raw["instructions"]:
    instruction.pop("raw_pcode", None)
legacy = enrich(legacy_raw)
assert legacy["pipeline"]["stages"][0]["status"] == "degraded"
assert legacy["pipeline"]["capabilities"]["high_pcode"] is False
assert legacy["pcode_analysis"]["api_calls"] == []

# v3 remains structurally readable, but its storage-only varnode IDs cannot
# support v4 shared-value or parameter-origin proof.
legacy_v3_raw = json.loads(json.dumps(raw))
legacy_v3_raw["schema_version"] = "ghidra.raw_semantic_export.v3"
legacy_v3 = enrich(legacy_v3_raw)
assert legacy_v3["pipeline"]["stages"][0]["status"] == "degraded"
assert legacy_v3["pipeline"]["capabilities"]["bounded_interprocedural_parameter_flow"] is False
assert legacy_v3["pcode_analysis"]["shared_value_evidence"] == []
assert any("Legacy raw input lacks the v4" in item for item in legacy_v3["pcode_analysis"]["limitations"])

# A malformed optional P-code payload must not suppress the established rules.
malformed_raw = json.loads(json.dumps(raw))
malformed_raw["functions"][0]["high_pcode"] = ["not-an-operation"]
malformed = enrich(malformed_raw)
assert malformed["findings"], "pipeline failure must not suppress semantic-rule output"
assert next(stage for stage in malformed["pipeline"]["stages"]
            if stage["id"] == "pcode_normalization")["status"] == "failed"

# Internal CALL navigation carries an evidence-bounded purpose and return site.
transition_raw = json.loads(json.dumps(raw))
transition_raw["functions"][0]["callees"].append("sub_401100")
transition_raw["functions"].append({
    "name": "sub_401100", "entry": "0x00401100", "end": "0x00401140", "size": 64,
    "callers": ["sub_401000"], "callees": ["ADVAPI32.dll!CryptDecrypt"],
    "imports": ["ADVAPI32.dll!CryptDecrypt"], "strings": [], "parameters": [],
    "decompiled": "void sub_401100(void) { CryptDecrypt(...); }",
    "decompile_completed": True, "high_pcode_complete": False, "high_pcode": [],
})
transition_raw["instructions"].extend([
    {
        "address": "0x00401040", "mnemonic": "CALL", "operands": "sub_401100",
        "text": "CALL sub_401100", "flow_type": "CALL", "function": "sub_401000",
        "resolved_target": "sub_401100", "semantic_tags": [], "raw_pcode": [],
    },
    {
        "address": "0x00401045", "mnemonic": "MOV", "operands": "eax, 1",
        "text": "MOV eax, 1", "flow_type": "FALL_THROUGH", "function": "sub_401000",
        "semantic_tags": [], "raw_pcode": [],
    },
    {
        "address": "0x00401110", "mnemonic": "CALL", "operands": "CryptDecrypt",
        "text": "CALL CryptDecrypt", "flow_type": "CALL", "function": "sub_401100",
        "resolved_target": "ADVAPI32.dll!CryptDecrypt", "semantic_tags": [], "raw_pcode": [],
    },
])
transition_out = enrich(transition_raw)
transition = next(item for item in transition_out["call_transitions"]
                  if item["call_site"] == "0x00401040")
assert transition["caller"] == "sub_401000" and transition["callee"] == "sub_401100"
assert transition["return_to"] == "0x00401045"
assert "Crypt" in transition["purpose"] or "Decryption" in transition["purpose"]
assert transition["purpose_basis"] in ("callee_finding", "callee_api_evidence")
transition_ins = next(item for item in transition_out["instructions"]
                      if item["address"] == "0x00401040")
assert transition_ins["call_transition"]["callee"] == "sub_401100"
assert transition_out["function_details"]["sub_401000"]["outgoing_transitions"]

graph = out["interprocedural_graph"]
assert graph["nodes"], "expected interprocedural_graph nodes"
assert graph["edges"], "expected interprocedural_graph edges"
assert graph["analysis_itinerary"]["schema"] == "analysis_itinerary.v1"
assert out["analysis_itinerary"] == graph["analysis_itinerary"]
assert any(n["kind"] == "function" for n in graph["nodes"]), "expected at least one function node"
assert any(n["kind"] == "api" for n in graph["nodes"]), "expected at least one api node"
assert any(e["kind"] == "call_api" and e["addresses"] for e in graph["edges"]), \
    "expected at least one call_api edge with a call-site address"

# ── Entry route ───────────────────────────────────────────────────────────────
# Replaces the pre-v8 "entry_node" / "exit_api_count" assertions, which targeted
# the graph shape that the analyst-path rewrite removed. Same intent, new shape.
path = graph["analyst_path"]
stats = graph["stats"]
assert path["entry_address"], "expected analyst_path to resolve an entry address"
assert path["entry_function"], "expected analyst_path to resolve an entry function"
assert "analyst_path_node_count" in stats, "expected analyst_path node count in graph stats"
assert path["purpose"] and len(path["methodology"]) == 4
assert path["reviewable_node_ids"], "analyst review coverage must identify function nodes"
assert path["main_candidate_status"] in {"proposed", "unresolved"}
assert isinstance(path["priority_queue"], list) and isinstance(path["unresolved_calls"], list)
assert stats["analyst_reviewable_function_count"] == len(path["reviewable_node_ids"])
assert not path["unresolved_calls"], "resolved import API calls must not be reported as unresolved"
entry_node = next(n for n in graph["nodes"] if n["id"] == path["entry_function"])
for field in ("analysis_phase", "analysis_questions", "evidence_summary", "confidence", "incoming_call_sites"):
    assert field in entry_node, "Analyst Path function node missing %s" % field

# Structural itinerary: generic FUN_ names must still produce Entry -> Main ->
# ordered behavior steps, while MSVC report-gsfailure code stays out of the route.
itinerary_raw = json.loads(json.dumps(raw))
itinerary_raw["sample"]["entry_point"] = "0x00401000"
itinerary_raw["sample"]["entry_function"] = "entry"
itinerary_raw["functions"] = [
    {"name": "entry", "entry": "0x00401000", "end": "0x00401080", "size": 128,
     "callers": [], "callees": ["FUN_00402000", "FUN_00409000"], "imports": [], "strings": []},
    {"name": "FUN_00402000", "entry": "0x00402000", "end": "0x00402100", "size": 256,
     "callers": ["entry"], "callees": ["FUN_00403000", "FUN_00404000", "GetDC"],
     "imports": ["GetDC"], "strings": []},
    {"name": "FUN_00403000", "entry": "0x00403000", "end": "0x00403100", "size": 256,
     "callers": ["FUN_00402000"], "callees": ["FUN_00403100", "FUN_00403200", "RegSetValueExA", "CopyFileA"],
     "imports": ["RegSetValueExA", "CopyFileA"],
     "strings": ["Software\\Microsoft\\Windows\\CurrentVersion\\Run"]},
    {"name": "FUN_00403100", "entry": "0x00403100", "end": "0x00403180", "size": 128,
     "callers": ["FUN_00403000"], "callees": [], "imports": [], "strings": ["persistence path helper"]},
    {"name": "FUN_00403200", "entry": "0x00403200", "end": "0x00403280", "size": 128,
     "callers": ["FUN_00403000"], "callees": [], "imports": [], "strings": ["registry data helper"]},
    {"name": "FUN_00404000", "entry": "0x00404000", "end": "0x00404100", "size": 256,
     "callers": ["FUN_00402000"], "callees": ["FindResourceA", "LoadResource", "WriteFile"],
     "imports": ["FindResourceA", "LoadResource", "WriteFile"], "strings": ["CONFIG"]},
    {"name": "FUN_00409000", "entry": "0x00409000", "end": "0x00409100", "size": 256,
     "callers": ["entry", "FUN_A", "FUN_B", "FUN_C"],
     "callees": ["RtlCaptureContext", "RtlLookupFunctionEntry", "RtlVirtualUnwind",
                 "UnhandledExceptionFilter", "GetCurrentProcess", "TerminateProcess", "IsDebuggerPresent"],
     "imports": ["RtlCaptureContext", "RtlLookupFunctionEntry", "RtlVirtualUnwind",
                 "UnhandledExceptionFilter", "GetCurrentProcess", "TerminateProcess", "IsDebuggerPresent"],
     "strings": []},
]
itinerary_raw["instructions"] = [
    {"address": "0x00401010", "mnemonic": "CALL", "operands": "FUN_00409000", "function": "entry", "resolved_target": "FUN_00409000"},
    {"address": "0x00401040", "mnemonic": "CALL", "operands": "FUN_00402000", "function": "entry", "resolved_target": "FUN_00402000"},
    {"address": "0x00402020", "mnemonic": "CALL", "operands": "FUN_00403000", "function": "FUN_00402000", "resolved_target": "FUN_00403000"},
    {"address": "0x00402040", "mnemonic": "CALL", "operands": "FUN_00404000", "function": "FUN_00402000", "resolved_target": "FUN_00404000"},
    {"address": "0x00403040", "mnemonic": "CALL", "operands": "FUN_00403100", "function": "FUN_00403000", "resolved_target": "FUN_00403100"},
    {"address": "0x00403060", "mnemonic": "CALL", "operands": "FUN_00403200", "function": "FUN_00403000", "resolved_target": "FUN_00403200"},
]
itinerary_raw["strings"] = []
itinerary_raw["basic_blocks"] = {}
itinerary_out = enrich(itinerary_raw)
itinerary = itinerary_out["analysis_itinerary"]
assert itinerary["status"] == "ready"
assert itinerary["main_candidate"]["function"] == "FUN_00402000"
assert [step["function"] for step in itinerary["steps"]] == [
    "entry", "FUN_00402000", "FUN_00403000", "FUN_00404000",
]
assert [step["call_site"] for step in itinerary["steps"][2:]] == ["0x00402020", "0x00402040"]
topology = itinerary["call_topology"]
assert topology["schema"] == "analysis_call_topology.v1"
topology_pairs = {(edge["from"], edge["to"]) for edge in topology["edges"]}
assert ("FUN_00402000", "FUN_00403000") in topology_pairs
assert ("FUN_00402000", "FUN_00404000") in topology_pairs
assert ("FUN_00403000", "FUN_00403100") in topology_pairs
assert ("FUN_00403000", "FUN_00403200") in topology_pairs
assert ("FUN_00403000", "FUN_00404000") not in topology_pairs, \
    "ordered sibling steps must not be exported as a fake caller-to-callee edge"
assert next(edge for edge in topology["edges"] if edge["to"] == "FUN_00403100")["call_sites"] == ["0x00403040"]
assert any(item["function"] == "FUN_00409000" for item in itinerary["filtered_helpers"])
assert not any(finding.get("function") == "FUN_00409000" for finding in itinerary_out["findings"])
assert not any(finding.get("rule_id") == "screenshot_capture" for finding in itinerary_out["findings"]), \
    "GetDC alone must not promote the Main/orchestrator as screenshot behavior"

# The entry route must come from the exporter's sample.entry_point, not from
# guessing at function names. Dropping the exporter's entry-point block silently
# degrades the whole Entry -> CRT startup -> main route to a heuristic.
assert path["entry_address"] == raw["sample"]["entry_point"], \
    "analyst_path entry must come from sample.entry_point"

blind = json.loads((ROOT / "examples" / "sample_raw_ghidra.json").read_text())
blind["sample"].pop("entry_point", None)
blind["sample"].pop("entry_function", None)
assert enrich(blind)["interprocedural_graph"]["analyst_path"]["entry_address"] is None, \
    "sanity check: without sample.entry_point this fixture has no other way to resolve the entry"

# ── Tool independence ─────────────────────────────────────────────────────────
# This service must not name another project's files. It used to emit 14 literal
# *_watch.js names, 9 of which existed nowhere, so its own UI told analysts to
# run scripts that did not exist.
def walk(node):
    if isinstance(node, dict):
        for k, v in node.items():
            yield k, v
            yield from walk(v)
    elif isinstance(node, list):
        for v in node:
            yield from walk(v)

emitted = set()
for key, value in walk(out):
    if key == "behavior_hints":
        assert isinstance(value, list), "behavior_hints must be a list"
        emitted.update(value)
    if key in ("frida_watchers", "watchers", "run_watchers"):
        raise AssertionError("output still carries the old key %r" % key)

unknown = emitted - set(BEHAVIOR_HINTS)
assert not unknown, "behavior_hints outside the documented vocabulary: %s" % sorted(unknown)

# The fixture only trips one of the 14 rules, so checking emitted output alone
# leaves 13 rule tables unvalidated. Check both source tables directly instead.
for rule_id, rule in GUIDANCE.items():
    bad = set(rule.get("behavior_hints", [])) - set(BEHAVIOR_HINTS)
    assert not bad, "GUIDANCE[%r] has unknown behavior_hints %s" % (rule_id, sorted(bad))
for api, entry in API_KB.items():
    bad = set((entry or {}).get("behavior_hints", [])) - set(BEHAVIOR_HINTS)
    assert not bad, "API_KB[%r] has unknown behavior_hints %s" % (api, sorted(bad))
missing_rule_knowledge = sorted(api for api in rule_apis(RULES) if get_api_knowledge(api) is None)
assert not missing_rule_knowledge, "rule APIs missing canonical KB knowledge: %s" % missing_rule_knowledge
assert RULE_PACK["version"] and len(RULE_PACK["content_sha256"]) == 64
rule_fixtures = json.loads((ROOT / "backend" / "rules" / "fixtures.json").read_text(encoding="utf-8"))
assert rule_fixtures["rule_pack_version"] == RULE_PACK["version"]
fixture_by_rule = {item["rule_id"]: item for item in rule_fixtures["fixtures"]}
assert set(fixture_by_rule) == {rule["id"] for rule in RULES}, "every declarative rule needs exactly one fixture"
for rule in RULES:
    fixture = fixture_by_rule[rule["id"]]
    if rule.get("kind") == "composite":
        assert len(set(fixture.get("contributor_rule_ids") or [])) >= int(rule.get("min_contributors") or 3)
        continue
    apis = set(fixture.get("apis") or [])
    direct_count = int(fixture.get("direct_call_count") or len(apis))
    calls = [{"api": api, "address": "0x%x" % (0x700000 + index * 0x10)} for index, api in enumerate(sorted(apis))]
    while len(calls) < direct_count:
        calls.append({"api": sorted(apis)[0], "address": "0x%x" % (0x700000 + len(calls) * 0x10)})
    matched, _, _ = rule_matches(rule, {
        "apis": apis, "strings": set(fixture.get("strings") or []),
        "instruction_hints": set(fixture.get("hints") or []),
        "api_calls": calls, "api_evidence": {api: [call["address"] for call in calls if call["api"] == api] for api in apis},
    })
    assert matched, "rule fixture does not match %s" % rule["id"]

# Every documented category should be reachable from at least one rule or API,
# so the vocabulary cannot quietly accumulate dead entries.
declared = set()
for rule in GUIDANCE.values():
    declared.update(rule.get("behavior_hints", []))
for entry in API_KB.values():
    declared.update((entry or {}).get("behavior_hints", []))
assert not (set(BEHAVIOR_HINTS) - declared), \
    "BEHAVIOR_HINTS entries used nowhere: %s" % sorted(set(BEHAVIOR_HINTS) - declared)

# A watcher filename inside a string literal is what actually reaches output or
# the UI; prose explaining why they were removed is fine, so only literals count.
# In markdown any mention counts, since docs have no other way to emit one.
LITERAL = re.compile(r"""["'][^"'\n]*_watch\.js[^"'\n]*["']""")
for path in ROOT.rglob("*"):
    if not path.is_file() or ".git" in path.parts or "__pycache__" in path.parts:
        continue
    if path.resolve() == Path(__file__).resolve():
        continue  # this guard necessarily spells out the pattern it forbids
    try:
        body = path.read_text(encoding="utf-8")
    except (UnicodeDecodeError, OSError):
        continue
    hit = LITERAL.search(body) or (path.suffix == ".md" and "_watch.js" in body)
    assert not hit, "%s names a consumer's watcher file" % path.name

# ── Exporter contract ─────────────────────────────────────────────────────────
# ExportSemanticDisasm.py only runs inside Ghidra, so guard its side of the
# contract statically: the enricher above is useless if this stops being emitted.
exporter = (ROOT / "ghidra_scripts" / "ExportSemanticDisasm.py").read_text(encoding="utf-8")
for field in ("entry_point", "entry_function"):
    assert re.search(r'm\["%s"\]\s*=' % field, exporter), \
        "ExportSemanticDisasm.py must emit sample.%s" % field
for field in ("raw_pcode", "high_pcode", "high_pcode_complete", "decompile_completed"):
    assert '"%s"' % field in exporter, \
        "ExportSemanticDisasm.py must emit %s" % field
assert 'RAW_SCHEMA_VERSION = "ghidra.raw_semantic_export.v4"' in exporter
assert "getHighFunction" in exporter, "targeted deep analysis must recover selected HighFunction trees"
assert ".getPcode()" not in exporter, "standard export must not build Raw P-code for every instruction"
assert "select_deep_analysis_candidates" in exporter and "export_targeted_high_pcode" in exporter
assert "core checkpoint written" in exporter and "write_json_atomic" in exporter
assert '"signature": safe(f.getSignature())' in exporter
assert 'edge["branch_role"] = "taken"' in exporter
assert 'edge["branch_role"] = "not_taken"' in exporter
assert 'edge["branch_role"] = "normal"' in exporter
for token in (
    '"export_mode": "standard"', '"raw_pcode_enabled": False', '"high_pcode_enabled": True',
    "function_instruction_preflight", "body_size_exceeds_standard_limit",
    "instruction_count_exceeds_standard_limit", '"export_budget"', "decompiler.flushCache()",
    "global_decompile_time_budget_exhausted", '"decompile_wall_seconds": 300',
):
    assert token in exporter, "memory-safe exporter contract missing %r" % token

# Frontend contract: the final renderer must keep CFG fallback and contextual CALL navigation.
frontend = (ROOT / "frontend" / "index.html").read_text(encoding="utf-8")
for token in (
    "layoutIdaGraph", "idaGraphPath", "ida-graph-shell", "getFunctionGraph(fn)",
    "openCallTransitionByElement", "renderCallTransitionCard", "graphReturnToCaller",
    "Why control enters this function", "static evidence, not confirmed runtime intent",
    "exportAICorpus", "/exports/ai-corpus", "AI Corpus — Compact", "AI Corpus — Full Static",
    "idaEdgeRole", "branch_role", "leg-taken", "leg-not-taken", "leg-normal",
    "bindIdaGraphHover", "adjacent-highlight", "edge-endpoint-highlight",
    "Analyst Path — static methodology map", "analystReviewState", "toggleAnalystReviewed",
    "priority_queue", "reviewable_node_ids", "Selecting or opening a function never adds or removes graph nodes",
    "Ordered Static Analysis Itinerary", "analysisItineraryForGraph", "deriveAnalysisItinerary",
    "itinerary-repeat", "Filtered support helpers", "Analysis call topology",
    "deriveAnalysisCallTopology", "actual CALL/JMP edges",
    "One standard pipeline", "Deep semantic coverage", "export_mode",
    "structural_fallback", "Structural verification", "not confirmed behavior",
    "st.api_count ?? (data.api_index||[]).length", "structural anchor",
):
    assert token in frontend, "frontend IDA graph/navigation contract missing %r" % token
assert frontend.rfind("function renderGraphView(el)") > frontend.find("function callTransitionForInstruction"), \
    "IDA renderer must be the final renderGraphView override"
assert frontend.count("function renderAnalystPathPanel(graph)") == 1
assert frontend.count("function renderAnalystPathPanelLegacy(graph)") == 1
assert exporter.count("def build_interprocedural_graph(") == 0  # exporter is the Ghidra script
enricher_source = (ROOT / "backend" / "semantic_enricher.py").read_text(encoding="utf-8")
assert enricher_source.count("def build_interprocedural_graph(") == 1
assert enricher_source.count("def build_interprocedural_graph_legacy_v8(") == 1
runner_source = (ROOT / "runner" / "run_ghidra_export.py").read_text(encoding="utf-8")
app_source = (ROOT / "backend" / "app.py").read_text(encoding="utf-8")
assert '"--export-profile"' not in runner_source and 'GHIDRA_ANALYSIS_TIMEOUT", "1800"' in runner_source
assert "start_new_session" in runner_source and "os.killpg" in runner_source
assert "SEMANTIC_ENRICHMENT_TIMEOUT" in runner_source
assert "mark_checkpoint_degraded" in runner_source and "success_degraded" in runner_source
assert "parse_pe_metadata" in runner_source and '"--pe-metadata"' in runner_source
for field in ("pe_metadata", "resources", "tls_callbacks", "overlay"):
    assert field in out, "enriched schema must expose %s" % field
assert "ghidra_heap_exhausted" in app_source and '"export_mode": "standard"' in app_source
assert "DEFAULT_EXPORT_PROFILE" not in app_source

print("ok")

# -- Evidence provenance and malware-family regression fixtures -------------
def regression_raw(functions, strings=None, instructions=None):
    return {
        "schema_version": "ghidra.raw_semantic_export.v4",
        "sample": {"filename": "regression.exe", "entry_point": functions[0]["entry"]},
        "functions": functions, "strings": strings or [], "instructions": instructions or [],
        "imports": [], "exports": [], "sections": [{"name": ".text", "class": "code"}],
        "xrefs": [], "basic_blocks": {}, "export_mode": "standard",
    }


def fn(name, entry, imports=None, callees=None, decompiled=""):
    return {
        "name": name, "entry": entry, "end": entry, "size": 1, "section": ".text", "section_class": "code",
        "callers": [], "callees": callees or [], "imports": imports or [], "strings": [], "parameters": [],
        "decompiled": decompiled, "decompile_completed": True, "high_pcode": [], "high_pcode_complete": False,
    }


observable_result = enrich(regression_raw(
    [fn("main", "0x400000"), fn("worker", "0x401000")],
    strings=[
        {"address": "0x500000", "value": "brbconfig.tmp", "xrefs": [{"from": "0x400010", "function": "main", "type": "DATA"}]},
        {"address": "0x500100", "value": "evil.com", "xrefs": [{"from": "0x400020", "function": "main", "type": "DATA"}]},
        {"address": "0x500110", "value": "evil.com", "xrefs": [{"from": "0x401020", "function": "worker", "type": "DATA"}]},
        {"address": "0x500200", "value": "HKCU\\Software\\Acme\\Run", "xrefs": [{"from": "0x400030", "function": "main", "type": "DATA"}]},
        {"address": "0x500300", "value": "C:\\Temp\\payload.exe", "xrefs": [{"from": "0x400040", "function": "main", "type": "DATA"}]},
        {"address": "0x500400", "value": "Mozilla/5.0 TestAgent", "xrefs": [{"from": "0x400050", "function": "main", "type": "DATA"}]},
        {"address": "0x500500", "value": "cmd.exe /c C:\\Temp\\payload.exe -silent", "xrefs": [{"from": "0x400060", "function": "main", "type": "DATA"}]},
        {"address": "0x500600", "value": "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo=", "xrefs": [{"from": "0x400070", "function": "main", "type": "DATA"}]},
        {"address": "0x500700", "value": "EnterCriticalSection", "xrefs": [{"from": "0x400080", "function": "main", "type": "DATA"}]},
        {"address": "0x500710", "value": "LeaveCriticalSection", "xrefs": [{"from": "0x400090", "function": "main", "type": "DATA"}]},
        {"address": "0x500720", "value": "UnhandledExceptionFilter", "xrefs": [{"from": "0x4000a0", "function": "main", "type": "DATA"}]},
        {"address": "0x500730", "value": "CreateToolhelp32Snapshot", "xrefs": [{"from": "0x4000b0", "function": "main", "type": "DATA"}]},
        {"address": "0x500740", "value": "GetSystemWow64DirectoryA", "xrefs": [{"from": "0x4000c0", "function": "main", "type": "DATA"}]},
        {"address": "0x500750", "value": "https://%s.example.com/%08x", "xrefs": [{"from": "0x4000d0", "function": "main", "type": "DATA"}]},
        {"address": "0x500760", "value": "Global\\agent-%08x", "xrefs": [{"from": "0x4000e0", "function": "main", "type": "DATA"}]},
        {"address": "0x500770", "value": "https://api.github.com/repos/example", "xrefs": [{"from": "0x4000f0", "function": "main", "type": "DATA"}]},
        {"address": "0x500780", "value": "http://www.google.com/webhp", "xrefs": [{"from": "0x400100", "function": "main", "type": "DATA"}]},
        {"address": "0x500790", "value": "%08Xce.dll", "xrefs": [{"from": "0x400110", "function": "main", "type": "DATA"}]},
        {"address": "0x5007a0", "value": "whh98%s.ocx", "xrefs": [{"from": "0x400120", "function": "main", "type": "DATA"}]},
        {"address": "0x600000", "value": "FileVersion", "section": ".rsrc", "xrefs": []},
        {"address": "0x600020", "value": "14.8.1.6", "section": ".rsrc", "xrefs": []},
        {"address": "0x600080", "value": "ProductVersion", "section": ".rsrc", "xrefs": []},
        {"address": "0x6000a0", "value": "13.9.6.11", "section": ".rsrc", "xrefs": []},
    ],
))
observables = observable_result["observables"]
assert not any(row["kind"] == "domain" and row["value"] == "brbconfig.tmp" for row in observables)
domain = next(row for row in observables if row["kind"] == "domain" and row["value"] == "evil.com")
assert domain["functions"] == ["main", "worker"] and domain["evidence_addresses"] == ["0x400020", "0x401020"]
for kind in ("registry_path", "file_path", "user_agent", "command_line", "base64_blob"):
    assert any(row["kind"] == kind for row in observables), "missing observable kind %s" % kind
assert any(
    row["kind"] == "base64_blob" and row["value"] == "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo="
    for row in observables
), "a valid printable Base64 payload must survive the false-positive filters"
assert not any(
    row["kind"] == "base64_blob" and row["value"] in {
        "EnterCriticalSection", "LeaveCriticalSection", "UnhandledExceptionFilter",
        "CreateToolhelp32Snapshot", "GetSystemWow64DirectoryA",
    }
    for row in observables
), "plain API identifiers must never be classified as Base64"
assert observable_result["raw_stats"]["observable_count"] == len(observables)
assert any(row["kind"] == "url_template" and row["role"] == "template" for row in observables)
assert any(row["kind"] == "dga_template_candidate" and row["role"] == "template" for row in observables)
assert any(row["kind"] == "mutex_template" and row["role"] == "template" for row in observables)
assert any(row["role"] == "connectivity_probe" and row["confidence"] <= 35 for row in observables)
dual_use = next(row for row in observables if row["value"] == "https://api.github.com/repos/example")
assert dual_use["role"] == "ioc" and dual_use["dual_use_service"] is True
assert not any(
    "google.com/webhp" in str(row.get("value") or "")
    for values in observable_result["iocs"].values() for row in values
)
assert not any(
    row["kind"] == "dga_template_candidate" and row["value"] in {"%08Xce.dll", "whh98%s.ocx"}
    for row in observables
), "formatted PE/OCX filenames are not internet/DGA templates"
for version in ("14.8.1.6", "13.9.6.11"):
    row = next(item for item in observables if item["value"] == version)
    assert row["kind"] == "version_resource_value" and row["role"] == "metadata"
    assert not any(version == item.get("value") for item in observable_result["iocs"]["ips"])


def direct_calls(function_name, base, apis):
    return [
        {"address": hex(base + index * 0x10), "function": function_name, "mnemonic": "CALL", "flow_type": "CALL", "resolved_target": api, "resolved_api": api, "operands": api, "raw_pcode": []}
        for index, api in enumerate(apis)
    ]


# Go toolchain scope is multi-signal and language-aware. Recovered package
# names make runtime/user separation reliable enough to prioritize main/module
# functions, while import and C-string channels remain honestly low.
go_functions = [
    fn("main.main", "0x430000"),
    fn("github.com/example/agent.run", "0x430100"),
    fn("runtime.main", "0x431000"),
    fn("runtime.morestack", "0x431100"),
    fn("runtime.newproc", "0x431200"),
    fn("runtime.mallocgc", "0x431300"),
    fn("runtime.growslice", "0x431400"),
    fn("runtime.memmove", "0x431500"),
    fn("internal/abi.Kind.String", "0x431600"),
    fn("syscall.SyscallN", "0x431700"),
    fn("net/http.(*Client).Do", "0x431800"),
]
go_raw = regression_raw(go_functions, strings=[
    {"address": "0x440000", "value": "runtime.main"},
    {"address": "0x440020", "value": "GOMAXPROCS"},
])
go_raw["pe_metadata"] = {"toolchain_signals": {"go": {
    "build_id_present": True,
    "validated_pclntab_headers": [{"version_family": "go1.20+"}],
}}}
go_raw["sections"] = [
    {"name": ".text", "entropy": 6.3, "raw_size": 600000, "characteristic_flags": ["code", "execute", "read"]},
    {"name": "/19", "entropy": 7.99, "raw_size": 160000, "characteristic_flags": ["initialized_data", "discardable", "read"]},
    {"name": ".symtab", "entropy": 5.2, "raw_size": 120000, "characteristic_flags": ["discardable", "read"]},
]
go_result = enrich(go_raw)
assert go_result["sample_class"]["toolchain"]["name"] == "go"
assert go_result["sample_class"]["toolchain"]["status"] == "detected"
assert go_result["sample_class"]["api_visibility_class"] == "low"
assert go_result["sample_class"]["packing"]["status"] == "not_detected"
assert go_result["channel_visibility"]["direct_api_calls"]["behavioral_coverage"] == "low"
assert go_result["channel_visibility"]["plaintext_strings"]["behavioral_coverage"] == "low"
assert any(item["id"] == "go_static_analysis_channels_limited" for item in go_result["analysis_limitations"])
go_classes = {item["name"]: item for item in go_result["functions"]}
assert go_classes["main.main"]["code_class"] == "user_code"
assert go_classes["github.com/example/agent.run"]["code_class"] == "user_code"
assert go_classes["runtime.main"]["code_class"] == "compiler_runtime"
assert go_classes["net/http.(*Client).Do"]["code_class"] == "compiler_runtime"
assert "go_runtime_symbol" in go_classes["runtime.main"]["code_classification"]["sources"]

not_go = enrich(regression_raw(
    [fn("main", "0x432000")],
    strings=[{"address": "0x442000", "value": "go to settings"}],
))
assert not_go["sample_class"]["toolchain"]["name"] == "unknown"
assert not_go["functions"][0]["code_class"] == "user_code"

go_api_targets = [
    "os/exec.Command", "os/exec.(*Cmd).Run", "net/http.NewRequest",
    "net/http.(*Client).Do", "os.WriteFile", "syscall.SyscallN",
]
go_api_functions = [fn("main.run", "0x433000", callees=go_api_targets)] + [
    fn(name, "0x%x" % (0x434000 + index * 0x100))
    for index, name in enumerate(go_api_targets)
]
go_api_instructions = [
    {
        "address": "0x%x" % (0x433010 + index * 0x10), "function": "main.run",
        "mnemonic": "CALL", "flow_type": "UNCONDITIONAL_CALL",
        "control_transfer_target": target, "resolved_target": target, "operands": target,
    }
    for index, target in enumerate(go_api_targets)
]
go_api_raw = regression_raw(go_api_functions, instructions=go_api_instructions)
go_api_raw["pe_metadata"] = {"toolchain_signals": {"go": {
    "build_info_present": True,
    "validated_pclntab_headers": [{"version_family": "go1.20+"}],
}}}
go_api_result = enrich(go_api_raw)
go_rule_ids = {item["rule_id"] for item in go_api_result["findings"]}
assert {"go_process_execution", "go_http_request", "go_file_write"} <= go_rule_ids
assert go_api_result["channel_visibility"]["go_named_library_calls"]["behavioral_coverage"] == "partial"
language_index = {item["api"]: item for item in go_api_result["language_api_index"]}
assert language_index["go:os/exec.Command"]["behavior_trigger"] is False
assert language_index["go:net/http.NewRequest"]["behavior_trigger"] is False
assert language_index["go:syscall.Dispatch"]["behavior_trigger"] is False
assert language_index["go:os/exec.(*Cmd).Execute"]["behavior_trigger"] is True
assert {item["api"] for item in go_api_result["api_index"]} == {
    "go:os/exec.(*Cmd).Execute", "go:net/http.(*Client).Do", "go:os.WriteFile",
}
for rule_id in ("go_process_execution", "go_http_request", "go_file_write"):
    finding = next(item for item in go_api_result["findings"] if item["rule_id"] == rule_id)
    assert finding["evidence_scope"] == "intraprocedural_direct"
    assert finding["evidence_calls"] and finding["evidence_calls"][0]["source"] == "go_language_api_call"

# Construction is not execution/network I/O, and runtime-internal calls are not
# promoted merely because their target is a known Go behavior boundary.
go_negative_functions = [
    fn("main.prepare", "0x435000", callees=["os/exec.Command", "net/http.NewRequest"]),
    fn("os/exec.Command", "0x436000"), fn("net/http.NewRequest", "0x437000"),
    fn("net/http.internal", "0x438000", callees=["net/http.(*Client).Do"]),
    fn("net/http.(*Client).Do", "0x439000"),
]
go_negative_raw = regression_raw(go_negative_functions, instructions=[
    {"address": "0x435010", "function": "main.prepare", "mnemonic": "CALL", "flow_type": "UNCONDITIONAL_CALL", "control_transfer_target": "os/exec.Command", "resolved_target": "os/exec.Command", "operands": "os/exec.Command"},
    {"address": "0x435020", "function": "main.prepare", "mnemonic": "CALL", "flow_type": "UNCONDITIONAL_CALL", "control_transfer_target": "net/http.NewRequest", "resolved_target": "net/http.NewRequest", "operands": "net/http.NewRequest"},
    {"address": "0x438010", "function": "net/http.internal", "mnemonic": "CALL", "flow_type": "UNCONDITIONAL_CALL", "control_transfer_target": "net/http.(*Client).Do", "resolved_target": "net/http.(*Client).Do", "operands": "net/http.(*Client).Do"},
])
go_negative_raw["pe_metadata"] = go_api_raw["pe_metadata"]
go_negative_result = enrich(go_negative_raw)
assert not any(item["rule_id"].startswith("go_") for item in go_negative_result["findings"])
assert {item["api"] for item in go_negative_result["language_api_index"]} == {
    "go:os/exec.Command", "go:net/http.NewRequest",
}
assert all(item["behavior_trigger"] is False for item in go_negative_result["language_api_index"])

vendor_raw = regression_raw([fn("main.main", "0x43a000"), fn("github.com/acme/app/vendor/lib.Run", "0x43a100")])
vendor_raw["pe_metadata"] = go_api_raw["pe_metadata"]
vendor_result = enrich(vendor_raw)
assert next(item for item in vendor_result["functions"] if "/vendor/" in item["name"])["code_class"] == "compiler_runtime"

go_reference = json.loads((ROOT / "benchmarks" / "clean_go" / "reference-manifest.json").read_text(encoding="utf-8"))
assert go_reference["schema_version"] == "fridascope.clean_go_reference_manifest.v1"
assert go_reference["build_environment"] == {
    "GOARCH": "amd64", "GOAMD64": "v1", "CGO_ENABLED": "0", "GOTOOLCHAIN": "local",
    "GOFLAGS": "", "GOEXPERIMENT": "", "GOENV": "off",
}
source_hashes = {
    path.name: hashlib.sha256(path.read_bytes()).hexdigest()
    for path in (ROOT / "benchmarks" / "clean_go").glob("*.go")
}
for case in go_reference["cases"]:
    source_name = (
        "hello.go" if case["id"].endswith("hello")
        else "gated_behavior.go" if case["id"].endswith("gated")
        else "stdlib_activity.go"
    )
    assert case["source_sha256"] == source_hashes[source_name]

exporter_source = (ROOT / "ghidra_scripts" / "ExportSemanticDisasm.py").read_text(encoding="utf-8")
assert exporter_source.index("def apply_go_runtime_classification") < exporter_source.index("def select_deep_analysis_candidates")
assert exporter_source.index("apply_go_runtime_classification(root)") < exporter_source.index("selected_deep_functions = select_deep_analysis_candidates(root)")
assert '"analysis_environment": export_analysis_environment()' in exporter_source
assert '"deep_candidates_before_runtime_filter"' in exporter_source
assert '"deep_runtime_excluded_candidates"' in exporter_source


discovery = enrich(regression_raw(
    [fn("enum", "0x410000", ["CreateToolhelp32Snapshot", "Process32NextW"])],
    instructions=direct_calls("enum", 0x410010, ["CreateToolhelp32Snapshot", "Process32NextW"]),
))
assert any(row.get("rule_id") == "process_discovery" for row in discovery["findings"])

single_probe = enrich(regression_raw(
    [fn("probe", "0x420000", ["FindWindowW"])],
    instructions=direct_calls("probe", 0x420010, ["FindWindowW"]),
))
assert not any(row.get("rule_id") == "analysis_tool_window_detection" for row in single_probe["findings"])
repeated_probe = enrich(regression_raw(
    [fn("probe", "0x420000", ["FindWindowW"])],
    instructions=direct_calls("probe", 0x420010, ["FindWindowW", "FindWindowW", "FindWindowW"]),
))
assert any(row.get("rule_id") == "analysis_tool_window_detection" for row in repeated_probe["findings"])

veh = enrich(regression_raw(
    [fn("guard", "0x430000", ["AddVectoredExceptionHandler"])],
    instructions=direct_calls("guard", 0x430010, ["AddVectoredExceptionHandler"]) + [
        {"address": "0x430020", "function": "guard", "mnemonic": "INT3", "flow_type": "TERMINATOR", "operands": "", "raw_pcode": []},
    ],
))
assert any(row.get("rule_id") == "veh_exception_evasion" for row in veh["findings"])


pollution = enrich(regression_raw([
    fn("main", "0x401000", ["s_http_string_00409000", "IMAGE_DOS_HEADER_00400000", "sub_401100"], decompiled="IsDebuggerPresent is mentioned as data")
]))
assert pollution["api_index"] == [], "Ghidra data labels and decompiler-only mentions must not become API calls"
assert not any(item["rule_id"] == "anti_debug" for item in pollution["findings"])

crt_resolver = enrich(regression_raw([
    fn("__crtMessageBoxW", "0x401100", ["LoadLibraryW", "GetProcAddress"])
]))
crt_finding = next(item for item in crt_resolver["findings"] if item["rule_id"] == "dynamic_api_resolution")
assert crt_finding["finding_scope"] == "runtime_context"
assert crt_finding["severity"] == "info" and crt_finding["exclude_from_rollups"] is True
assert crt_resolver["executive_summary"]["top_behaviors"] == []
assert crt_resolver["api_index"] == [], "compiler-runtime APIs must not pollute the user-code API index"

expanded_crt_names = [
    "_InitMultipleMonitorStubs", "__is_LFH_enabled", "__encode_pointer", "__decode_pointer",
    "__initptd", "__mtinit", "__ms_p5_mp_test_fdiv", "___crtMessageBoxA",
    "lock_fhandle", "seh_filter_exe", "_EH4_CallFilterFunc",
]
expanded_crt = enrich(regression_raw([
    fn(name, "0x%x" % (0x401300 + index * 0x10), ["LoadLibraryW", "GetProcAddress"])
    for index, name in enumerate(expanded_crt_names)
]))
assert all(item["code_class"] == "compiler_runtime" for item in expanded_crt["functions"])
assert expanded_crt["api_index"] == []

crt_api_pollution = enrich(regression_raw([
    fn("main", "0x401200", ["doserrno", "LocaleUpdate", "fileno", "acrt_call_reportfault", "CreateFileW"])
]))
assert crt_api_pollution["api_index"] == [{"api": "CreateFileW", "function_count": 1}]

drtg_regression = enrich(regression_raw(
    [
        fn("context_probe", "0x402000"),
        fn("timing_probe", "0x403000", ["NtYieldExecution"]),
        fn("exception_probe", "0x404000"),
    ],
    strings=[
        {"address": "0x500000", "value": "ZwGetContextThread", "function": "context_probe"},
        {"address": "0x500100", "value": "%s-TryExcept", "function": "exception_probe"},
    ],
    instructions=[
        {"address": "0x402010", "function": "context_probe", "mnemonic": "CALL", "flow_type": "COMPUTED_CALL", "operands": "dword ptr [0x500200]"},
        {"address": "0x403010", "function": "timing_probe", "mnemonic": "CALL", "flow_type": "UNCONDITIONAL_CALL", "resolved_api": "NtYieldExecution", "resolved_target": "NtYieldExecution"},
        {"address": "0x404010", "function": "exception_probe", "mnemonic": "INT3", "flow_type": "TERMINATOR", "operands": ""},
    ],
))
assert any(item["rule_id"] == "thread_context_anti_debug" for item in drtg_regression["findings"])
assert any(item["rule_id"] == "timing_yield_evasion" for item in drtg_regression["findings"])
assert any(item["rule_id"] == "seh_control_flow_evasion" for item in drtg_regression["findings"])

partial_confidence = [{
    "id": "process_injection:interprocedural:root", "confidence": 86,
    "confidence_model": {
        "parameter_or_return_link": True, "required_group_count": 4,
        "parameter_linked_group_count": 1, "final_confidence": 86,
    },
    "evidence_model": {},
    "analyst_guidance": {},
}]
calibrate_link_coverage_confidence(partial_confidence)
assert partial_confidence[0]["confidence"] == 80
assert partial_confidence[0]["confidence_model"]["factors"][0]["factor"] == "partial_parameter_link_coverage"
assert partial_confidence[0]["evidence_model"]["confidence_reason"] == partial_confidence[0]["confidence_reason"]
calibrate_link_coverage_confidence(partial_confidence)
assert partial_confidence[0]["confidence"] == 80, "confidence calibration must be idempotent"

dropper = enrich(regression_raw([
    fn("drop_resource", "0x402000", ["FindResourceA", "LoadResource", "SizeofResource", "CreateFileA", "WriteFile"])
]))
assert any(item["rule_id"] == "embedded_resource_drop" for item in dropper["findings"])
dropper_finding = next(item for item in dropper["findings"] if item["rule_id"] == "embedded_resource_drop")
assert dropper_finding["evidence_calls"] == [] and dropper_finding["addresses"] == []
assert dropper_finding["evidence_mentions"], "function import summaries are navigation mentions, not call sites"
assert not dropper["breakpoint_candidates"] or all(
    item.get("semantic_fallback") for item in dropper["breakpoint_candidates"]
), "function-entry mentions must never create semantic API breakpoints"

privilege = enrich(regression_raw([
    fn("enable_priv", "0x403000", ["OpenProcessToken", "LookupPrivilegeValueA", "AdjustTokenPrivileges"])
], strings=[{"address": "0x409000", "function": "enable_priv", "value": "SeDebugPrivilege"}]))
assert any(item["rule_id"] == "debug_privilege" for item in privilege["findings"])

uac = enrich(regression_raw([
    fn("uac_write", "0x404000", ["RegOpenKeyExA", "RegSetValueExA"])
], strings=[{"address": "0x409100", "function": "uac_write", "value": "Policies\\System\\ConsentPromptBehaviorAdmin"}]))
assert any(item["rule_id"] == "uac_policy_tamper" for item in uac["findings"])

http_graph = enrich(regression_raw([
    fn("main", "0x405000", callees=["net_open", "net_send"]),
    fn("net_open", "0x405100", ["InternetOpenA", "InternetConnectA"]),
    fn("net_send", "0x405200", ["HttpSendRequestA"]),
]))
http_finding = next(item for item in http_graph["findings"] if item["rule_id"] == "http_c2")
assert http_finding["evidence_scope"] == "bounded_interprocedural_topology"
assert http_finding["evidence_model"]["evidence_strength"] == "interprocedural_topology_static"
assert http_finding["confidence_model"]["attack_mapping_used_for_confidence"] is False

return_functions = [
    fn("main", "0x405400", ["InternetConnectA", "HttpSendRequestA"], callees=["net_open"]),
    fn("net_open", "0x405500", ["InternetOpenA"]),
]
return_instructions = [
    {"address": "0x405410", "function": "main", "mnemonic": "CALL", "flow_type": "CALL", "resolved_target": "net_open", "raw_pcode": []},
    *direct_calls("main", 0x405420, ["InternetConnectA", "HttpSendRequestA"]),
    *direct_calls("net_open", 0x405510, ["InternetOpenA"]),
]
returned_handle = {
    "id": "def:main:0x405410:0:register:0:8", "storage_id": "register:0:8",
    "space": "register", "offset": "0x0", "size": 8, "kind": "register",
    "is_register": True, "identity_quality": "definition_site", "def_pcode_op": "0x405410:0",
}
return_functions[0]["high_pcode"] = [
    {"id": "0x405410:0", "address": "0x405410", "mnemonic": "CALL", "output": dict(returned_handle), "inputs": [{"id": "target:net_open"}]},
    {"id": "0x405420:0", "address": "0x405420", "mnemonic": "CALL", "output": None, "inputs": [{"id": "target:InternetConnectA"}, dict(returned_handle)]},
    {"id": "0x405430:0", "address": "0x405430", "mnemonic": "CALL", "output": None, "inputs": [{"id": "target:HttpSendRequestA"}]},
]
return_functions[0]["high_pcode_complete"] = True
return_functions[1]["high_pcode"] = [
    {"id": "0x405510:0", "address": "0x405510", "mnemonic": "CALL", "output": None, "inputs": [{"id": "target:InternetOpenA"}]},
]
return_functions[1]["high_pcode_complete"] = True
return_result = enrich(regression_raw(return_functions, instructions=return_instructions))
return_finding = next(
    item for item in return_result["findings"]
    if item["rule_id"] == "http_c2" and item["function"] == "main"
)
assert return_finding["return_evidence"]
assert return_finding["confidence_model"]["parameter_or_return_link"] is True
assert return_finding["confidence_model"]["parameter_chain_depth"] == 1
assert return_finding["evidence_scope"] == "hybrid_partial_parameter"
assert return_finding["legacy_evidence_scope"] == "bounded_interprocedural_parameter"

# Bounded return-to-argument propagation: a helper return stored in one exact
# stack slot and loaded into a later helper argument can connect retrieval to
# materialization. Process launch remains topology evidence; the value link is
# deliberately required to cover at least two rule groups.
download_functions = [
    fn("download_root", "0x405600", callees=["fetch_payload", "write_payload", "launch_payload"]),
    fn("fetch_payload", "0x405700", ["InternetReadFile"]),
    {**fn("write_payload", "0x405800", ["WriteFile"]), "parameters": [{"ordinal": 0, "name": "payload"}]},
    fn("launch_payload", "0x405900", ["CreateProcessA"]),
]
download_instructions = [
    {"address": "0x405610", "function": "download_root", "mnemonic": "CALL", "flow_type": "CALL", "resolved_target": "fetch_payload", "raw_pcode": []},
    {"address": "0x405640", "function": "download_root", "mnemonic": "CALL", "flow_type": "CALL", "resolved_target": "write_payload", "raw_pcode": []},
    {"address": "0x405650", "function": "download_root", "mnemonic": "CALL", "flow_type": "CALL", "resolved_target": "launch_payload", "raw_pcode": []},
    *direct_calls("fetch_payload", 0x405710, ["InternetReadFile"]),
    *direct_calls("write_payload", 0x405810, ["WriteFile"]),
    *direct_calls("launch_payload", 0x405910, ["CreateProcessA"]),
]
download_return = {
    "id": "def:download_root:0x405610:0:unique:0x100:4", "space": "unique", "offset": "0x100", "size": 4,
    "identity_quality": "definition_site", "def_pcode_op": "0x405610:0",
}
download_slot = {
    "id": "ast:download_root:7001:stack:0xffffffd0:4", "space": "stack", "offset": "0xffffffd0", "size": 4,
    "identity_quality": "ssa_unique", "ssa_unique_id": 7001, "def_pcode_op": "0x405620:0",
}
download_loaded = {
    "id": "def:download_root:0x405630:0:unique:0x120:4", "space": "unique", "offset": "0x120", "size": 4,
    "identity_quality": "definition_site", "def_pcode_op": "0x405630:0",
}
download_functions[0]["high_pcode"] = [
    {"id": "0x405610:0", "address": "0x405610", "mnemonic": "CALL", "output": download_return, "inputs": [{"id": "target:fetch_payload"}]},
    {"id": "0x405620:0", "address": "0x405620", "mnemonic": "STORE", "output": None, "inputs": [{"id": "space:stack"}, download_slot, download_return]},
    {"id": "0x405630:0", "address": "0x405630", "mnemonic": "LOAD", "output": download_loaded, "inputs": [{"id": "space:stack"}, download_slot]},
    {"id": "0x405640:0", "address": "0x405640", "mnemonic": "CALL", "output": None, "inputs": [{"id": "target:write_payload"}, download_loaded]},
    {"id": "0x405650:0", "address": "0x405650", "mnemonic": "CALL", "output": None, "inputs": [{"id": "target:launch_payload"}]},
]
download_functions[0]["high_pcode_complete"] = True
download_functions[1]["high_pcode"] = [{
    "id": "0x405710:0", "address": "0x405710", "mnemonic": "CALL", "output": None,
    "inputs": [{"id": "target:InternetReadFile"}],
}]
download_functions[1]["high_pcode_complete"] = True
payload_parameter = {
    "id": "input-symbol:write_payload:1:register:0x20:4", "space": "register", "offset": "0x20", "size": 4,
    "kind": "register", "is_register": True, "is_input": True, "identity_quality": "high_symbol",
    "high_symbol_id": 1, "high_name": "payload",
}
download_functions[2]["high_pcode"] = [{
    "id": "0x405810:0", "address": "0x405810", "mnemonic": "CALL", "output": None,
    "inputs": [{"id": "target:WriteFile"}, payload_parameter],
}]
download_functions[2]["high_pcode_complete"] = True
download_functions[3]["high_pcode"] = [{
    "id": "0x405910:0", "address": "0x405910", "mnemonic": "CALL", "output": None,
    "inputs": [{"id": "target:CreateProcessA"}],
}]
download_functions[3]["high_pcode_complete"] = True
download_result = enrich(regression_raw(download_functions, instructions=download_instructions))
download_finding = next(
    item for item in download_result["findings"]
    if item["rule_id"] == "download_execute" and item["function"] == "download_root"
)
return_argument_rows = download_result["pcode_analysis"]["internal_return_argument_uses"]
assert len(return_argument_rows) == 1
assert return_argument_rows[0]["carrier_kind"] == "stack_local"
assert return_argument_rows[0]["chain_depth"] == 2
assert download_result["pipeline"]["capabilities"]["bounded_return_to_argument_flow"] is True
assert download_finding["return_evidence"]
assert download_finding["confidence_model"]["parameter_or_return_link"] is True
assert download_finding["chain_depth"] == 2
assert download_finding["return_evidence"][0]["linked_rule_group_indexes"] == [0, 1]
assert any(node["kind"] == "value_carrier" for node in download_result["evidence_graph"]["nodes"])

# Negative fixture: two prior writes to the same carrier make the reaching
# definition ambiguous, so no return-to-argument evidence or high chain exists.
ambiguous_functions = json.loads(json.dumps(download_functions))
ambiguous_functions[0]["high_pcode"].insert(2, {
    "id": "0x405628:0", "address": "0x405628", "mnemonic": "STORE", "output": None,
    "inputs": [{"id": "space:stack"}, download_slot, download_return],
})
ambiguous_result = enrich(regression_raw(ambiguous_functions, instructions=download_instructions))
assert ambiguous_result["pcode_analysis"]["internal_return_argument_uses"] == []
assert ambiguous_result["pipeline"]["capabilities"]["bounded_return_to_argument_flow"] is False
assert not any(item["rule_id"] == "download_execute" for item in ambiguous_result["findings"]), \
    "an ambiguous carrier must not satisfy the parameter-sensitive downloader rule"

composite_instructions = direct_calls(
    "evasion_hub", 0x405310,
    ["LoadLibraryA", "GetProcAddress", "FindWindowW", "FindWindowW", "FindWindowW", "AddVectoredExceptionHandler"],
)
composite_instructions.append({
    "address": "0x405380", "function": "evasion_hub", "mnemonic": "INT3",
    "flow_type": "FALL_THROUGH", "operands": "", "raw_pcode": [],
})
composite_result = enrich(regression_raw([
    fn("evasion_hub", "0x405300", [
        "LoadLibraryA", "GetProcAddress", "FindWindowW", "AddVectoredExceptionHandler",
    ]),
], instructions=composite_instructions))
composite = next(item for item in composite_result["findings"] if item["rule_id"] == "composite_evasion")
assert composite["severity"] == "high" and composite["evidence_scope"] == "composite_same_function"
assert composite["confidence"] == 88
assert len(composite["contributing_findings"]) == 3
assert composite["confidence_model"]["independent_family_count"] == 3
assert composite["confidence_model"]["strong_contributor_count"] == 3
assert all(
    composite["id"] in item.get("contributes_to", [])
    for item in composite_result["findings"]
    if item["id"] in composite["contributing_findings"]
)

inline_crt_like = enrich(regression_raw([
    fn("FUN_405390", "0x405390", [
        "LoadLibraryA", "GetProcAddress", "IsDebuggerPresent", "RtlCaptureContext",
    ]),
], instructions=direct_calls(
    "FUN_405390", 0x4053a0,
    ["LoadLibraryA", "GetProcAddress", "IsDebuggerPresent", "RtlCaptureContext"],
)))
assert not any(item["rule_id"] == "composite_evasion" for item in inline_crt_like["findings"]), \
    "an inlined CRT-like anti-debug/unwind pattern must not become a composite high"

not_injection = enrich(regression_raw([
    fn("main", "0x406000", callees=["memory_helper"]),
    fn("memory_helper", "0x406100", ["VirtualAllocEx"]),
], strings=[{"address": "0x409200", "function": "main", "value": "s.ocx"}]))
assert not any(item["rule_id"] == "process_injection" for item in not_injection["findings"]), \
    "an isolated remote-allocation API is not a complete injection chain"
assert not_injection["iocs"]["domains"] == [], "file-like .ocx strings must not be reported as domains"

injection_functions = [
    {**fn("main", "0x406200", callees=["open_target", "alloc_remote", "write_remote", "run_remote"]), "parameters": [{"ordinal": 0, "name": "target"}]},
    {**fn("open_target", "0x406300", ["OpenProcess"]), "parameters": [{"ordinal": 0, "name": "target"}]},
    {**fn("alloc_remote", "0x406400", ["VirtualAllocEx"]), "parameters": [{"ordinal": 0, "name": "target"}]},
    {**fn("write_remote", "0x406500", ["WriteProcessMemory"]), "parameters": [{"ordinal": 0, "name": "target"}]},
    {**fn("run_remote", "0x406600", ["CreateRemoteThread"]), "parameters": [{"ordinal": 0, "name": "target"}]},
]
injection_instructions = []
target_origin = {
    "id": "input-symbol:main:1:register:0x20:4", "storage_id": "register:32:4",
    "space": "register", "offset": "0x20", "size": 4, "kind": "register",
    "is_register": True, "is_input": True, "identity_quality": "high_symbol",
    "high_symbol_id": 1, "high_name": "target",
}
injection_high = []
injection_apis = ["OpenProcess", "VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread"]
for index, (callee, api) in enumerate(zip(["open_target", "alloc_remote", "write_remote", "run_remote"], injection_apis)):
    address = "0x%x" % (0x406210 + index * 0x10)
    injection_instructions.append({"address": address, "function": "main", "mnemonic": "CALL", "flow_type": "CALL", "resolved_target": callee, "operands": callee, "raw_pcode": []})
    injection_high.append({"id": address + ":0", "address": address, "mnemonic": "CALL", "output": None, "inputs": [{"id": "ram:%s:4" % injection_functions[index + 1]["entry"], "space": "ram", "offset": injection_functions[index + 1]["entry"], "size": 4}, dict(target_origin)]})
    api_address = "0x%x" % (int(injection_functions[index + 1]["entry"], 16) + 8)
    injection_instructions.append({"address": api_address, "function": callee, "mnemonic": "CALL", "flow_type": "CALL", "resolved_target": api, "resolved_api": api, "operands": api, "raw_pcode": []})
    helper_origin = {
        "id": "input-symbol:%s:%d:register:0x20:4" % (callee, index + 10),
        "storage_id": "register:32:4", "space": "register", "offset": "0x20", "size": 4,
        "kind": "register", "is_register": True, "is_input": True,
        "identity_quality": "high_symbol", "high_symbol_id": index + 10, "high_name": "target",
    }
    injection_functions[index + 1]["high_pcode"] = [{
        "id": api_address + ":0", "address": api_address, "mnemonic": "CALL", "output": None,
        "inputs": [{"id": "target:%s" % api}, helper_origin],
    }]
    injection_functions[index + 1]["high_pcode_complete"] = True
injection_functions[0]["high_pcode"] = injection_high
injection_functions[0]["high_pcode_complete"] = True
linked_injection = enrich(regression_raw(injection_functions, instructions=injection_instructions))
linked_injection_finding = next(item for item in linked_injection["findings"] if item["rule_id"] == "process_injection")
assert linked_injection_finding["evidence_scope"] == "bounded_interprocedural_parameter"
assert linked_injection_finding["legacy_evidence_scope"] == "bounded_interprocedural_parameter"
assert linked_injection_finding["parameter_evidence"]
assert linked_injection_finding["confidence_model"]["parameter_or_return_link"] is True
assert linked_injection["pcode_analysis"]["function_parameter_uses"]
assert all(binding["caller"] == "main" for binding in linked_injection_finding["parameter_evidence"])
assert all(binding.get("linked_parameter_uses") for binding in linked_injection_finding["parameter_evidence"])
assert all(binding["chain_depth"] == 1 and binding["max_chain_depth"] == 3 for binding in linked_injection_finding["parameter_evidence"])
assert linked_injection_finding["finding_scope"] == "behavior_candidate"
assert linked_injection_finding["chain_depth"] >= 1
assert linked_injection_finding["confidence_model"]["parameter_chain_depth"] == 1
assert all(
    binding.get("caller") == finding.get("function")
    for finding in linked_injection["findings"]
    for binding in finding.get("parameter_evidence", [])
), "parameter evidence must remain attributed to its finding root"

http_rule = next(rule for rule in RULES if rule["id"] == "http_c2")
depth_origin = {
    "id": "input-symbol:root:1:register:8:8", "origin_kind": "function_input",
    "identity_quality": "high_symbol", "high_symbol_id": 1, "high_name": "session",
}
depth_bindings = []
for caller, callee, site in [
    ("root", "a", "0x500010"), ("a", "b", "0x500020"),
    ("b", "c", "0x500030"), ("c", "d", "0x500040"),
]:
    depth_bindings.append({
        "caller": caller, "callee": callee, "call_site": site, "argument_index": 0,
        "callee_parameter": {"ordinal": 0, "name": "session"},
        "caller_parameter_ordinals": [0], "origins": [depth_origin],
        "nontrivial_origins": [depth_origin], "has_nontrivial_origin": True,
    })
depth_links = _bounded_parameter_links(http_rule, "root", ["root", "a", "b", "c", "d"], {
    "interprocedural_parameter_bindings": depth_bindings,
    "function_parameter_uses": [
        {"function": "a", "parameter_ordinal": 0, "consumer_api": "InternetOpenA", "consumer_address": "0x500110"},
        {"function": "c", "parameter_ordinal": 0, "consumer_api": "InternetConnectA", "consumer_address": "0x500130"},
        {"function": "d", "parameter_ordinal": 0, "consumer_api": "HttpSendRequestA", "consumer_address": "0x500140"},
    ],
})
assert depth_links and depth_links[0]["chain_depth"] == 3
assert all(use["chain_depth"] <= 3 for use in depth_links[0]["linked_parameter_uses"])
assert not any(use["consumer_api"] == "HttpSendRequestA" for use in depth_links[0]["linked_parameter_uses"]), \
    "parameter consumers beyond the depth-3 bound must be excluded"
assert linked_injection_finding["confidence"] < 100
assert not any(
    origin.get("origin_kind") == "constant"
    for binding in linked_injection_finding["parameter_evidence"]
    for origin in binding.get("nontrivial_origins", [])
)

# A shared NULL/zero argument is calling-convention context, not shared-value evidence.
zero_functions = [
    fn("main", "0x406700", callees=["open_target", "alloc_remote", "write_remote", "run_remote"]),
    *injection_functions[1:],
]
zero_high = []
zero_instructions = []
for index, callee in enumerate(["open_target", "alloc_remote", "write_remote", "run_remote"]):
    address = "0x%x" % (0x406710 + index * 0x10)
    zero_instructions.append({"address": address, "function": "main", "mnemonic": "CALL", "flow_type": "CALL", "resolved_target": callee, "operands": callee, "raw_pcode": []})
    zero_high.append({"id": address + ":0", "address": address, "mnemonic": "CALL", "output": None, "inputs": [
        {"id": "ram:%s:4" % zero_functions[index + 1]["entry"], "space": "ram", "offset": zero_functions[index + 1]["entry"], "size": 4},
        {"id": "const:0:4", "space": "const", "offset": "0x0", "size": 4, "kind": "constant", "is_constant": True},
    ]})
zero_functions[0]["high_pcode"] = zero_high
zero_functions[0]["high_pcode_complete"] = True
zero_result = enrich(regression_raw(zero_functions, instructions=zero_instructions))
assert not any(item["rule_id"] == "process_injection" for item in zero_result["findings"])
assert zero_result["pcode_analysis"]["shared_value_evidence"] == []

# Stack/frame pointers and anonymous input registers are execution context, not
# semantic values, even when the exporter gives them stable SSA identities.
stack_pointer_raw = regression_raw([
    fn("main", "0x406780", ["CreateFileA", "GetFileTime", "SetFileTime"]),
], instructions=direct_calls("main", 0x406790, ["CreateFileA", "GetFileTime", "SetFileTime"]))
stack_pointer_origin = {
    "id": "ast:main:99:register:32:8", "storage_id": "register:32:8",
    "space": "register", "offset": "0x20", "size": 8, "kind": "register",
    "is_register": True, "is_input": True, "identity_quality": "ssa_unique",
    "ssa_unique_id": 99, "high_name": "UNNAMED", "register_name": "RSP",
}
stack_pointer_raw["functions"][0]["high_pcode"] = [
    {"id": "sp:%d" % index, "address": instruction["address"], "mnemonic": "CALL", "output": None,
     "inputs": [{"id": "target:%s" % instruction["resolved_api"]}, dict(stack_pointer_origin)]}
    for index, instruction in enumerate(stack_pointer_raw["instructions"])
]
stack_pointer_result = enrich(stack_pointer_raw)
assert stack_pointer_result["pcode_analysis"]["shared_value_evidence"] == []

# A stable RAM address is valid global-data identity; a stack slot is valid
# only when tied to one concrete definition site.
global_raw = regression_raw([
    fn("main", "0x406800", ["CryptHashData", "WriteFile"]),
], instructions=[
    {"address": "0x406810", "function": "main", "mnemonic": "CALL", "flow_type": "CALL", "resolved_target": "CryptHashData", "raw_pcode": []},
    {"address": "0x406820", "function": "main", "mnemonic": "CALL", "flow_type": "CALL", "resolved_target": "WriteFile", "raw_pcode": []},
])
global_value = {
    "id": "global:main:ram:0x409900:8", "storage_id": "ram:0x409900:8",
    "space": "ram", "offset": "0x409900", "size": 8, "kind": "memory",
    "identity_quality": "definition_site", "def_pcode_op": "0x406808:1",
}
global_raw["functions"][0]["high_pcode"] = [
    {"id": "0x406810:0", "address": "0x406810", "mnemonic": "CALL", "output": None, "inputs": [{"id": "target:CryptHashData"}, dict(global_value)]},
    {"id": "0x406820:0", "address": "0x406820", "mnemonic": "CALL", "output": None, "inputs": [{"id": "target:WriteFile"}, dict(global_value)]},
]
global_result = enrich(global_raw)
global_shared = global_result["pcode_analysis"]["shared_value_evidence"]
assert global_shared and global_shared[0]["origin"]["origin_kind"] == "global_data"
assert global_shared[0]["eligible_for_value_link"] is True

stack_raw = regression_raw([
    fn("main", "0x406900", ["CryptHashData", "WriteFile"]),
], instructions=[
    {"address": "0x406910", "function": "main", "mnemonic": "CALL", "flow_type": "CALL", "resolved_target": "CryptHashData", "raw_pcode": []},
    {"address": "0x406920", "function": "main", "mnemonic": "CALL", "flow_type": "CALL", "resolved_target": "WriteFile", "raw_pcode": []},
])
stack_value = {
    "id": "def:main:0x406908:1:stack:4:8", "storage_id": "stack:4:8",
    "space": "stack", "offset": "0x4", "size": 8, "kind": "memory",
    "identity_quality": "definition_site", "def_pcode_op": "0x406908:1",
}
stack_raw["functions"][0]["high_pcode"] = [
    {"id": "0x406908:1", "address": "0x406908", "mnemonic": "INT_ADD", "output": dict(stack_value), "inputs": [{"id": "input:a"}, {"id": "input:b"}]},
    {"id": "0x406910:0", "address": "0x406910", "mnemonic": "CALL", "output": None, "inputs": [{"id": "target:CryptHashData"}, dict(stack_value)]},
    {"id": "0x406920:0", "address": "0x406920", "mnemonic": "CALL", "output": None, "inputs": [{"id": "target:WriteFile"}, dict(stack_value)]},
]
stack_result = enrich(stack_raw)
stack_shared = stack_result["pcode_analysis"]["shared_value_evidence"]
assert stack_shared and stack_shared[0]["origin"]["origin_kind"] == "stack_local"

# If old or malformed input reuses one ID for different HighVariables, report
# the collision and exclude it from all shared-value evidence.
collision_raw = regression_raw([
    fn("main", "0x406a00", ["CryptHashData", "WriteFile"]),
], instructions=[
    {"address": "0x406a10", "function": "main", "mnemonic": "CALL", "flow_type": "CALL", "resolved_target": "CryptHashData", "raw_pcode": []},
    {"address": "0x406a20", "function": "main", "mnemonic": "CALL", "flow_type": "CALL", "resolved_target": "WriteFile", "raw_pcode": []},
])
collision_raw["functions"][0]["high_pcode"] = [
    {"id": "0x406a10:0", "address": "0x406a10", "mnemonic": "CALL", "output": None, "inputs": [{"id": "target:a"}, {"id": "register:0:8", "storage_id": "register:0:8", "space": "register", "is_register": True, "identity_quality": "ssa_unique", "ssa_unique_id": 1, "high_name": "first"}]},
    {"id": "0x406a20:0", "address": "0x406a20", "mnemonic": "CALL", "output": None, "inputs": [{"id": "target:b"}, {"id": "register:0:8", "storage_id": "register:0:8", "space": "register", "is_register": True, "identity_quality": "ssa_unique", "ssa_unique_id": 2, "high_name": "second"}]},
]
collision_analysis = enrich(collision_raw)["pcode_analysis"]
assert collision_analysis["identity_collisions"]
assert collision_analysis["stats"]["identity_collision_count"] == 1
assert collision_analysis["shared_value_evidence"] == []

# An ancestor may expose topology, but cannot inherit a descendant's parameter proof.
ancestor_functions = [fn("outer", "0x406100", callees=["main"]), *injection_functions]
ancestor_functions[1] = {**ancestor_functions[1], "callers": ["outer"]}
ancestor_instructions = [{"address": "0x406108", "function": "outer", "mnemonic": "CALL", "flow_type": "CALL", "resolved_target": "main", "operands": "main", "raw_pcode": []}, *injection_instructions]
ancestor_result = enrich(regression_raw(ancestor_functions, instructions=ancestor_instructions))
assert not any(item["rule_id"] == "process_injection" and item["function"] == "outer" for item in ancestor_result["findings"])

rollups = linked_injection["executive_summary"]["top_behaviors"]
assert rollups and all(isinstance(item, dict) and "finding_count" in item and "function_count" in item for item in rollups)

parameter_raw = regression_raw([
    fn("main", "0x407000", ["CreateProcessA"], callees=["make_path"]),
    {**fn("make_path", "0x407100"), "parameters": [{"ordinal": 0, "name": "source_path", "data_type": "char *"}]},
], strings=[{"address": "0x409300", "function": "main", "value": "payload.exe"}], instructions=[
    {"address": "0x407010", "function": "main", "mnemonic": "CALL", "flow_type": "CALL", "resolved_target": "make_path", "operands": "make_path", "raw_pcode": []},
    {"address": "0x407020", "function": "main", "mnemonic": "CALL", "flow_type": "CALL", "resolved_target": "CreateProcessA", "operands": "CreateProcessA", "raw_pcode": []},
])
parameter_raw["functions"][0]["high_pcode"] = [
    {"id": "0x407008:0", "address": "0x407008", "mnemonic": "COPY", "output": {"id": "unique:0x200:4", "space": "unique", "offset": "0x200", "size": 4}, "inputs": [{"id": "const:0x409300:4", "space": "const", "offset": "0x409300", "size": 4, "kind": "constant", "is_constant": True}]},
    {"id": "0x407010:0", "address": "0x407010", "mnemonic": "CALL", "output": {"id": "register:0x0:4", "space": "register", "offset": "0x0", "size": 4, "kind": "register", "is_register": True}, "inputs": [{"id": "ram:0x407100:4", "space": "ram", "offset": "0x407100", "size": 4}, {"id": "unique:0x200:4", "space": "unique", "offset": "0x200", "size": 4}]},
    {"id": "0x407020:0", "address": "0x407020", "mnemonic": "CALL", "output": None, "inputs": [{"id": "ram:0x500000:4", "space": "ram", "offset": "0x500000", "size": 4}, {"id": "register:0x0:4", "space": "register", "offset": "0x0", "size": 4, "kind": "register", "is_register": True}]},
]
parameter_raw["functions"][0]["high_pcode_complete"] = True
parameter_result = enrich(parameter_raw)
assert parameter_result["pipeline"]["capabilities"]["bounded_interprocedural_parameter_flow"] is True
assert parameter_result["pcode_analysis"]["interprocedural_parameter_bindings"]
assert parameter_result["pcode_analysis"]["interprocedural_parameter_bindings"][0]["callee_parameter"]["name"] == "source_path"
assert parameter_result["pcode_analysis"]["internal_return_uses"]
assert any(edge["kind"] == "flows_to_parameter" for edge in parameter_result["evidence_graph"]["edges"])
constant_percent = parameter_result["pcode_analysis"]["stats"]["constant_origin_percent"]
assert 0.0 <= constant_percent <= 100.0

exporter_source = (ROOT / "ghidra_scripts" / "ExportSemanticDisasm.py").read_text(encoding="utf-8")
assert exporter_source.index("def runtime_support_reasons") < exporter_source.index("def select_deep_analysis_candidates")
# Candidate/exclusion behavior, including the negative thunk case, is exercised
# by tests/test_deep_budget.py rather than inferred from a source-code token.
assert exporter_source.index('function_key in runtime_ids') < exporter_source.index('selected = ranked[:limit]'), \
    "runtime/library filtering must happen before the adaptive High P-code cap"
assert "adaptive_deep_function_limit" in exporter_source
assert "coverage_of_all_functions_percent" in exporter_source
assert "coverage_of_prioritized_candidates_percent" in exporter_source
assert "skipped_priority_functions" in exporter_source
runner_source = (ROOT / "runner" / "run_ghidra_export.py").read_text(encoding="utf-8")
assert '"--pe-metadata-out"' in runner_source
assert '"pe_metadata_output": str(pe_metadata_out)' in runner_source

# -- v12 channel-aware coverage and evidence contracts ----------------------
assert out["finding_instances"] == out["findings"]
session_payload = {
    "schema_version": "fridascope.session.v2",
    "source_schema_version": out["schema_version"],
    "capture_provenance": out["capture_provenance"],
    "engine": out["engine"], "rule_pack": out["rule_pack"], "sample": out["sample"],
    "sample_class": out["sample_class"], "channel_visibility": out["channel_visibility"],
    "analysis_limitations": out["analysis_limitations"], "coverage_verdict": out["coverage_verdict"],
    "rule_assessability": out["rule_assessability"], "behavior_rollups": out["behavior_rollups"],
    "finding_instances": out["finding_instances"], "findings": out["findings"],
    "observables": out["observables"], "breakpoint_candidates": out["breakpoint_candidates"],
    "language_api_index": out["language_api_index"],
}
FridaScopeSessionV2.model_validate(session_payload)
try:
    FridaScopeSessionV2.model_validate({**session_payload, "instructions": out["instructions"]})
except Exception:
    pass
else:
    raise AssertionError("session v2 must reject instructions")
frontend_source = (ROOT / "frontend" / "index.html").read_text(encoding="utf-8")
session_start = frontend_source.index("function exportFridaScope()")
session_export_source = frontend_source[session_start : frontend_source.index("document.addEventListener('keydown'", session_start)]
assert "fridascope.session.v2" in session_export_source and "source_schema_version" in session_export_source
assert "capture_provenance" in session_export_source
assert "rule_pack_content_sha256" in session_export_source and "rule_pack_version" in session_export_source
assert "language_api_index" in session_export_source
assert "instructions:" not in session_export_source
assert out["behavior_rollups"] and out["behavior_rollups"][0]["anchor_finding_id"]
assert out["channel_visibility"]["direct_api_calls"]["parse_integrity"] == "reliable"
assert out["coverage_verdict"]["not_assessable_is_not_ground_truth"] is True
assert all(item.get("group_evidence") for item in out["findings"])
assert all(
    item.get("chain_depth") >= 1 if ":interprocedural:" in item.get("id", "") else item.get("chain_depth") == 0
    for item in out["findings"]
)
instruction_by_address = {item["address"]: item for item in out["instructions"]}
finding_by_id = {item["id"]: item for item in out["findings"]}
for candidate in out["breakpoint_candidates"]:
    instruction = instruction_by_address[candidate["address"]]
    assert candidate.get("function") == instruction.get("function")
    if candidate.get("breakpoint_kind") == "semantic_api":
        anchor = finding_by_id[candidate["anchor_finding_id"]]
        assert candidate["anchor_function"] == anchor["function"]
assert return_finding["evidence_scope"] == "hybrid_partial_parameter"
assert {item["strongest_scope"] for item in return_finding["group_evidence"]} >= {"topology", "return_linked"}

packed_raw = regression_raw([
    fn("entry", "0x410000"), fn("stub_1", "0x410100"), fn("stub_2", "0x410200"),
])
packed_raw["sections"] = [
    {"name": "NPX0", "raw_size": 0, "entropy": 0.0, "characteristic_flags": ["MEM_EXECUTE", "MEM_WRITE"]},
    {"name": "UPX1", "raw_size": 4096, "entropy": 7.89, "characteristic_flags": ["MEM_EXECUTE", "MEM_READ"]},
]
packed_raw["imports"] = [{"name": "LoadLibraryA"}, {"name": "GetProcAddress"}, {"name": "VirtualAlloc"}]
packed_result = enrich(packed_raw)
assert packed_result["sample_class"]["packing"]["status"] == "likely_packed"
assert packed_result["sample_class"]["packing"]["packer_hint"] == "upx_like"
assert packed_result["coverage_verdict"]["overall"] == "low"
assert packed_result["analyst_workflow"]["mode"] == "coverage_limited"
assert any(item["id"] == "packed_code_visibility_low" for item in packed_result["analysis_limitations"])

hidden_functions = [
    fn("resolver_%d" % index, "0x42%04x" % index, ["LoadLibraryExW", "GetProcAddress"])
    for index in range(4)
]
hidden_instructions = []
for index, function in enumerate(hidden_functions):
    hidden_instructions.append({
        "address": "0x43%04x" % index, "function": function["name"], "mnemonic": "CALL",
        "flow_type": "CALL", "resolved_api": "GetProcAddress", "resolved_target": "GetProcAddress",
        "operands": "GetProcAddress", "raw_pcode": [],
    })
    hidden_instructions.append({
        "address": "0x44%04x" % index, "function": function["name"], "mnemonic": "CALL",
        "flow_type": "CALL", "operands": "qword ptr [0x500000]", "raw_pcode": [],
    })
hidden_raw = regression_raw(hidden_functions, instructions=hidden_instructions)
hidden_raw["imports"] = [{"name": "LoadLibraryExW"}, {"name": "GetProcAddress"}]
hidden_result = enrich(hidden_raw)
assert hidden_result["sample_class"]["packing"]["status"] == "not_detected"
assert hidden_result["sample_class"]["api_obfuscation"]["status"] == "likely"
assert hidden_result["channel_visibility"]["direct_api_calls"]["parse_integrity"] == "reliable"
assert hidden_result["channel_visibility"]["direct_api_calls"]["behavioral_coverage"] == "low"
assert next(item for item in hidden_result["rule_assessability"] if item["rule_id"] == "process_injection")["status"] == "not_assessable"
assert next(item for item in hidden_result["rule_assessability"] if item["rule_id"] == "dynamic_api_resolution")["status"] in {"partially_assessable", "assessable"}

runtime_result = enrich(regression_raw([
    fn("try_get_function", "0x450000", ["LoadLibraryExW", "GetProcAddress"]),
    fn("capture_current_context", "0x450100", ["RtlCaptureContext", "RtlVirtualUnwind"]),
]))
assert all(item["code_class"] == "compiler_runtime" for item in runtime_result["functions"])
assert all(item["code_classification"]["sources"] for item in runtime_result["functions"])
assert all(item.get("finding_scope") == "runtime_context" for item in runtime_result["findings"])

resolver_raw = regression_raw([
    fn("resolve_one", "0x460000", ["LoadLibraryA", "GetProcAddress"]),
], strings=[
    {"address": "0x470000", "value": "kernel32.dll", "function": "resolve_one"},
    {"address": "0x470020", "value": "VirtualAllocEx", "function": "resolve_one"},
], instructions=direct_calls("resolve_one", 0x460010, ["LoadLibraryA", "GetProcAddress"]))
resolver_raw["functions"][0]["high_pcode"] = [
    {"id": "0x460010:0", "address": "0x460010", "mnemonic": "CALL", "output": {"id": "def:resolve_one:0x460010:0:register:0:8", "space": "register", "offset": "0x0", "size": 8, "identity_quality": "definition_site", "def_pcode_op": "0x460010:0"}, "inputs": [{"id": "target:LoadLibraryA"}, {"id": "const:0x470000:8", "space": "const", "offset": "0x470000", "size": 8}]},
    {"id": "0x460020:0", "address": "0x460020", "mnemonic": "CALL", "output": None, "inputs": [{"id": "target:GetProcAddress"}, {"id": "def:resolve_one:0x460010:0:register:0:8", "space": "register", "offset": "0x0", "size": 8, "identity_quality": "definition_site", "def_pcode_op": "0x460010:0"}, {"id": "const:0x470020:8", "space": "const", "offset": "0x470020", "size": 8}]},
]
resolver_raw["functions"][0]["high_pcode_complete"] = True
resolver_result = enrich(resolver_raw)
resolution = next(item for item in resolver_result["dynamic_api_resolutions"] if item["procedure"] == "VirtualAllocEx")
assert resolution["module"] == "kernel32.dll"
assert resolution["behavior_evidence_eligible"] is False
assert resolution["invocation_status"] == "not_traced"
assert resolver_result["dynamic_api_invocations"] == []

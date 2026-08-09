#!/usr/bin/env python3
from pathlib import Path
import json
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))
from semantic_enricher import enrich, SCHEMA_VERSION, GUIDANCE
from api_knowledge_base import BEHAVIOR_HINTS, API_KB
from schemas import SemanticDisasmResult

raw = json.loads((ROOT / "examples" / "sample_raw_ghidra.json").read_text())
out = enrich(raw)
SemanticDisasmResult.model_validate(out)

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

# -- Static P-code pipeline ---------------------------------------------------
pipeline = out["pipeline"]
assert pipeline["mode"] == "static_only"
assert pipeline["input_schema_version"] == "ghidra.raw_semantic_export.v3"
assert pipeline["expected_input_schema_version"] == "ghidra.raw_semantic_export.v3"
assert pipeline["capabilities"]["raw_pcode"] is True
assert pipeline["capabilities"]["high_pcode"] is True
assert pipeline["capabilities"]["intraprocedural_origin_tracing"] is True
assert pipeline["capabilities"]["interprocedural_data_flow"] is False
assert pipeline["capabilities"]["dynamic_evidence"] is False
assert not any(stage["status"] == "failed" for stage in pipeline["stages"])

pcode = out["pcode_analysis"]
assert pcode["stats"]["raw_op_count"] == 2
assert pcode["stats"]["high_op_count"] == 3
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
assert 'RAW_SCHEMA_VERSION = "ghidra.raw_semantic_export.v3"' in exporter
assert "getHighFunction" in exporter, "High P-code must come from Ghidra's decompiler result"
assert '"signature": safe(f.getSignature())' in exporter

# Frontend contract: the final renderer must keep CFG fallback and contextual CALL navigation.
frontend = (ROOT / "frontend" / "index.html").read_text(encoding="utf-8")
for token in (
    "layoutIdaGraph", "idaGraphPath", "ida-graph-shell", "getFunctionGraph(fn)",
    "openCallTransitionByElement", "renderCallTransitionCard", "graphReturnToCaller",
    "Why control enters this function", "static evidence, not confirmed runtime intent",
    "exportAICorpus", "/exports/ai-corpus", "AI Corpus — Compact", "AI Corpus — Full Static",
):
    assert token in frontend, "frontend IDA graph/navigation contract missing %r" % token
assert frontend.rfind("function renderGraphView(el)") > frontend.find("function callTransitionForInstruction"), \
    "IDA renderer must be the final renderGraphView override"

print("ok")

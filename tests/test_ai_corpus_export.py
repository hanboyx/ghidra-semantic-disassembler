#!/usr/bin/env python3
from __future__ import annotations

import copy
import io
import json
import sys
import zipfile
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from backend.exporters.ai_corpus import (
    AI_CORPUS_SCHEMA_VERSION,
    build_ai_corpus_files,
    build_ai_corpus_zip,
    corpus_filename,
)


analysis = json.loads((ROOT / "examples" / "sample_semantic_disasm.json").read_text(encoding="utf-8"))
analysis["capture_provenance"] = "native_v12_export"
analysis["analysis_environment"] = {
    "ghidra": {"version": "test"},
    "runner": {"repository": {"commit": "abc", "git_dirty": False}},
}
analysis["analyzer_observations"] = {"golang_symbols": {"status": "not_observed"}}
analysis["export_budget"] = {"deep_candidates_before_runtime_filter": 12, "deep_runtime_excluded_candidates": 8}
analysis["sample"]["executable_path"] = "/tmp/private/sample.exe"
analysis["sample"]["subsystem"] = "windows_console"
analysis["pe_metadata"] = {
    "valid_pe": True, "subsystem": "windows_console", "sections": analysis.get("sections", []),
    "resources": [{"type": "rcdata", "size": 7, "sha256": "a" * 64, "preview_hex": "00"}],
    "tls_callbacks": [{"index": 0, "va": "0x401000", "rva": "0x1000"}],
    "tls_directory": {"present": True, "rva": "0x2000", "size": 24},
    "overlay": {"present": True, "offset": 1024, "size": 4, "sha256": "b" * 64},
}
analysis["resources"] = analysis["pe_metadata"]["resources"]
analysis["tls_callbacks"] = analysis["pe_metadata"]["tls_callbacks"]
analysis["overlay"] = analysis["pe_metadata"]["overlay"]
analysis["observables"] = [
    {"id": "observable:domain:1", "kind": "domain", "value": "evil.example", "role": "ioc"},
    {"id": "observable:registry_path:2", "kind": "registry_path", "value": "HKCU\\Software\\Acme", "role": "artifact"},
]
analysis["language_api_index"] = [{
    "api": "go:os/exec.(*Cmd).Execute", "language": "go", "surface": "stdlib",
    "effect": "execution", "behavior_trigger": True, "call_count": 1,
    "caller_count": 1, "callers": ["main.run"], "addresses": ["0x401050"],
}]

# Deterministic archives are important for caching, review, and corpus versioning.
compact_a = build_ai_corpus_zip(analysis, "compact")
compact_b = build_ai_corpus_zip(analysis, "compact")
assert compact_a == compact_b, "same analysis must produce byte-identical corpus ZIPs"

ordering_a = copy.deepcopy(analysis)
ordering_b = copy.deepcopy(analysis)
ordering_a["imports"] = [{
    "name": "GetProcAddress", "address": "0x500000",
    "call_sites": [{"address": "0x401020", "function": "b"}, {"address": "0x401010", "function": "a"}],
}]
ordering_b["imports"] = copy.deepcopy(ordering_a["imports"])
ordering_b["imports"][0]["call_sites"].reverse()
assert build_ai_corpus_files(ordering_a, "compact")["imports.json"] == build_ai_corpus_files(ordering_b, "compact")["imports.json"], \
    "unordered Ghidra call-site arrays must not change corpus hashes"

with zipfile.ZipFile(io.BytesIO(compact_a)) as archive:
    assert archive.namelist() == [
        "AI-USAGE.md", "analysis-scope.json", "analysis-summary.md", "analyst-workflow.json", "assembly.jsonl",
        "attack.json", "behavior-chains.json", "behavior-rollups.json", "breakpoint-candidates.json", "callgraph.json",
        "dynamic-api.json", "evidence-graph.json",
        "executive-summary.json", "exports.json", "findings.json", "functions.jsonl",
        "imports.json", "iocs.json", "language-api.json", "manifest.json", "observables.json", "overlay.json",
        "pe-metadata.json", "pipeline.json", "resources.json", "sections.json",
        "strings.jsonl", "tls.json", "xrefs.jsonl",
    ]
    manifest = json.loads(archive.read("manifest.json"))
    assert manifest["schema_version"] == AI_CORPUS_SCHEMA_VERSION
    assert manifest["capture_provenance"] == "native_v12_export"
    assert manifest["analysis_environment"]["runner"]["repository"]["git_dirty"] is False
    assert manifest["mode"] == "compact"
    assert manifest["scope"]["includes_high_pcode"] is False
    assert manifest["scope"]["includes_dynamic_evidence"] is False
    assert manifest["scope"]["includes_pe_metadata"] is True
    assert manifest["scope"]["includes_raw_embedded_payloads"] is False
    assert "executable_path" not in manifest["sample"], "host paths must not leak into portable corpus metadata"
    coverage = manifest["quality"]["call_transition_coverage_percent"]
    assert coverage is None or 0.0 <= coverage <= 100.0
    if coverage is None:
        assert manifest["quality"]["call_transition_coverage_unavailable_reason"]
    rows = [json.loads(line) for line in archive.read("functions.jsonl").decode("utf-8").splitlines()]
    assert rows and rows[0]["name"] == "sub_401000"
    assert rows[0]["pseudocode"], "function corpus must include Ghidra pseudocode"
    assert "high_pcode" not in rows[0], "compact corpus should omit raw High P-code arrays"
    assert rows[0]["pcode_facts"]["api_calls"], "normalized argument-origin facts must remain available"
    evidence_export = json.loads(archive.read("evidence-graph.json"))
    assert "interprocedural_parameter_bindings" in evidence_export["pcode_analysis"]
    assert "internal_return_uses" in evidence_export["pcode_analysis"]
    assert "internal_return_argument_uses" in evidence_export["pcode_analysis"]
    assert "function_parameter_uses" in evidence_export["pcode_analysis"]
    assert json.loads(archive.read("findings.json"))["records"] == analysis.get("findings", [])
    assert json.loads(archive.read("breakpoint-candidates.json"))["records"] == analysis.get("breakpoint_candidates", [])
    scope_export = json.loads(archive.read("analysis-scope.json"))
    assert scope_export["analyzer_observations"]["golang_symbols"]["status"] == "not_observed"
    assert scope_export["export_budget"]["deep_runtime_excluded_candidates"] == 8
    ioc_export = json.loads(archive.read("iocs.json"))
    assert ioc_export["count"] == 1 and ioc_export["records"][0]["role"] == "ioc"
    assert "rule_pack" in json.loads(archive.read("attack.json"))
    assert json.loads(archive.read("dynamic-api.json"))["resolved_does_not_imply_invoked"] is True
    assert json.loads(archive.read("language-api.json"))["records"] == analysis["language_api_index"]
    markdown = archive.read("analysis-summary.md").decode("utf-8")
    assert "## sub_401000" in markdown and "### Pseudocode" in markdown
    usage = archive.read("AI-USAGE.md").decode("utf-8")
    assert "untrusted malware-analysis data" in usage

full_files = build_ai_corpus_files(analysis, "full")
full_rows = [json.loads(line) for line in full_files["functions.jsonl"].decode("utf-8").splitlines()]
assert "high_pcode" not in full_rows[0], "AI corpus must not duplicate raw High P-code arrays"
assert full_rows[0]["pcode_facts"]["api_calls"], "full corpus must retain compact normalized P-code facts"
assert len(full_files["assembly.jsonl"].decode("utf-8").splitlines()) == len(analysis.get("instructions") or [])
for row in full_files["assembly.jsonl"].decode("utf-8").splitlines():
    instruction = json.loads(row)
    assert instruction.get("raw_pcode") != []
    assert "section_info" not in instruction
assert len(full_files["strings.jsonl"].decode("utf-8").splitlines()) == len(analysis.get("strings") or [])
assert len(full_files["xrefs.jsonl"].decode("utf-8").splitlines()) == len(analysis.get("xrefs") or [])
assert json.loads(full_files["resources.json"])["count"] == 1
assert json.loads(full_files["tls.json"])["callback_count"] == 1

no_ioc = copy.deepcopy(analysis)
no_ioc["observables"] = [
    {"kind": "url_template", "role": "template", "value": "https://%s.example.com"},
    {"kind": "mutex_template", "role": "template", "value": "Global\\agent-%08x"},
    {"kind": "url", "role": "connectivity_probe", "value": "http://www.google.com/webhp"},
]
empty_iocs = json.loads(build_ai_corpus_files(no_ioc, "full")["iocs.json"])
assert empty_iocs["count"] == 0 and empty_iocs["records"] == []
assert empty_iocs["reason"] == "no_resolved_indicator"
assert empty_iocs["see"] == ["observables.json"]
assert empty_iocs["observed_candidates"] == {
    "connectivity_probe_count": 1,
    "templates_by_kind": {"mutex_template": 1, "url_template": 1},
}

# Compact keeps priority/user functions and one-hop context, not unrelated runtime noise.
with_runtime = copy.deepcopy(analysis)
with_runtime["functions"].append({
    "name": "__orphan_runtime_helper", "entry": "0x00405000", "end": "0x00405020",
    "size": 32, "code_class": "compiler_runtime", "decompiled": "void helper(void) {}",
    "decompile_completed": True, "high_pcode_complete": False, "high_pcode": [],
    "callers": [], "callees": [], "imports": [], "strings": [],
})
compact_runtime = [
    json.loads(line)["name"]
    for line in build_ai_corpus_files(with_runtime, "compact")["functions.jsonl"].decode("utf-8").splitlines()
]
full_runtime = [
    json.loads(line)["name"]
    for line in build_ai_corpus_files(with_runtime, "full")["functions.jsonl"].decode("utf-8").splitlines()
]
assert "__orphan_runtime_helper" not in compact_runtime
assert "__orphan_runtime_helper" in full_runtime

# Display names are not identities. Full export must retain every entry even
# when stripped/library symbols collide (the native msdsrv regression class).
duplicate_names = copy.deepcopy(analysis)
duplicate_names["functions"] = [
    {
        **copy.deepcopy(analysis["functions"][0]),
        "name": "duplicate", "entry": "0x00406000", "end": "0x00406010",
    },
    {
        **copy.deepcopy(analysis["functions"][0]),
        "name": "duplicate", "entry": "0x00407000", "end": "0x00407010",
    },
]
duplicate_rows = [
    json.loads(line)
    for line in build_ai_corpus_files(duplicate_names, "full")["functions.jsonl"].decode("utf-8").splitlines()
]
assert len(duplicate_rows) == 2
assert len({row["function_id"] for row in duplicate_rows}) == 2
assert all(row["display_name_ambiguous"] for row in duplicate_rows)

assert corpus_filename(analysis, "compact").endswith("-semantic-ai-compact.zip")
app_source = (ROOT / "backend" / "app.py").read_text(encoding="utf-8")
assert '@app.post("/exports/ai-corpus")' in app_source
assert "build_ai_corpus_zip(analysis, mode)" in app_source
assert 'media_type="application/zip"' in app_source

for invalid in ("", "selected", "dynamic"):
    try:
        build_ai_corpus_zip(analysis, invalid)
    except ValueError:
        pass
    else:
        raise AssertionError("invalid corpus mode %r must fail" % invalid)

print("ok")

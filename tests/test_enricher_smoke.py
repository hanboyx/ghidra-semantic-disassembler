#!/usr/bin/env python3
from pathlib import Path
import json
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))
from semantic_enricher import enrich, SCHEMA_VERSION

raw = json.loads((ROOT / "examples" / "sample_raw_ghidra.json").read_text())
out = enrich(raw)

# ── Schema version ────────────────────────────────────────────────────────────
# README and docs/FRIDASCOPE_INTEGRATION.md both claimed v3 while the code
# emitted v7. docs/SCHEMA.md is now the only prose copy, pinned to the constant.
assert out["schema_version"] == SCHEMA_VERSION, "emitted schema_version must be the constant"
schema_doc = (ROOT / "docs" / "SCHEMA.md").read_text(encoding="utf-8")
assert SCHEMA_VERSION in schema_doc, \
    "docs/SCHEMA.md must document the current %s" % SCHEMA_VERSION
for stale in (ROOT / "README.md", ROOT / "docs" / "FRIDASCOPE_INTEGRATION.md"):
    text = stale.read_text(encoding="utf-8")
    for hit in re.findall(r"fridascope\.semantic_disasm\.v\d+", text):
        assert hit == SCHEMA_VERSION, \
            "%s names %s but the code emits %s" % (stale.name, hit, SCHEMA_VERSION)

assert out["findings"], "expected at least one finding"
assert out["findings"][0]["behavior"] == "Dynamic API Resolution"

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

# ── Exporter contract ─────────────────────────────────────────────────────────
# ExportSemanticDisasm.py only runs inside Ghidra, so guard its side of the
# contract statically: the enricher above is useless if this stops being emitted.
exporter = (ROOT / "ghidra_scripts" / "ExportSemanticDisasm.py").read_text(encoding="utf-8")
for field in ("entry_point", "entry_function"):
    assert re.search(r'm\["%s"\]\s*=' % field, exporter), \
        "ExportSemanticDisasm.py must emit sample.%s" % field

print("ok")

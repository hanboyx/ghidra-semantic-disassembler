#!/usr/bin/env python3
from pathlib import Path
import json
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))
from semantic_enricher import enrich

raw = json.loads((ROOT / "examples" / "sample_raw_ghidra.json").read_text())
out = enrich(raw)
assert out["findings"], "expected at least one finding"
assert out["findings"][0]["behavior"] == "Dynamic API Resolution"

graph = out["interprocedural_graph"]
assert graph["nodes"], "expected interprocedural_graph nodes"
assert graph["edges"], "expected interprocedural_graph edges"
assert any(n["kind"] == "function" for n in graph["nodes"]), "expected at least one function node"
assert any(n["kind"] == "api" for n in graph["nodes"]), "expected at least one api node"
assert any(e["kind"] == "call_api" and e["addresses"] for e in graph["edges"]), \
    "expected at least one call_api edge with a call-site address"
assert "entry_node" in graph, "expected entry_node to be resolved"
assert "exit_api_count" in graph["stats"] and "exit_reachable_count" in graph["stats"]
print("ok")

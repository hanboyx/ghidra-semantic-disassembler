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

# Deterministic archives are important for caching, review, and corpus versioning.
compact_a = build_ai_corpus_zip(analysis, "compact")
compact_b = build_ai_corpus_zip(analysis, "compact")
assert compact_a == compact_b, "same analysis must produce byte-identical corpus ZIPs"

with zipfile.ZipFile(io.BytesIO(compact_a)) as archive:
    assert archive.namelist() == [
        "AI-USAGE.md", "analysis-summary.md", "callgraph.json",
        "evidence-graph.json", "functions.jsonl", "manifest.json",
    ]
    manifest = json.loads(archive.read("manifest.json"))
    assert manifest["schema_version"] == AI_CORPUS_SCHEMA_VERSION
    assert manifest["mode"] == "compact"
    assert manifest["scope"]["includes_high_pcode"] is False
    assert manifest["scope"]["includes_dynamic_evidence"] is False
    rows = [json.loads(line) for line in archive.read("functions.jsonl").decode("utf-8").splitlines()]
    assert rows and rows[0]["name"] == "sub_401000"
    assert rows[0]["pseudocode"], "function corpus must include Ghidra pseudocode"
    assert "high_pcode" not in rows[0], "compact corpus should omit raw High P-code arrays"
    assert rows[0]["pcode_facts"]["api_calls"], "normalized argument-origin facts must remain available"
    markdown = archive.read("analysis-summary.md").decode("utf-8")
    assert "## sub_401000" in markdown and "### Pseudocode" in markdown
    usage = archive.read("AI-USAGE.md").decode("utf-8")
    assert "untrusted malware-analysis data" in usage

full_files = build_ai_corpus_files(analysis, "full")
full_rows = [json.loads(line) for line in full_files["functions.jsonl"].decode("utf-8").splitlines()]
assert "high_pcode" in full_rows[0] and full_rows[0]["high_pcode"], \
    "full corpus must retain exported High P-code"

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

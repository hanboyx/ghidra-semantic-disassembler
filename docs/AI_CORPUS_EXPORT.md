# AI analysis corpus export

The AI corpus exporter packages an enriched static-analysis result for use with
model-assisted analysis and retrieval pipelines. It does not call, upload to,
or depend on an AI service.

**Corpus schema:** `ghidra.semantic_ai_corpus.v1`

## Export modes

- `compact` includes finding-bearing and user-code functions, analyst-path
  functions, and their one-hop internal call neighbors. It keeps normalized
  P-code facts but omits raw High P-code arrays.
- `full` includes every exported function and its High P-code array. This can be
  substantially larger and is intended for offline indexing or archival use.

Dynamic traces and memory dumps are not included in either mode.

## Archive layout

```text
sample-semantic-ai-compact.zip
|-- manifest.json
|-- functions.jsonl
|-- callgraph.json
|-- evidence-graph.json
|-- analysis-summary.md
`-- AI-USAGE.md
```

`functions.jsonl` is the primary machine-readable corpus. Each line represents
one function with its pseudocode, address range, decompiler-quality flags,
callers/callees, call-transition explanations, API/P-code facts, findings,
strings, CFG, and selected instruction evidence.

`analysis-summary.md` is a directly readable function-by-function pseudocode
report. `callgraph.json` and `evidence-graph.json` preserve relationships that
would be lost in a pseudocode-only export.

`manifest.json` records the source schema, selected scope, file hashes, and
quality measurements such as decompile, High P-code, truncation, and explained
call-transition coverage.

## UI

Load or run an analysis, open **Export**, then choose:

- **AI Corpus — Compact (.zip)**
- **AI Corpus — Full Static (.zip)**

The UI sends the already enriched JSON to the local
`POST /exports/ai-corpus?mode=compact|full` endpoint and downloads the returned
ZIP. Nothing is sent to an external service.

## CLI

```powershell
python backend/exporters/ai_corpus.py `
  --input examples/sample_semantic_disasm.json `
  --output sample-semantic-ai-compact.zip `
  --mode compact
```

Use `--mode full` to retain all functions and raw High P-code arrays.

## API

```http
POST /exports/ai-corpus?mode=compact
Content-Type: application/json

{ enriched semantic_disasm JSON }
```

The response is `application/zip`. Invalid modes or input without `functions[]`
return HTTP 422.

## Determinism and safety

Files are ordered, JSON keys are stable, ZIP entry timestamps are fixed, and
each manifest file entry carries a SHA-256 hash. The same input and mode produce
a byte-identical archive.

Pseudocode, symbols, and strings may contain attacker-controlled content.
`AI-USAGE.md` instructs consumers to treat all such content as untrusted data,
separate direct evidence from inference, and cite function names and virtual
addresses for important claims.

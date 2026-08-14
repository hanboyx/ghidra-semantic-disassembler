# AI analysis corpus export

The AI corpus exporter packages an enriched static-analysis result for use with
model-assisted analysis and retrieval pipelines. It does not call, upload to,
or depend on an AI service.

**Corpus schema:** `ghidra.semantic_ai_corpus.v5`

## Export modes

- `compact` includes finding-bearing and user-code functions, analyst-path
  functions, and their one-hop internal call neighbors. It keeps available
  normalized evidence but omits raw High P-code arrays.
- `full` includes every exported function and its available compact semantic
  facts. Raw High P-code arrays are intentionally not duplicated into corpus
  records.

Dynamic traces and memory dumps are not included in either mode.

Both modes preserve compact `internal_calls`,
`interprocedural_parameter_bindings`, `function_parameter_uses`, and
`internal_return_uses`, and `internal_return_argument_uses` when the
static-pcode-v5 pipeline recovered them. These are bounded static bindings, not
dynamic observations or whole-program symbolic execution.

## Archive layout

```text
sample-semantic-ai-compact.zip
|-- manifest.json
|-- pe-metadata.json
|-- sections.json
|-- imports.json
|-- language-api.json
|-- exports.json
|-- resources.json
|-- tls.json
|-- overlay.json
|-- functions.jsonl
|-- assembly.jsonl
|-- strings.jsonl
|-- xrefs.jsonl
|-- callgraph.json
|-- evidence-graph.json
|-- analysis-scope.json
|-- dynamic-api.json
|-- findings.json
|-- behavior-rollups.json
|-- breakpoint-candidates.json
|-- analysis-summary.md
`-- AI-USAGE.md
```

`functions.jsonl` is the primary machine-readable corpus. Each line represents
one function with its pseudocode, address range, decompiler-quality flags,
callers/callees, call-transition explanations, API/evidence facts, findings,
strings, CFG, and selected instruction evidence.

`pe-metadata.json` contains architecture, ImageBase, EntryPoint, subsystem,
header timestamp, COFF/DLL flags, checksum, section summaries, TLS directory,
resource inventory, certificate-table metadata, and overlay facts. Dedicated
section/import/export/resource/TLS/overlay files make those tables easier to
retrieve without loading the function corpus. `strings.jsonl` preserves string
records and their available XREF ownership; `xrefs.jsonl` preserves the global
cross-reference table; `assembly.jsonl` is the instruction stream.

`language-api.json` contains direct user-code boundaries into recognized
language libraries, currently Go stdlib calls. Construction-only observations
remain visible but are explicitly marked `behavior_trigger: false`; internal
stdlib-to-stdlib calls are excluded.

In `full` mode all exported strings, XREFs, and instructions are included. In
`compact` mode those three streams are restricted to selected functions and
high-signal instructions; `manifest.scope` records total and included counts so
the reduction is explicit. PE structure tables remain complete in both modes.

`analysis-summary.md` is a directly readable function-by-function pseudocode
report. `callgraph.json` and `evidence-graph.json` preserve relationships that
would be lost in a pseudocode-only export.

`manifest.json` records the source schema, selected scope, file hashes, and
quality measurements such as decompile, available P-code, truncation, and explained
call-transition coverage.

Only `full` corpus v5 is accepted by the behavior benchmark. Compact mode is a
filtered retrieval view and cannot satisfy assembly-backed invariants.

`analysis-scope.json` preserves channel visibility, limitations, observed rule
assessability, and the coverage verdict. `dynamic-api.json` separates resolver
telemetry from proven indirect invocation; resolved names are not behavior
evidence by themselves. `findings.json` contains site-level instances and
`behavior-rollups.json` contains resource/topology-bounded analyst rollups.

`observables.json` contains all extracted static observables. `iocs.json` is a
table containing only observables whose `role` is `ioc`; artifacts such as user
agents, registry paths, file paths, and candidate encoded blobs remain solely
in `observables.json`. Observable roles also distinguish `template` and
`connectivity_probe`; consumers should not promote those rows to IOC without
runtime resolution/context. Dual-use services remain `role: ioc` and carry
`dual_use_service: true` so common hosting, social, and messaging infrastructure
is not silently suppressed. When the resolved IOC subset is empty, `iocs.json`
uses `reason: no_resolved_indicator` and summarizes unresolved candidates.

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

Use `--mode full` to retain all functions and their compact semantic evidence.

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

Host-local fields such as `sample.executable_path` are excluded from the corpus
manifest. Embedded resources and the file overlay are not copied as raw
payloads: only size, SHA-256, entropy, location, and a bounded 64-byte hex
preview are exported. A PE compile timestamp is an untrusted header claim and
may have been forged.

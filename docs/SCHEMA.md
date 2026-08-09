# Output schema

The version string is defined once, as `SCHEMA_VERSION` in
`backend/semantic_enricher.py`, and emitted as the `schema_version` field of
every result document. This file is the human-readable side of that constant;
`tests/test_enricher_smoke.py` fails if the two drift apart.

**Current: `fridascope.semantic_disasm.v9`**

Bump the version on any change that removes or renames a field, or changes the
meaning of an existing one. Adding new fields is additive and does not need a
bump.

## History

| Version | Change |
|---|---|
| v6 | Baseline of the first tagged build (`v1.0`). |
| v7 | Interprocedural graph added (`v3-interprocedural-graph`). |
| v8 | `frida_watchers` replaced by `behavior_hints` (tool-neutral categories). |
| v9 | Static pipeline metadata, normalized P-code analysis, and a provenance-bearing evidence graph added. The Ghidra raw export advances to `ghidra.raw_semantic_export.v3`. |

> The unmerged `feat/copilot-simplified-graph` branch also labels itself v8, for
> a different shape. Its dominator-tree and SESE-group output is purely additive;
> the seven `interprocedural_graph` exit-path fields it removes are an unrelated
> regression. When that branch is merged those fields should be restored and it
> should not re-bump — v8 means what this table says.

## Notes for consumers

- All addresses are absolute virtual addresses, formatted as `0x...` strings.
  `sample.image_base` gives the image base, so a runtime module offset maps back
  with `virtual_address = image_base + module_offset`.
- `sample.entry_point` and `sample.entry_function` come from Ghidra's external
  entry point. The enricher's entry-route builder reads them first and only
  falls back to guessing from function names when they are absent.
- Findings carry a `confidence_reason`. Low-severity findings may rest on the
  mere presence of an API; they should not be reported as confirmed malicious
  behaviour without dynamic evidence.
- This service names no other tool's files. Behaviour routing is expressed as
  the tool-neutral categories documented alongside `BEHAVIOR_HINTS` in
  `backend/api_knowledge_base.py`; a consumer maps those to whatever it runs.

## Raw Ghidra export v3

`ghidra.raw_semantic_export.v3` adds two complementary P-code views:

- Each instruction may carry `raw_pcode`, preserving the operations emitted
  directly for that machine instruction.
- Each function may carry `high_pcode`, its recovered parameters, and the
  `decompile_completed` / `high_pcode_complete` quality flags. High P-code
  varnodes expose stable IDs, address-space information, size, storage kind,
  and High Variable names and types when Ghidra can recover them.

The exporter caps High P-code at 25,000 operations per function. Consumers must
check `high_pcode_complete`; a false value means that a function was truncated
or could not be fully decompiled.

## v9 static-analysis fields

- `pipeline` records the ordered stages, their status and metrics, and explicit
  capability flags. Its mode is `static_only`; `dynamic_evidence` and
  `interprocedural_data_flow` are currently false.
- `pcode_analysis.api_calls` associates a resolved API call site with High
  P-code argument varnodes. `origins` contains locally traced value sources and
  `definition_trace` records the P-code operations followed to reach them.
  `call_result` origins identify when a previous resolved API return value feeds
  a later call argument without claiming undocumented side effects.
- `pcode_analysis.shared_value_evidence` reports when the same locally traced
  source reaches more than one API argument. This is evidence of value reuse,
  not proof of execution order or mutation.
- `evidence_graph` provides compact `function`, `api_call`, `value_origin`, and
  `finding` nodes. `contains`, `passed_as_argument`, and `supports` edges retain
  provenance instead of turning inference into a confirmed claim.
- `call_transitions` explains internal `CALL`/tail-`JMP` navigation. Each item
  records caller, callee, call site, return site, a bounded purpose statement,
  the evidence used for that statement, confidence, and analyst guidance. The
  same object is attached to its instruction and to the caller/callee function
  detail maps so the Graph UI can preserve context while navigating.

Origin tracing in v9 is deliberately intraprocedural. It follows transparent
SSA operations such as `COPY`, `CAST`, `PTRADD`, and `LOAD`; API side effects,
buffer mutation, control-flow feasibility, and cross-function value flow are
not yet inferred.

## AI corpus derivative

The optional ZIP export uses its own additive contract,
`ghidra.semantic_ai_corpus.v1`, rather than changing the semantic result shape.
See `docs/AI_CORPUS_EXPORT.md`. The corpus is a deterministic derivative of the
v9 static result and contains no dynamic evidence or automatic AI upload.

# Output schema

The version string is defined once, as `SCHEMA_VERSION` in
`backend/semantic_enricher.py`, and emitted as the `schema_version` field of
every result document. This file is the human-readable side of that constant;
`tests/test_enricher_smoke.py` fails if the two drift apart.

**Current: `fridascope.semantic_disasm.v8`**

Bump the version on any change that removes or renames a field, or changes the
meaning of an existing one. Adding new fields is additive and does not need a
bump.

## History

| Version | Change |
|---|---|
| v6 | Baseline of the first tagged build (`v1.0`). |
| v7 | Interprocedural graph added (`v3-interprocedural-graph`). |
| v8 | `frida_watchers` replaced by `behavior_hints` (tool-neutral categories). |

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

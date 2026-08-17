# PR-A measurement contract

PR-A changes measurement, transport, and navigation metadata. It does not
change behavior detection. The frozen finding tuple is:

```text
(id, rule_id, severity, confidence, function, sorted(addresses), evidence_scope)
```

The five captured v12 samples are recorded in
`benchmarks/golden/v12-finding-tuples.json`. A change to any frozen field is a
golden mismatch. `finding_scope`, `anchor_function`, `chain_depth`, and coverage
metadata are deliberately not frozen because PR-A corrects those fields.

## Artifact boundaries

- `fridascope.semantic_disasm.v12` is the complete semantic result.
- `ghidra.semantic_ai_corpus.v5` in `full` mode is a lossless benchmark view of
  the required evidence channels. Corpus v5 adds `breakpoint-candidates.json`.
- `fridascope.session.v2` is a bounded UI/navigation projection. It records
  `source_schema_version`, scope, findings, rollups, observables, and navigation
  candidates. It deliberately excludes instructions and is never benchmark
  input.
- Compact corpora are retrieval views and are never benchmark input.

The benchmark rejects documents that merely claim semantic v12 but omit
required fields. These are reported in `incomplete_results`, separately from
missing and stale artifacts.

## Breakpoint invariants

| `breakpoint_kind` | Invariant |
| --- | --- |
| `semantic_api` | Address is a real CALL or unconditional tail-JMP; conditional branches are invalid even if a referenced successor contains the API. `function` is the instruction owner; `anchor_function` and `anchor_finding_id` identify the finding root. |
| `entry_point` | Address is a function entry or the PE entry point. |
| `main_transition`, `itinerary_call` | Address is a real CALL or unconditional tail-JMP and does not require a finding anchor. |
| `unresolved_control_transfer` | Address is an unresolved CALL or unconditional tail-JMP with no static target. |
| `tls_callback` | Address is a function entry. |

`chain_depth` is `0` for local findings and local value links, and at least `1`
for bounded interprocedural findings and links.

Raw instructions separate `control_transfer_target` from
`data_reference_targets`. The deprecated `resolved_target` alias mirrors only
the control-transfer target; PUSH/MOV/LEA and conditional-branch references
remain navigable data and can never become API-call/breakpoint evidence.

## Invariant test contract

An invariant is incomplete unless its test suite contains a minimal valid
fixture and a minimal invalid fixture. A production regression is added when a
false negative reaches a native corpus. In particular, RAAS `0x00407627` and
msdsrv `0x00402535`/`0x00402565` are permanent negative fixtures: all are
conditional jumps and must fail the semantic API breakpoint invariant.

Validators must consume the semantic property itself (instruction mnemonic and
transfer kind), not a proxy such as a version string, substring in `FlowType`,
or mere reference presence.

## Reproducible raw capture

`benchmarks/raw_capture/capture.ps1` creates hash-pinned raw Ghidra exports, PE
sidecars, semantic JSON, and full corpus v5 for the configured native cases. The
current `samples/` directory does not contain the original binaries or raw
exports, so the repository does not claim those files were archived. Existing
trusted corpus v4 + session pairs can be upgraded once for PR-A baseline
measurement with `benchmarks/tools/upgrade_corpus_v4_capture.py`; that tool is
not a benchmark loader.

## Wave-closure provenance gate

Native enrichment emits `capture_provenance: native_v12_export`. The one-time
migration tool emits `trusted_full_v4_plus_session_capture`. Migrated captures
are valid for stable before/after delta measurement, but never for wave
closure. Run the mechanical gate with `python -m backend.benchmark ...
--closure-check`.

`wave_closure.eligible` is true only when every configured case is present,
complete, native, golden-clean, and passes its benchmark thresholds.

The current closure model is additive and has two mechanical milestones:

- `native_core_eligible`: the replaceable native behavior/coverage capability
  profile and the Go positive/negative control profile both pass.
- `wave_closure_eligible`: native core passes and the three clean MSVC controls
  also pass.

The aggregate gate is defined by `benchmarks/closure-plan.json` and evaluated by
`benchmarks/closure_gate.py`. It does not weaken the original MSVC commitment.
Suite cases carry capability tags, so an external malware sample may be replaced
without changing the measured axis. Closure contribution still requires a full
SHA-256, native capture provenance and a clean recorded Git tree.

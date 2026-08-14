# Output schema

The version string is defined once, as `SCHEMA_VERSION` in
`backend/semantic_enricher.py`, and emitted as the `schema_version` field of
every result document. This file is the human-readable side of that constant;
`tests/test_enricher_smoke.py` fails if the two drift apart.

**Current: `fridascope.semantic_disasm.v12`**

## v12 channel-aware evidence changes

- `sample_class`, `channel_visibility`, `analysis_limitations`, and
  `coverage_verdict` separate parse integrity from behavioral coverage. A
  correctly parsed import table may still have low behavioral coverage when a
  sample resolves APIs dynamically.
- `sample_class.toolchain` is a multi-signal assessment. For Go, validated
  pclntab headers and build-ID/build-info metadata are combined with recovered runtime and
  package-qualified function names; a generic `go` string is not sufficient.
  Go samples conservatively report `direct_api_calls` and `plaintext_strings`
  behavioral coverage as `low` until syscall/lazy-DLL invocation and
  length-prefixed string recovery exist. The ABI subrecord marks parameter
  recovery as limited when register-based or mixed Go ABI is possible.
- `go_named_library_calls` is separate from import visibility. It reports
  direct user-code calls into named Go standard-library behavior boundaries.
  `language_api_index` retains both construction-only observations and
  effect-bearing calls without deep-analyzing or indexing stdlib internals.
  `os/exec.Command` and `net/http.NewRequest` are construction-only;
  `(*Cmd).Run/Start/Output`, `(*Client).Do`, package request helpers, and
  `os.WriteFile` can satisfy dedicated Go rules. Generic syscall dispatch is
  recorded but cannot produce a finding until its number or target is proven.
- `rule_assessability` evaluates versioned evidence profiles per rule. It is an
  observed engine result, never a replacement for benchmark ground truth.
  High-value rules declare profiles explicitly: string-dependent rules require
  plaintext-string visibility, process discovery distinguishes direct from
  resolved CFG evidence, and VEH requires instruction semantics. The benchmark
  reports full and partial assessability recall independently.
- `finding_instances` is the canonical site-level list; `findings` remains a
  compatibility alias. `behavior_rollups` preserves one anchor plus bounded,
  resource-aware `additional_sites` without deleting instances.
- Benchmark duplication is semantic rather than cardinality based. It reports
  `behavior_presence`, `instances_per_rule`, `sites_per_rule`, and
  `rollups_per_rule` separately. `exact_duplicate_count` only counts repeated
  `(rule, function, addresses, evidence_scope)` instances; optional
  per-rule `max_sites_per_rule` budgets produce a separate `noise_excess`.
- `findings[].group_evidence` uses stable rule-group IDs and records direct,
  topology, parameter-linked, and return-linked evidence independently.
  `evidence_scope` is now a derived summary and may be
  `hybrid_partial_parameter`; the v11 value is retained in
  `legacy_evidence_scope`.
- `dynamic_api_resolutions` records plaintext/ordinal resolver telemetry.
  Resolution is explicitly ineligible as behavior evidence until the returned
  pointer is connected to an indirect call; `dynamic_api_invocations` remains
  empty when that proof is unavailable.
- `code_classification` records multi-signal provenance and confidence for
  runtime/library filtering instead of exposing only a class label.
- `analysis_environment` records Ghidra/JDK versions, post-analysis
  configuration, runner timing, Git revision/dirty state, and hashes for the
  launcher, exporter and rule-pack source. Portable corpus export strips host
  paths and dirty-file names while preserving hashes and status counts.
- `analyzer_observations` records evidence such as recovered Go runtime/user
  symbols. It is deliberately separate from `configured_analyzers`: enabled
  configuration is not proof that an analyzer completed successfully.
- `analyzer_outcomes` records completion, unsupported-version and failure
  diagnostics. `symbol_recovery` combines those outcomes with observed naming;
  an unsupported/failed language analyzer takes precedence over names recovered
  through DWARF or another channel.
- `channel_visibility.resource_reference_xrefs` and the
  `ghidra_analyzer_failures` limitation expose optional analyzer failures while
  keeping the independent bounded PE resource inventory available.
- `analysis_environment.runner.raw_cache` records the authenticated cache key,
  hit/store state and schema. Cache identity includes the telemetry parser as
  well as native exporter dependencies, preventing stale analyzer outcomes.
- `export_budget` reports `deep_candidates_before_runtime_filter`,
  `deep_runtime_excluded_candidates`, and `runtime_support_function_count` so
  Go budget selection can be measured rather than inferred.

## v11 deterministic-origin changes

- Raw Ghidra export advances to `ghidra.raw_semantic_export.v4`.
- Raw instructions expose `control_transfer_target` separately from
  `data_reference_targets`; `resolved_target` is a deprecated compatibility
  alias for the former and never carries conditional-branch/data references.
- Varnode IDs prefer function-scoped definition sites over transient AST IDs.
- Explicit `global_data`, definition-site-backed `stack_local`, and fail-closed
  `identity_collisions` replace ambiguous storage-only identity.
- Shared-value evidence carries its complete origin and is explicitly marked
  `experimental_bounded_static`.
- Stack/frame-pointer registers and anonymous input-register SSA values are
  execution context, not semantic origins, and are excluded from shared-value
  and parameter-link evidence. Named HighSymbol parameters remain eligible.
- The benchmark verifies finding evidence and semantic breakpoint candidates
  against the actual instruction CALL/JMP address, function, and API, and
  rejects parameter-evidence attribution leakage.

## v10 evidence-correctness changes

- `findings[].evidence_calls` contains real instruction/High-P-code call sites only.
  Function-entry import/decompiler evidence is exposed as `evidence_mentions` and
  must never be used as a breakpoint.
- `executive_summary.top_behaviors` is a behavior rollup with `finding_count`,
  `function_count`, `max_severity`, `max_confidence`, and `finding_ids`.
- High-P-code varnode identities carry SSA/definition/high-symbol provenance.
  Pure numeric constants and unversioned register storage cannot establish a
  shared-value or interprocedural parameter link.
- Definition-site identities are preferred over decompiler AST IDs and are
  scoped by function name plus entry address. Global RAM addresses are stable
  `global_data` origins; stack slots are `stack_local` evidence only when tied
  to a concrete definition site. If one legacy/malformed ID describes multiple
  semantic identities inside a function, `pcode_analysis.identity_collisions`
  reports it and the value is excluded from shared/parameter evidence.
- Compiler-runtime findings use `finding_scope: runtime_context`, severity
  `info`, and are excluded from behavior rollups.
- Consumers migrating from v9 must treat `top_behaviors` as objects and use
  `navigation_addresses`/`evidence_mentions` only for navigation, never for
  breakpoint creation.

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
| v10 | SSA/definition-aware origin identities, non-trivial interprocedural links, call-site-only breakpoint evidence, runtime-context findings, and deduplicated behavior rollups. |
| v11 | Deterministic function/def-site varnode IDs, stack/global origin classes, identity-collision fail-closed behavior, and stronger benchmark invariants. Raw export advances to v4. |
| v12 | Channel-aware coverage and rule assessability, group-level evidence, instance/rollup separation, provenance-bearing runtime classification, and resolution-without-invocation telemetry. |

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
- API call evidence is control-flow aware. Resolved targets on MOV/LEA/data
  references and Ghidra string/data labels are excluded from `api_index`.
  Decompiler-text mentions remain in `api_mentions` and cannot satisfy a
  behavior rule without a resolved function-call summary or instruction call.
- Go standard-library ownership and API semantics are intentionally orthogonal:
  a stdlib callee remains `compiler_runtime` for budget/noise control, while
  its direct call site in user code may carry `language_api` evidence. Calls
  originating inside runtime/stdlib code are never promoted through this path.
- Findings composed across functions use group-level evidence and a derived
  `evidence_scope` such as `hybrid_partial_parameter`,
  `bounded_interprocedural_topology` or
  `bounded_interprocedural_parameter` and preserve every source
  function/address. Topology-only compositions are lower confidence;
  parameter-scoped findings additionally require explicit bounded value links.
- Function-local findings use `intraprocedural_direct`,
  `intraprocedural_summary`, or `intraprocedural_direct_parameter`.
  Same-function composite findings use `composite_same_function` and identify
  their source findings through `contributing_findings`; each source carries a
  reciprocal `contributes_to` link.
- This service names no other tool's files. Behaviour routing is expressed as
  the tool-neutral categories documented alongside `BEHAVIOR_HINTS` in
  `backend/api_knowledge_base.py`; a consumer maps those to whatever it runs.

## Raw Ghidra export v4

`ghidra.raw_semantic_export.v4` supports two optional P-code views and the
deterministic origin identity contract documented above:

- Each instruction may carry `raw_pcode`, preserving the operations emitted
  directly for that machine instruction.
- Each function may carry `high_pcode`, its recovered parameters, and the
  `decompile_completed` / `high_pcode_complete` quality flags. High P-code
  varnodes expose stable IDs, address-space information, size, storage kind,
  and High Variable names and types when Ghidra can recover them.
  Register varnodes also expose `register_name` and an explicit
  `is_stack_or_frame_pointer` classification when the language API resolves it.

The standard live-analysis exporter keeps Raw P-code arrays empty. It recovers
High P-code only for a bounded, evidence-derived candidate set and normalizes
those temporary operations into compact origin/API facts. Exhaustively calling
`Instruction.getPcode()` and deserializing every function's `HighFunction`
caused a major performance and heap regression. The main semantic JSON omits
raw High P-code arrays and exposes per-function `deep_analysis` status plus the
top-level coverage summary instead. Existing v3 JSON remains readable as
degraded legacy input; consumers must not treat its storage-only varnode IDs as
v4 shared-value proof and must check capability flags and coverage.

## v9 static-analysis fields

- `pipeline` records the ordered stages, their status and metrics, and explicit
  capability flags. Its mode is always `static_only`; `dynamic_evidence` is
  false. `bounded_interprocedural_parameter_flow` becomes true only when High
  P-code maps a resolved caller argument to a callee parameter ordinal.
  `internal_return_flow` separately reports an internal-call result reaching an
  API argument or one later helper argument through a single exact SSA,
  stack-local, or global-data carrier. `bounded_return_to_argument_flow`
  identifies the latter capability specifically and is false for legacy
  storage-only varnode identities. The legacy `interprocedural_data_flow` boolean mirrors the
  bounded parameter capability and must not be interpreted as whole-program
  symbolic execution.
- `pcode_analysis.api_calls` associates a resolved API call site with High
  P-code argument varnodes. `origins` contains locally traced value sources and
  `definition_trace` records the P-code operations followed to reach them.
  `call_result` origins identify when a previous resolved API return value feeds
  a later call argument without claiming undocumented side effects.
- `pcode_analysis.function_parameter_uses` is the missing consumption side of
  caller bindings: it records that a named callee parameter reaches a concrete
  API argument. Interprocedural rules may claim a parameter link only when a
  bounded chain of bindings terminates in these direct consumption records.
  Parameter chains are limited independently to three hops. Every linked API
  use and root-attributed `parameter_evidence` row exposes `chain_depth`; depth
  beyond one reduces confidence and consumers beyond depth three are ignored.
- `pcode_analysis.internal_return_argument_uses` records the bounded pattern
  `helper return -> caller SSA/stack/global carrier -> later helper argument`.
  The carrier must have one exact identity and one prior write; ambiguous
  aliases, multiple possible writes, constants, and register-storage proxies
  are rejected. A row starts at `chain_depth: 2`; parameter forwarding may
  extend it, but evidence beyond depth three is ignored. Two distinct rule
  groups must be reached before this evidence can satisfy an interprocedural
  rule.
- `pcode_analysis.shared_value_evidence` reports when the same locally traced
  source reaches more than one API argument. This is evidence of value reuse,
  not proof of execution order or mutation. Every row is labeled
  `evidence_status: experimental_bounded_static` and new rows explicitly carry
  `eligible_for_value_link: true`; unmarked legacy rows cannot raise a finding's
  parameter-link status. Shared evidence must not independently
  raise severity or confidence.
- `evidence_graph` provides compact `function`, `api_call`, `value_origin`, and
  `finding` nodes. `contains`, `passed_as_argument`, and `supports` edges retain
  provenance instead of turning inference into a confirmed claim.
  In static-pcode-v5 it also carries `internal_call`, `function_parameter`,
  and `value_carrier` nodes plus `invokes`, `binds_parameter`, `flows_to_parameter`,
  `parameter_flows_to_parameter`, `parameter_consumed_by_api`,
  `return_stored_in_carrier`, `carrier_passed_to_internal_call`, and
  `carrier_flows_to_parameter` edges. The
  old graph shape alone was not sufficient for interprocedural matching;
  consumers must require these explicit parameter/return records when a rule
  depends on cross-function value continuity.
- `call_transitions` explains internal `CALL`/tail-`JMP` navigation. Each item
  records caller, callee, call site, return site, a bounded purpose statement,
  the evidence used for that statement, confidence, and analyst guidance. The
  same object is attached to its instruction and to the caller/callee function
  detail maps so the Graph UI can preserve context while navigating.
- `performance_metrics.call_transition_resolution` records the indexed target
  resolver's function/range cardinality, resolution attempts, exact/address
  hits, memoized decorated-fallback scans and cache hits, unresolved calls, and
  stage wall time. The optimization has no size threshold: its benefit scales
  with exported function count multiplied by control-transfer count. Regression
  tests therefore bound fallback scans by unique unresolved target text instead
  of asserting a machine-dependent elapsed-time threshold.
  The first native observation and its limitations are recorded in
  `benchmarks/golden/enricher-performance-baseline.json`.
- `interprocedural_graph.analyst_path` is a precomputed static methodology map,
  not a click history. `methodology` describes the Entry-to-Main, environment
  gate, core behavior, and supporting-context phases. `reviewable_node_ids`,
  `priority_queue`, and `unresolved_calls` drive UI coverage without mutating
  the graph when a function is opened. Review state is UI-local and therefore
  is not written into the semantic result.
- `analysis_itinerary` (also mirrored at
  `interprocedural_graph.analysis_itinerary`) is the ordered analyst-facing
  route. `main_candidate` records the structurally ranked Entry child and its
  evidence; `steps` preserve significant user-code CALL order; `edges` label
  success, exit, and repeat paths; and `filtered_helpers` explains which
  compiler/runtime helpers were intentionally removed from the primary route.
  Each step includes its caller, call site, purpose, phase, analyst action,
  expected side effects, evidence, and static confidence. This is a static
  itinerary, not a captured execution trace.
- `analysis_itinerary.call_topology` is the bounded verification graph for that
  route. Unlike the itinerary's semantic sequence edges, its `edges` are only
  exported caller-to-callee `call_function` or `tail_jump` relationships.
  `call_sites` preserves the instruction addresses; `route_node_ids` identifies
  numbered guide nodes; and `node_ids` also contains meaningful user-code
  descendants expanded up to the declared `limits`. `hidden_callees` reports
  branches omitted by those display limits instead of silently implying that a
  function has only one successor. Its schema is `analysis_call_topology.v1`.
- `analyst_workflow.mode` is `semantic_findings` when confirmed rule evidence
  drives the plan and `structural_fallback` when no rule matches. The fallback
  is derived from Entry/Main/CALL topology and must never be reported as a
  confirmed behavior. In that mode `behavior_chains` may contain one
  `chain_kind: structural_investigation` record with
  `confirmed_behavior: false`, and `breakpoint_candidates` may contain
  `semantic_fallback: true` EntryPoint/Main/TLS/unresolved-transfer anchors.
  This keeps navigation usable while preserving the evidence boundary.
- Rule-backed chains explicitly carry `chain_kind: semantic_behavior` and
  `confirmed_behavior: true`. Rule-backed breakpoint rows carry
  `breakpoint_kind: semantic_api` and `semantic_fallback: false`, so consumers
  never have to infer the discriminator from missing fields.
- `raw_stats.api_count` is the number of distinct resolved APIs represented by
  `api_index`; `resolved_api_call_count` is the number of resolved call sites.
  Structural and confirmed chain/breakpoint counts are reported separately.
- Main ranking filters compiler/runtime and import-thunk code. MSVC
  stack-cookie/report-gsfailure helpers are recognized from their unwind and
  termination signature even when Ghidra names them `FUN_*`; their incidental
  `IsDebuggerPresent` call is not promoted as a malware anti-debug stage.
- Function graph nodes expose `analysis_phase`, `analysis_questions`,
  `evidence_summary`, `confidence`, and `incoming_call_sites` for the selected
  node inspector. `main_candidate_status` is `proposed` or `unresolved`; it
  never represents analyst confirmation.
- `basic_blocks.<function>.edges[].branch_role` normalizes Ghidra CFG edges as
  `taken`, `not_taken`, or `normal` while preserving the original Ghidra
  `FlowType` string in `type`. Conditional jump targets are `taken`; the paired
  fall-through edge is `not_taken`. Ordinary and unconditional flow is
  `normal`.
- Raw Ghidra exports use one `export_mode: standard` format and include fixed
  `export_limits` plus `export_budget`. A function rejected by the safety
  preflight has `decompile_skipped: true` plus `decompile_skip_reason`.
  `decompile_wall_seconds` is a global safety budget. After it expires,
  remaining functions use the explicit
  `global_decompile_time_budget_exhausted` skip reason while retaining their
  static disassembly and CFG data.
- `deep_analysis` reports candidate, selected, analyzed, failed, budget-skipped,
  and complexity-skipped counts. `coverage_of_all_functions_percent` and
  `coverage_of_prioritized_candidates_percent` use explicit denominators;
  `coverage_percent` is a deprecated compatibility alias for the latter.
  The candidate ceiling scales from 96 to 256 functions with program size,
  while time, operation and complexity guards remain hard limits.
  `skipped_priority_functions` names the highest-ranked omitted functions with
  address, score, status and selection reasons. Candidate selection is
  recall-first: Entry/Main/exports, every direct external API caller, unresolved
  control transfers, transform loops, behavior-bearing strings, immediate
  caller/callee context, and shortest Entry-to-candidate paths. A core JSON
  checkpoint is written before this bounded pass; interruption produces a
  usable `partial` result and an `export_warnings` entry.
- `functions[].runtime_classification` is produced before the adaptive deep
  selection cap. Ghidra library functions and recognized compiler-runtime
  helpers receive `deep_analysis.status: excluded_runtime_support`, so they do
  not consume the High P-code candidate budget.
- `pe_metadata` is produced by a bounded standard-library parser after Ghidra
  completes. It adds architecture, PE32/PE32+ format, ImageBase/EntryPoint,
  subsystem, timestamp, COFF/DLL flags, section entropy and hashes, TLS
  callbacks, resource metadata, certificate-table location, and file overlay
  metadata without adding decompiler work. `resources`, `tls_callbacks`, and
  `overlay` mirror the most useful subsets at the top level. Raw resource and
  overlay payloads are never embedded; only a 64-byte preview, SHA-256,
  entropy, size, and offsets are retained. The timestamp is a PE header claim,
  not trusted provenance.

Origin tracing follows transparent SSA operations such as `COPY`, `CAST`,
`PTRADD`, and `LOAD`. v2 adds bounded caller-argument/callee-parameter and
internal-return/API-use records. API side effects, buffer mutation,
control-flow feasibility, indirect dispatch, and arbitrary multi-hop value
flow are still not inferred.

`pcode_analysis.stats.origin_kind_counts` is the complete origin distribution;
`constant_origin_percent` is computed from it. The exporter describes a value
over 50% only as a majority and does not use qualitative claims such as
"overwhelming" without a separately defined threshold.

Finding confidence is calibrated from call-site provenance, required strings,
High P-code availability for parameter-sensitive rules, and bounded parameter
links. Missing High P-code is a capability limitation rather than evidence
against a behavior; it caps parameter-sensitive claims instead of suppressing
them. Static findings are capped below 100, and a `critical` rule is downgraded
unless direct call sites and complete parameter evidence are present. ATT&CK
labels are taxonomy only and never participate in confidence calculation.
`confidence_model.attack_mapping_present` reports whether taxonomy exists;
`attack_mapping_used_for_confidence` remains false.

Rules are loaded from the versioned declarative
`backend/rules/default.yaml` pack. Each result exposes the pack schema,
version, and content SHA-256 under `rule_pack`. Every API used as rule evidence
must resolve to API-specific analyst knowledge; the test suite enforces this
after alias canonicalization.

The compact `engine` block repeats `rule_pack_version` and
`rule_pack_content_sha256` so summary/session consumers can identify the exact
rule content without retaining the full top-level rule-pack object.

Composite rules count independent signal families rather than raw rule IDs.
The default evasion composite requires three families and at least two
contributors at confidence 80 or above. `exception_anti_analysis` is not a
composite contributor because common compiler-runtime unwind patterns can
produce it alongside debugger checks. Without a parameter/return link the
composite confidence is capped at 88; linked composites may reach at most 93.

`observables[]` supersedes the narrow v9 IOC extractor. Each URL, domain, IP,
email, wallet, registry path, file/PDB path, command line, user agent, mutex or
base64 artifact carries a role, confidence, definition address, all known
string-xref functions, and evidence addresses. Domain recognition is gated by
a versioned, vendored public-suffix snapshot. `iocs` remains as a deprecated
URL/domain/IP compatibility view.

## AI corpus derivative

The optional ZIP export uses its own additive contract,
`ghidra.semantic_ai_corpus.v5`, rather than changing the semantic result shape.
See `docs/AI_CORPUS_EXPORT.md`. The corpus is a deterministic derivative of the
v9 static result and contains no dynamic evidence or automatic AI upload. v2
adds dedicated PE, section, import/export, string/XREF, assembly, resource, TLS,
and overlay artifacts and removes local executable paths from the manifest. v3
adds explicit function-parameter-to-API-use facts and defines `iocs.json` as
the `role: ioc` subset of `observables.json`. v4 added channel-aware scope,
dynamic-resolution telemetry, and behavior rollup artifacts. v5 adds
`breakpoint-candidates.json` so a full corpus is a valid benchmark artifact.

## PR-B output-quality policy

- Observable templates use distinct `url_template`, `dga_template_candidate`,
  and `mutex_template` kinds with `role: template`. Explicit connectivity-test
  endpoints use `role: connectivity_probe`; dual-use services stay
  `role: ioc` with `dual_use_service: true`. An empty `iocs.json` explains that
  no resolved indicator was observed and points consumers to `observables.json`.
- The behavior-facing `api_index` excludes CRT helper names even when a noisy
  function classifier labels their owner as user code.
- Native deep analysis allocates a base High-P-code operation quota to every
  selected function and distributes the remainder by candidate score. Unused
  quota carries forward; the global and per-function caps remain hard.
- Interprocedural findings with partial value linkage receive a deterministic
  confidence penalty of `ceil((1 - linked_groups / required_groups) * 8)`.

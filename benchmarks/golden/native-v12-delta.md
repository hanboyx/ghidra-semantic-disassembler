# Native v12 golden delta decisions

Native capture does not bypass the frozen-tuple policy. Every change to
`(id, rule_id, severity, confidence, function, sorted(addresses),
evidence_scope)` requires a reviewable reason, even when the earlier baseline
was derived from a trusted v4 capture.

| Case | Finding | Frozen field | Before | Native v12 | Decision |
| --- | --- | --- | --- | --- | --- |
| malware-great-rat | `process_injection:interprocedural:FUN_00412c14` | `confidence` | 86 | 80 | Accepted PR-B calibration: only one of four rule groups has bounded parameter/return linkage; deterministic penalty `ceil((1 - 1/4) * 8)`. |
| malware-great-rat | `http_c2:FUN_0042f4b8` | `confidence`, `evidence_scope` | `62`, `topology` | `73`, `hybrid_partial_parameter` | Accepted native-evidence delta: native v12 exposes bounded partial parameter evidence. Rule identity and severity are unchanged. |

No future native result is accepted by provenance alone. Unlisted frozen-tuple
changes fail golden comparison and require an entry in this decision record.

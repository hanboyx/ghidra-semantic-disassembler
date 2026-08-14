# Raw capture archive

This directory defines the reproducible ten-sample capture set: the nine
behavior/coverage cases plus `msdsrv.exe`, which is required for the CRT and
function-preservation acceptance checks. The generated
artifacts are intentionally not committed because they are large malware-derived
data. Store `artifacts/` in controlled artifact storage and retain its generated
`manifest.json`; the manifest binds every sample, raw export, and PE sidecar by
SHA-256.

Run from PowerShell after placing the exact binaries in `samples/`:

```powershell
.\benchmarks\raw_capture\capture.ps1 `
  -GhidraHeadless C:\path\to\analyzeHeadless.bat `
  -GhidraDistributionSha256 <verified-archive-sha256> `
  -PythonExecutable C:\path\to\python.exe
```

Closure capture requires the SHA-256 of the verified Ghidra distribution
archive. The runner records it in provenance and the raw-cache identity. An
unpinned interactive run remains possible outside this closure script, but it
uses a local installation-manifest fingerprint and is not supply-chain
attestation.

Closure contribution requires a full SHA-256. Prefix-only identities are
skipped before Ghidra starts; `-AllowProvisionalIdentity` includes them only for
an exploratory run and marks the manifest closure-ineligible. `-CaseId` can
capture a selected subset. Cases
may be replaced when the sample set evolves, but replacement cases must keep the
required capability coverage in `benchmarks/ground_truth.json` and pin a full
digest.

After capture, enrichment can be repeated without Ghidra:

```powershell
python backend\semantic_enricher.py --input benchmarks\raw_capture\artifacts\great.ghidra_raw.json --out out\great.json --pe-metadata benchmarks\raw_capture\artifacts\great.pe.json
```

When all five frozen baseline captures are present, `capture.ps1`
automatically re-runs the current enricher from raw JSON and PE sidecars. It
then compares exactly these fields with
`benchmarks/golden/v12-finding-tuples.json`:

`id, rule_id, severity, confidence, function, sorted(addresses), evidence_scope`

The capture fails on a mismatch. Missing inputs are recorded as
`pending_missing_inputs`; they can never be reported as a passing gate.

Only exporter changes require re-running Ghidra. Enricher, rule-pack, corpus, and
benchmark changes can reuse the hash-pinned raw capture.

Retain at least `brbbot.ghidra_raw.json` and its PE sidecar in controlled
artifact storage. They are the native-real-sample oracle for bounded
return-to-argument propagation and allow Wave 2 iterations without another
Ghidra export. Generated captures remain ignored and must not be committed.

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
  -PythonExecutable C:\path\to\python.exe
```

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

Only exporter changes require re-running Ghidra. Enricher, rule-pack, corpus, and
benchmark changes can reuse the hash-pinned raw capture.

Retain at least `brbbot.ghidra_raw.json` and its PE sidecar in controlled
artifact storage. They are the native-real-sample oracle for bounded
return-to-argument propagation and allow Wave 2 iterations without another
Ghidra export. Generated captures remain ignored and must not be committed.

# Raw capture archive

This directory defines the reproducible seven-sample capture set. The generated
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

After capture, enrichment can be repeated without Ghidra:

```powershell
python backend\semantic_enricher.py --input benchmarks\raw_capture\artifacts\great.ghidra_raw.json --out out\great.json --pe-metadata benchmarks\raw_capture\artifacts\great.pe.json
```

Only exporter changes require re-running Ghidra. Enricher, rule-pack, corpus, and
benchmark changes can reuse the hash-pinned raw capture.

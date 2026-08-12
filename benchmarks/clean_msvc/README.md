# Clean MSVC negative controls

This directory defines three benign, locally controlled MSVC x64 cases. The
executables are intentionally not committed. The recipe makes the false-positive
baseline reproducible without distributing compiler output or relying on a
mutable Windows system binary.

Requirements:

- Visual Studio Build Tools with the x64 C++ workload
- Python available as `python.exe`
- Ghidra `analyzeHeadless`

Run from a PowerShell prompt:

```powershell
.\benchmarks\clean_msvc\build_and_analyze.ps1 `
  -GhidraHeadless "C:\path\to\support\analyzeHeadless.bat" `
  -PythonExecutable "C:\path\to\python.exe"
```

The script compiles the three sources with `/Brepro`, records compiler identity,
source and executable SHA-256 values, plus exact compiler arguments in
`artifacts/manifest.json`, generates
semantic schema-v12 results, and runs the dedicated ground truth. It fails if a
result uses another schema, produces any behavior finding, exceeds four total
findings, or violates the common evidence invariants. Compiler output and
results remain ignored under `artifacts/`.

Use `-SkipAnalysis` only to validate the local build recipe. Such a run does not
establish the false-positive baseline and must not be treated as benchmark
evidence.

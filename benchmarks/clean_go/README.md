# Clean Go controls

This directory provides three benign Go source programs compiled for both
Windows/amd64 and Linux/amd64. The six binaries and analysis artifacts are not
committed. `hello.go` measures the runtime false-positive floor;
`stdlib_activity.go` statically includes `os/exec` and `net/http` without
launching a process or sending a request. `gated_behavior.go` is a positive
static-analysis fixture: execution, loopback HTTP and temporary-file calls are
present, but normal execution is inert unless `FRIDASCOPE_FIXTURE_RUN=1` is
explicitly set. Benchmark automation builds and analyzes it; it never runs it.

Build only:

```powershell
.\benchmarks\clean_go\build_and_analyze.ps1 `
  -GoExecutable C:\path\to\go.exe `
  -GoDistributionArchive C:\path\to\go1.25.0.windows-amd64.zip `
  -SkipAnalysis
```

If local execution policy blocks repository scripts, invoke the same recipe
without changing machine policy:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File `
  .\benchmarks\clean_go\build_and_analyze.ps1 `
  -GoExecutable C:\path\to\go.exe `
  -GoDistributionArchive C:\path\to\go1.25.0.windows-amd64.zip `
  -SkipAnalysis
```

Native Ghidra analysis and benchmark:

```powershell
.\benchmarks\clean_go\build_and_analyze.ps1 `
  -GoExecutable C:\path\to\go.exe `
  -GoDistributionArchive C:\path\to\go1.25.0.windows-amd64.zip `
  -GhidraHeadless C:\path\to\analyzeHeadless.bat `
  -PythonExecutable C:\path\to\python.exe
```

The committed `reference-manifest.json` pins the Go distribution hash, hermetic
build environment, source hashes, and expected binary hashes. The build script
verifies the supplied distribution archive and generated artifacts against that
reference by default; use
`-SkipReferenceVerification` only for an intentional toolchain upgrade and
review the resulting hash delta before updating the reference. Native closure
still requires `capture_provenance` to remain `native_v12_export`.

The suite contributes to closure through the `go_controls` capability profile.
It requires all six cases, full artifact hashes, a clean source revision and
native capture provenance. See `../SAMPLE_SELECTION.md` for the replacement and
external-sample policy.

The six closure controls intentionally use Go 1.25.0, for which Ghidra 12.1.2
ships a matching type-info profile. `forward-compatibility.json` separately
pins one Go 1.26.6 hello-world sentinel. That sentinel is non-gating: it must
report `unsupported_version`, unreliable Go symbol recovery, and an explicit
coverage limitation. It must never be substituted for a supported analyzer
control or counted toward `native_core`.

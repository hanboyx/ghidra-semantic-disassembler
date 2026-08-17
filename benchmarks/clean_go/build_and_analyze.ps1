[CmdletBinding()]
param(
    [string]$GoExecutable = $env:GO_EXECUTABLE,
    [string]$GoDistributionArchive = $env:GO_DISTRIBUTION_ARCHIVE,
    [string]$GhidraHeadless = $env:GHIDRA_HEADLESS,
    [string]$PythonExecutable = $env:PYTHON,
    [string]$OutputDirectory = "",
    [string]$ReferenceManifest = "",
    [switch]$SkipReferenceVerification,
    [switch]$SkipAnalysis
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

if (-not $OutputDirectory) { $OutputDirectory = Join-Path $PSScriptRoot "artifacts" }
if (-not $ReferenceManifest) { $ReferenceManifest = Join-Path $PSScriptRoot "reference-manifest.json" }

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
$outputRoot = [System.IO.Path]::GetFullPath($OutputDirectory)
New-Item -ItemType Directory -Force -Path $outputRoot | Out-Null

if ($GoExecutable) {
    $goPath = (Get-Item -LiteralPath $GoExecutable -ErrorAction Stop).FullName
} else {
    $goCommand = Get-Command go.exe -ErrorAction SilentlyContinue
    if (-not $goCommand) { $goCommand = Get-Command go -ErrorAction SilentlyContinue }
    if (-not $goCommand) { throw "Go was not found. Pass -GoExecutable with an absolute path." }
    $goPath = $goCommand.Source
}

$goVersion = (& $goPath version | Out-String).Trim()
$cases = @(
    @{ Id = "clean-go-windows-hello"; Source = "hello.go"; Target = "windows"; Artifact = "clean_go_windows_hello.exe" },
    @{ Id = "clean-go-windows-stdlib"; Source = "stdlib_activity.go"; Target = "windows"; Artifact = "clean_go_windows_stdlib.exe" },
    @{ Id = "clean-go-linux-hello"; Source = "hello.go"; Target = "linux"; Artifact = "clean_go_linux_hello" },
    @{ Id = "clean-go-linux-stdlib"; Source = "stdlib_activity.go"; Target = "linux"; Artifact = "clean_go_linux_stdlib" },
    @{ Id = "capability-go-windows-gated"; Source = "gated_behavior.go"; Target = "windows"; Artifact = "capability_go_windows_gated.exe" },
    @{ Id = "capability-go-linux-gated"; Source = "gated_behavior.go"; Target = "linux"; Artifact = "capability_go_linux_gated" }
)

$manifestCases = @()
foreach ($case in $cases) {
    $source = (Resolve-Path (Join-Path $PSScriptRoot $case.Source)).Path
    $artifact = Join-Path $outputRoot $case.Artifact
    $oldGoos = $env:GOOS
    $oldGoarch = $env:GOARCH
    $oldCgo = $env:CGO_ENABLED
    $oldCache = $env:GOCACHE
    $oldToolchain = $env:GOTOOLCHAIN
    $oldGoamd64 = $env:GOAMD64
    $oldGoflags = $env:GOFLAGS
    $oldGoexperiment = $env:GOEXPERIMENT
    $oldGoenv = $env:GOENV
    try {
        $env:GOOS = $case.Target
        $env:GOARCH = "amd64"
        $env:CGO_ENABLED = "0"
        $env:GOCACHE = (Join-Path $outputRoot ".gocache")
        $env:GOTOOLCHAIN = "local"
        $env:GOAMD64 = "v1"
        $env:GOFLAGS = ""
        $env:GOEXPERIMENT = ""
        $env:GOENV = "off"
        & $goPath build -trimpath -buildvcs=false -o $artifact $source
        if ($LASTEXITCODE -ne 0) { throw "Go build failed for $($case.Id)." }
    } finally {
        $env:GOOS = $oldGoos
        $env:GOARCH = $oldGoarch
        $env:CGO_ENABLED = $oldCgo
        $env:GOCACHE = $oldCache
        $env:GOTOOLCHAIN = $oldToolchain
        $env:GOAMD64 = $oldGoamd64
        $env:GOFLAGS = $oldGoflags
        $env:GOEXPERIMENT = $oldGoexperiment
        $env:GOENV = $oldGoenv
    }
    $manifestCases += [ordered]@{
        id = $case.Id
        source = $case.Source
        source_sha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $source).Hash.ToLowerInvariant()
        target_os = $case.Target
        target_arch = "amd64"
        cgo_enabled = $false
        artifact = $case.Artifact
        artifact_sha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $artifact).Hash.ToLowerInvariant()
        compiler_arguments = @("build", "-trimpath", "-buildvcs=false", "-o", $case.Artifact, $case.Source)
    }
}

$manifest = [ordered]@{
    schema_version = "fridascope.clean_go_control_manifest.v1"
    generated_at_utc = [DateTime]::UtcNow.ToString("o")
    go_executable = $goPath
    go_version = $goVersion
    toolchain_distribution = if ($GoDistributionArchive) { [ordered]@{
        filename = [System.IO.Path]::GetFileName($GoDistributionArchive)
        sha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $GoDistributionArchive).Hash.ToLowerInvariant()
    } } else { $null }
    build_environment = [ordered]@{
        GOARCH = "amd64"
        GOAMD64 = "v1"
        CGO_ENABLED = "0"
        GOTOOLCHAIN = "local"
        GOFLAGS = ""
        GOEXPERIMENT = ""
        GOENV = "off"
    }
    cases = $manifestCases
}
$manifestPath = Join-Path $outputRoot "manifest.json"
$manifest | ConvertTo-Json -Depth 8 | Set-Content -Encoding UTF8 -LiteralPath $manifestPath

if (-not $SkipReferenceVerification) {
    $referencePath = (Get-Item -LiteralPath $ReferenceManifest -ErrorAction Stop).FullName
    $reference = Get-Content -Raw -LiteralPath $referencePath | ConvertFrom-Json
    $mismatches = @()
    if ($reference.go_version -ne $goVersion) {
        $mismatches += "go_version expected '$($reference.go_version)' but got '$goVersion'"
    }
    if (-not $GoDistributionArchive) {
        $mismatches += "GoDistributionArchive is required for reference verification"
    } else {
        $archive = Get-Item -LiteralPath $GoDistributionArchive -ErrorAction Stop
        $archiveHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $archive.FullName).Hash.ToLowerInvariant()
        if ($archive.Name -ne $reference.toolchain_distribution.filename) {
            $mismatches += "toolchain archive expected '$($reference.toolchain_distribution.filename)' but got '$($archive.Name)'"
        }
        if ($archiveHash -ne $reference.toolchain_distribution.sha256) {
            $mismatches += "toolchain archive hash expected '$($reference.toolchain_distribution.sha256)' but got '$archiveHash'"
        }
    }
    foreach ($property in $reference.build_environment.PSObject.Properties) {
        $actualValue = $manifest.build_environment[$property.Name]
        if ([string]$actualValue -ne [string]$property.Value) {
            $mismatches += "build_environment.$($property.Name) expected '$($property.Value)' but got '$actualValue'"
        }
    }
    foreach ($expected in $reference.cases) {
        $actual = $manifestCases | Where-Object { $_.id -eq $expected.id } | Select-Object -First 1
        if (-not $actual) {
            $mismatches += "missing case '$($expected.id)'"
            continue
        }
        foreach ($field in @("source_sha256", "artifact_sha256")) {
            if ($actual[$field] -ne $expected.$field) {
                $mismatches += "$($expected.id).$field expected '$($expected.$field)' but got '$($actual[$field])'"
            }
        }
    }
    if ($mismatches.Count) {
        throw "Clean-Go reference verification failed:`n - " + ($mismatches -join "`n - ")
    }
    Write-Host "Reference manifest verified: $referencePath"
}

if ($SkipAnalysis) {
    Write-Host "Built four negative and two gated positive Go controls; wrote a hash-pinned manifest to $outputRoot."
    exit 0
}
if (-not $GhidraHeadless) { throw "Pass -GhidraHeadless or set GHIDRA_HEADLESS to analyze the controls." }
if ($PythonExecutable) {
    $pythonPath = (Get-Item -LiteralPath $PythonExecutable -ErrorAction Stop).FullName
} else {
    $pythonCommand = Get-Command python.exe -ErrorAction SilentlyContinue
    if (-not $pythonCommand) { $pythonCommand = Get-Command python -ErrorAction SilentlyContinue }
    if (-not $pythonCommand) { throw "Python was not found. Pass -PythonExecutable with an absolute path." }
    $pythonPath = $pythonCommand.Source
}

foreach ($case in $cases) {
    $artifact = Join-Path $outputRoot $case.Artifact
    $semantic = Join-Path $outputRoot ($case.Id + ".json")
    $raw = Join-Path $outputRoot ($case.Id + ".ghidra_raw.json")
    $pe = Join-Path $outputRoot ($case.Id + ".pe.json")
    & $pythonPath (Join-Path $repoRoot "runner\run_ghidra_export.py") `
        --ghidra $GhidraHeadless --sample $artifact --out $semantic --raw-out $raw --pe-metadata-out $pe
    if ($LASTEXITCODE -ne 0) { throw "Ghidra analysis failed for $($case.Id)." }
}

& $pythonPath -m backend.benchmark `
    --ground-truth (Join-Path $PSScriptRoot "ground_truth.json") `
    --results-dir $outputRoot --out (Join-Path $outputRoot "benchmark-report.json")
if ($LASTEXITCODE -ne 0) { throw "Clean-Go benchmark failed. Inspect benchmark-report.json." }
Write-Host "Clean Go controls passed. Captures and report are in $outputRoot."

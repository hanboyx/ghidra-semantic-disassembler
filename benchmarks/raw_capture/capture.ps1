[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$GhidraHeadless,
    [Parameter(Mandatory = $true)][ValidatePattern('^[0-9a-fA-F]{64}$')][string]$GhidraDistributionSha256,
    [Parameter(Mandatory = $true)][string]$PythonExecutable,
    [string]$SourceDirectory = (Join-Path $PSScriptRoot "..\..\samples"),
    [string]$OutputDirectory = (Join-Path $PSScriptRoot "artifacts"),
    [string[]]$CaseId = @(),
    [switch]$AllowProvisionalIdentity
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
$sourceRoot = (Resolve-Path -LiteralPath $SourceDirectory).Path
$outputRoot = [System.IO.Path]::GetFullPath($OutputDirectory)
New-Item -ItemType Directory -Force -Path $outputRoot | Out-Null
$cases = (Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot "cases.json") | ConvertFrom-Json).cases
if ($CaseId.Count -gt 0) {
    $requested = @($CaseId | Sort-Object -Unique)
    $unknown = @($requested | Where-Object { $_ -notin @($cases.id) })
    if ($unknown.Count -gt 0) { throw "Unknown case id(s): $($unknown -join ', ')" }
    $cases = @($cases | Where-Object { $_.id -in $requested })
}

$provisional = @($cases | Where-Object { -not $_.sha256 -or $_.sha256 -notmatch '^[0-9a-fA-F]{64}$' })
if ($provisional.Count -gt 0 -and -not $AllowProvisionalIdentity) {
    $names = ($provisional | ForEach-Object { $_.filename }) -join ", "
    Write-Warning "Skipping provisional identities: $names. Pin a full digest, replace the case, or use -AllowProvisionalIdentity for an exploratory capture."
    $cases = @($cases | Where-Object { $_.sha256 -and $_.sha256 -match '^[0-9a-fA-F]{64}$' })
}
if ($cases.Count -eq 0) { throw "No fully identified cases remain to capture." }

$missing = @($cases | Where-Object { -not (Test-Path -LiteralPath (Join-Path $sourceRoot $_.filename)) })
if ($missing.Count -gt 0) {
    $names = ($missing | ForEach-Object { $_.filename }) -join ", "
    throw "Raw capture requires the original binaries in $sourceRoot. Missing: $names"
}

$records = @()
foreach ($case in $cases) {
    $sample = (Resolve-Path -LiteralPath (Join-Path $sourceRoot $case.filename)).Path
    $sha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $sample).Hash.ToLowerInvariant()
    if ($case.sha256 -and $sha256 -ne $case.sha256.ToLowerInvariant()) {
        throw "SHA-256 mismatch for $($case.filename): $sha256"
    }
    if ($case.sha256_prefix -and -not $sha256.StartsWith($case.sha256_prefix)) {
        throw "SHA-256 prefix mismatch for $($case.filename): $sha256"
    }
    $stem = [System.IO.Path]::GetFileNameWithoutExtension($case.filename)
    $raw = Join-Path $outputRoot "$stem.ghidra_raw.json"
    $pe = Join-Path $outputRoot "$stem.pe.json"
    $semantic = Join-Path $outputRoot "$stem.semantic.json"
    $corpus = Join-Path $outputRoot "$stem.semantic-ai-full.zip"
    & $PythonExecutable (Join-Path $repoRoot "runner\run_ghidra_export.py") `
        --ghidra $GhidraHeadless --ghidra-distribution-sha256 $GhidraDistributionSha256 `
        --sample $sample --out $semantic --raw-out $raw --pe-metadata-out $pe
    if ($LASTEXITCODE -ne 0) { throw "Analysis failed for $($case.id)." }
    & $PythonExecutable (Join-Path $repoRoot "backend\exporters\ai_corpus.py") `
        --input $semantic --output $corpus --mode full
    if ($LASTEXITCODE -ne 0) { throw "Corpus export failed for $($case.id)." }
    $records += [ordered]@{
        id = $case.id
        sample_filename = $case.filename
        sample_sha256 = $sha256
        identity_status = if ($case.sha256 -and $case.sha256 -match '^[0-9a-fA-F]{64}$') { "full_sha256_verified" } else { "provisional_prefix_verified" }
        raw_file = [System.IO.Path]::GetFileName($raw)
        raw_sha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $raw).Hash.ToLowerInvariant()
        pe_metadata_file = [System.IO.Path]::GetFileName($pe)
        pe_metadata_sha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $pe).Hash.ToLowerInvariant()
        semantic_file = [System.IO.Path]::GetFileName($semantic)
        corpus_file = [System.IO.Path]::GetFileName($corpus)
    }
}

$goldenPath = Join-Path $repoRoot "benchmarks\golden\v12-finding-tuples.json"
$golden = Get-Content -Raw -LiteralPath $goldenPath | ConvertFrom-Json
$caseById = @{}
foreach ($case in ((Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot "cases.json") | ConvertFrom-Json).cases)) {
    $caseById[$case.id] = $case
}
$goldenMissing = @()
foreach ($property in $golden.samples.PSObject.Properties) {
    $goldenCase = $caseById[$property.Name]
    if (-not $goldenCase) {
        $goldenMissing += "case:$($property.Name)"
        continue
    }
    $goldenStem = [System.IO.Path]::GetFileNameWithoutExtension($goldenCase.filename)
    foreach ($suffix in @(".ghidra_raw.json", ".pe.json")) {
        $requiredPath = Join-Path $outputRoot "$goldenStem$suffix"
        if (-not (Test-Path -LiteralPath $requiredPath)) { $goldenMissing += $requiredPath }
    }
}
$goldenGate = [ordered]@{
    status = "pending_missing_inputs"
    frozen_fields = @($golden.frozen_fields)
    report_file = $null
    missing_inputs = $goldenMissing
}
if ($goldenMissing.Count -eq 0) {
    $goldenReport = Join-Path $outputRoot "golden-reenrichment-report.json"
    $goldenOutput = Join-Path $outputRoot "golden-reenriched"
    & $PythonExecutable (Join-Path $PSScriptRoot "verify_golden_reenrichment.py") `
        --raw-dir $outputRoot --output-dir $goldenOutput --python $PythonExecutable `
        --golden $goldenPath --report $goldenReport
    if ($LASTEXITCODE -ne 0) { throw "Frozen finding tuple verification failed. See $goldenReport" }
    $goldenGate = [ordered]@{
        status = "passed"
        frozen_fields = @($golden.frozen_fields)
        report_file = [System.IO.Path]::GetFileName($goldenReport)
        missing_inputs = @()
    }
}

[ordered]@{
    schema_version = "fridascope.raw_capture_manifest.v1"
    generated_at_utc = [DateTime]::UtcNow.ToString("o")
    closure_eligible_identity = (@($cases | Where-Object { -not $_.sha256 -or $_.sha256 -notmatch '^[0-9a-fA-F]{64}$' }).Count -eq 0)
    provisional_identity_allowed = [bool]$AllowProvisionalIdentity
    ghidra_distribution_sha256 = $GhidraDistributionSha256.ToLowerInvariant()
    skipped_provisional_cases = if ($AllowProvisionalIdentity) { @() } else { @($provisional.id) }
    golden_reenrichment_gate = $goldenGate
    source_directory = $sourceRoot
    cases = $records
} | ConvertTo-Json -Depth 8 | Set-Content -Encoding UTF8 -LiteralPath (Join-Path $outputRoot "manifest.json")

Write-Host "Captured $($records.Count) raw exports, PE sidecars, semantic results, and full corpus v5 archives in $outputRoot."

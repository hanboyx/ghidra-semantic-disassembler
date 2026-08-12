[CmdletBinding()]
param(
    [string]$GhidraHeadless = $env:GHIDRA_HEADLESS,
    [string]$PythonExecutable = $env:PYTHON,
    [string]$OutputDirectory = (Join-Path $PSScriptRoot "artifacts"),
    [switch]$SkipAnalysis
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
$outputRoot = [System.IO.Path]::GetFullPath($OutputDirectory)
New-Item -ItemType Directory -Force -Path $outputRoot | Out-Null

$clCommand = Get-Command cl.exe -ErrorAction SilentlyContinue
$vsDevCmd = $null
if (-not $clCommand) {
    $vswhere = Join-Path ${env:ProgramFiles(x86)} "Microsoft Visual Studio\Installer\vswhere.exe"
    if (Test-Path -LiteralPath $vswhere) {
        $installation = (& $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath | Select-Object -First 1)
        if ($installation) {
            $candidate = Join-Path $installation "Common7\Tools\VsDevCmd.bat"
            if (Test-Path -LiteralPath $candidate) { $vsDevCmd = $candidate }
        }
    }
}
if (-not $clCommand -and -not $vsDevCmd) {
    throw "MSVC cl.exe was not found. Install Visual Studio Build Tools with the x64 C++ workload."
}

if ($clCommand) {
    $compilerLocation = $clCommand.Source
    $compilerIdentity = (& $clCommand.Source 2>&1 | Out-String).Trim()
} else {
    $compilerLocation = "cl.exe via $vsDevCmd"
    $identityCommand = 'call "{0}" -no_logo -arch=x64 -host_arch=x64 >nul && cl.exe' -f $vsDevCmd
    $compilerIdentity = (& $env:ComSpec /d /s /c $identityCommand 2>&1 | Out-String).Trim()
}

function Quote-CmdArgument([string]$Value) {
    return '"' + ($Value -replace '"', '""') + '"'
}

function Invoke-MsvcCompile([string[]]$Arguments) {
    if ($clCommand) {
        & $clCommand.Source @Arguments
    } else {
        $argumentText = ($Arguments | ForEach-Object { Quote-CmdArgument $_ }) -join " "
        $commandText = 'call "{0}" -no_logo -arch=x64 -host_arch=x64 >nul && cl.exe {1}' -f $vsDevCmd, $argumentText
        & $env:ComSpec /d /s /c $commandText
    }
    if ($LASTEXITCODE -ne 0) { throw "MSVC compilation failed with exit code $LASTEXITCODE." }
}

$cases = @(
    @{ Id = "clean-msvc-console"; Source = "hello_console.cpp"; Exe = "clean_msvc_console.exe"; Result = "clean_msvc_console.json"; Extra = @() },
    @{ Id = "clean-msvc-messagebox"; Source = "messagebox.cpp"; Exe = "clean_msvc_messagebox.exe"; Result = "clean_msvc_messagebox.json"; Extra = @("/SUBSYSTEM:WINDOWS", "user32.lib") },
    @{ Id = "clean-msvc-exception"; Source = "exception.cpp"; Exe = "clean_msvc_exception.exe"; Result = "clean_msvc_exception.json"; Extra = @() }
)

$manifestCases = @()
foreach ($case in $cases) {
    $source = (Resolve-Path (Join-Path $PSScriptRoot $case.Source)).Path
    $executable = Join-Path $outputRoot $case.Exe
    $arguments = @("/nologo", "/EHsc", "/O2", "/MD", "/Brepro", $source, "/Fe:$executable") + $case.Extra
    Invoke-MsvcCompile $arguments
    $manifestCases += [ordered]@{
        id = $case.Id
        source = $case.Source
        source_sha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $source).Hash.ToLowerInvariant()
        executable = $case.Exe
        executable_sha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $executable).Hash.ToLowerInvariant()
        compiler_arguments = $arguments
    }
}

$manifest = [ordered]@{
    schema_version = "fridascope.clean_control_manifest.v1"
    generated_at_utc = [DateTime]::UtcNow.ToString("o")
    architecture = "x64"
    compiler_location = $compilerLocation
    compiler_identity = $compilerIdentity
    cases = $manifestCases
}
$manifest | ConvertTo-Json -Depth 8 | Set-Content -Encoding UTF8 (Join-Path $outputRoot "manifest.json")

if ($SkipAnalysis) {
    Write-Host "Built clean controls and wrote manifest to $outputRoot. Analysis was skipped."
    exit 0
}
if (-not $GhidraHeadless) {
    throw "Pass -GhidraHeadless or set GHIDRA_HEADLESS to analyze the controls."
}
if ($PythonExecutable) {
    $pythonPath = (Get-Item -LiteralPath $PythonExecutable -ErrorAction Stop).FullName
} else {
    $pythonCommand = Get-Command python.exe -ErrorAction SilentlyContinue
    if (-not $pythonCommand) { $pythonCommand = Get-Command python -ErrorAction SilentlyContinue }
    if (-not $pythonCommand) { throw "Python was not found. Pass -PythonExecutable with an absolute path." }
    $pythonPath = $pythonCommand.Source
}
foreach ($case in $cases) {
    $executable = Join-Path $outputRoot $case.Exe
    $result = Join-Path $outputRoot $case.Result
    & $pythonPath (Join-Path $repoRoot "runner\run_ghidra_export.py") --ghidra $GhidraHeadless --sample $executable --out $result
    if ($LASTEXITCODE -ne 0) { throw "Ghidra analysis failed for $($case.Id)." }
}

& $pythonPath -m backend.benchmark --ground-truth (Join-Path $PSScriptRoot "ground_truth.json") --results-dir $outputRoot --out (Join-Path $outputRoot "benchmark-report.json")
if ($LASTEXITCODE -ne 0) { throw "Clean-control benchmark failed. Inspect benchmark-report.json." }
Write-Host "Clean controls passed. Manifest, semantic v12 results, and report are in $outputRoot."

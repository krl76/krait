param(
    [ValidateSet("debug", "release")]
    [string]$Profile = "release",
    [string]$Target = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$RepoRoot = Resolve-Path (Join-Path $PSScriptRoot "..")
$CargoToml = Join-Path $RepoRoot "Cargo.toml"

if ([string]::IsNullOrWhiteSpace($Target)) {
    $HostLine = (& rustc -vV | Where-Object { $_ -like "host:*" } | Select-Object -First 1)
    if (-not $HostLine) {
        throw "Failed to detect Rust host target triple from 'rustc -vV'."
    }
    $Target = ($HostLine -replace "^host:\s*", "").Trim()
}

$Sidecars = @("krait-elevate", "kraitd")

$BuildArgs = @("build", "--manifest-path", $CargoToml, "--target", $Target)
foreach ($Pkg in $Sidecars) {
    $BuildArgs += @("-p", $Pkg)
}
if ($Profile -eq "release") {
    $BuildArgs += "--release"
}

Write-Host "Building sidecars ($($Sidecars -join ', ')) ($Profile, target=$Target)..."
& cargo @BuildArgs
if ($LASTEXITCODE -ne 0) {
    throw "cargo build for sidecars failed with exit code $LASTEXITCODE."
}

$IsWindowsTarget = $Target -like "*windows*"
$Ext = if ($IsWindowsTarget) { ".exe" } else { "" }

$DestDir = Join-Path $RepoRoot "app\src-tauri\binaries"
if (-not (Test-Path -LiteralPath $DestDir)) {
    New-Item -ItemType Directory -Path $DestDir -Force | Out-Null
}

foreach ($BinName in $Sidecars) {
    $SourcePath = Join-Path $RepoRoot "target\$Target\$Profile\$BinName$Ext"
    if (-not (Test-Path -LiteralPath $SourcePath)) {
        throw "Built sidecar binary not found at: $SourcePath"
    }
    $DestPath = Join-Path $DestDir "$BinName-$Target$Ext"
    Copy-Item -LiteralPath $SourcePath -Destination $DestPath -Force
    Write-Host "Staged sidecar: $DestPath"
}

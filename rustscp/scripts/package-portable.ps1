param(
    [string]$Version = "0.1.3",
    # Where rscp.exe and rscp-gui.exe are. Cargo cannot replace the ones in target\release while they are running.
    [string]$ReleaseDir
)

$ErrorActionPreference = "Stop"

$RootDir = Split-Path -Parent $PSScriptRoot
if (-not $ReleaseDir) {
    $ReleaseDir = Join-Path $RootDir "target\release"
}
$DistDir = Join-Path $RootDir "dist"
$StagingRoot = Join-Path $DistDir "staging"
$PackageName = "RustSCP-$Version-win64-portable"
$StageDir = Join-Path $StagingRoot $PackageName
$ZipPath = Join-Path $DistDir "$PackageName.zip"

$RscpCli = Join-Path $ReleaseDir "rscp.exe"
$RscpGui = Join-Path $ReleaseDir "rscp-gui.exe"
$ReadmeFile = Join-Path $RootDir "README.md"
$DockerComposeFile = Join-Path $RootDir "tests\docker-compose.yml"

if (-not (Test-Path -LiteralPath $RscpCli)) {
    throw "Missing release binary: $RscpCli. Run 'cargo build --release --workspace' first."
}
if (-not (Test-Path -LiteralPath $RscpGui)) {
    throw "Missing release binary: $RscpGui. Run 'cargo build --release --workspace' first."
}
if (-not (Test-Path -LiteralPath $ReadmeFile)) {
    throw "Missing file: $ReadmeFile"
}
if (-not (Test-Path -LiteralPath $DockerComposeFile)) {
    throw "Missing file: $DockerComposeFile"
}

if (Test-Path -LiteralPath $StagingRoot) {
    Remove-Item -LiteralPath $StagingRoot -Recurse -Force
}
if (Test-Path -LiteralPath $ZipPath) {
    Remove-Item -LiteralPath $ZipPath -Force
}

$StageTestsDir = Join-Path $StageDir "tests"
New-Item -ItemType Directory -Path $StageTestsDir -Force | Out-Null

Copy-Item -LiteralPath $RscpCli -Destination $StageDir -Force
Copy-Item -LiteralPath $RscpGui -Destination $StageDir -Force
Copy-Item -LiteralPath $ReadmeFile -Destination $StageDir -Force
Copy-Item -LiteralPath $DockerComposeFile -Destination $StageTestsDir -Force

Compress-Archive -Path $StageDir -DestinationPath $ZipPath -Force

Remove-Item -LiteralPath $StagingRoot -Recurse -Force

$ZipItem = Get-Item -LiteralPath $ZipPath
$SizeMB = [math]::Round($ZipItem.Length / 1MB, 2)

Write-Host "Portable package created successfully:"
Write-Host "  Path : $($ZipItem.FullName)"
Write-Host "  Size : $SizeMB MB"

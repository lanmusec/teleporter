# Build the tporter overlay PC client on Windows (Go engine + net-helper + Electron).
# Output: porter\dist\tporter-<version>-win-<arch>.exe / .msi
#
# Usage (from any directory):
#   powershell -NoProfile -ExecutionPolicy Bypass -File .\porter\build-windows.ps1
#   powershell -NoProfile -ExecutionPolicy Bypass -File .\porter\build-windows.ps1 -Arch arm64
#   powershell -NoProfile -ExecutionPolicy Bypass -File .\porter\build-windows.ps1 -NsisOnly
#
# Version comes from porter/ui/package.json; update it before a release.
# Signing: set CSC_LINK / CSC_KEY_PASSWORD and electron-builder will sign the
#          app and the staged engine/net-helper executables.
# Existing binaries: set TPORTER_ENGINE_BIN / TPORTER_NETHELPER_BIN to skip the
#          corresponding Go build.
# Wintun is downloaded at pinned version 0.14.1 and verified by SHA256; set
# TPORTER_WINTUN_ZIP for an offline, already-verified archive.
# Network mirrors: ELECTRON_MIRROR / ELECTRON_BUILDER_BINARIES_MIRROR.
# MSI needs WiX; use -NsisOnly if it cannot be downloaded.
#
# NOTE: the Windows capture/service backend is not implemented yet. This script
# validates the client build and produces an installer, but capture will report
# unsupported at runtime until the Wintun/service backend lands.
[CmdletBinding()]
param(
    [ValidateSet('x64', 'arm64')]
    [string]$Arch = 'x64',
    [switch]$SkipTests,
    [switch]$NoInstall,
    [switch]$NsisOnly
)
$ErrorActionPreference = 'Stop'
$Root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
Set-Location $Root

foreach ($cmd in @('go', 'node', 'npm')) {
    if (-not (Get-Command $cmd -ErrorAction SilentlyContinue)) {
        throw "Missing $cmd (Go 1.26+, Node.js 24+ required)"
    }
}

$pkgPath = Join-Path $Root 'porter\ui\package.json'
if (-not (Test-Path $pkgPath)) { throw "Missing $pkgPath" }
$AppVersion = (Get-Content $pkgPath -Raw | ConvertFrom-Json).version

$Commit = 'none'
try {
    $out = & git rev-parse --short HEAD 2>$null
    if ($LASTEXITCODE -eq 0 -and $out) { $Commit = ($out | Out-String).Trim() }
} catch { }

$Date = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
$GoArch = if ($Arch -eq 'arm64') { 'arm64' } else { 'amd64' }
$Modules = 'github.com/lanmusec/teleporter'
$ldflags = "-s -w -X $Modules/shared/version.Version=$AppVersion -X $Modules/shared/version.Commit=$Commit -X $Modules/shared/version.Date=$Date"

Write-Warning 'Windows capture/service backend is not implemented yet; this package is for build/UI validation.'
Write-Host "== tporter overlay client $AppVersion (windows/$Arch, commit $Commit) =="

New-Item -ItemType Directory -Force (Join-Path $Root 'bin') | Out-Null
if ($env:TPORTER_ENGINE_BIN) {
    if (-not (Test-Path $env:TPORTER_ENGINE_BIN)) { throw "TPORTER_ENGINE_BIN not found: $env:TPORTER_ENGINE_BIN" }
    Write-Host "-- Using existing engine: $env:TPORTER_ENGINE_BIN"
} else {
    Write-Host '-- Building Go engine'
    $env:CGO_ENABLED = '0'
    $env:GOOS = 'windows'
    $env:GOARCH = $GoArch
    & go build -trimpath -ldflags $ldflags -o bin\tporter-engine.exe .\porter\engine
    if ($LASTEXITCODE -ne 0) { throw 'Go engine build failed' }
}

if ($env:TPORTER_NETHELPER_BIN) {
    if (-not (Test-Path $env:TPORTER_NETHELPER_BIN)) { throw "TPORTER_NETHELPER_BIN not found: $env:TPORTER_NETHELPER_BIN" }
    Write-Host "-- Using existing net-helper: $env:TPORTER_NETHELPER_BIN"
} else {
    Write-Host '-- Building privileged net-helper'
    $env:CGO_ENABLED = '0'
    $env:GOOS = 'windows'
    $env:GOARCH = $GoArch
    & go build -trimpath -ldflags $ldflags -o bin\tporter-net-helper.exe .\porter\nethelper
    if ($LASTEXITCODE -ne 0) { throw 'Go net-helper build failed' }
}

Set-Location (Join-Path $Root 'porter\ui')
if (-not $NoInstall) {
    Write-Host '-- Installing Electron dependencies'
    & npm ci --no-audit --no-fund
    if ($LASTEXITCODE -ne 0) { throw 'npm ci failed' }
}

if (-not $SkipTests) {
    Write-Host '-- Running tests and type checks'
    & npm test
    if ($LASTEXITCODE -ne 0) { throw 'npm test failed' }
    & npm run typecheck
    if ($LASTEXITCODE -ne 0) { throw 'typecheck failed' }
}

Write-Host '-- Building main/preload/renderer'
$env:VERSION = $AppVersion
& npm run build
if ($LASTEXITCODE -ne 0) { throw 'renderer/main build failed' }

Write-Host '-- Staging engine/net-helper and Wintun'
& npm run stage-engine
if ($LASTEXITCODE -ne 0) { throw 'stage-engine failed' }
& npm run fetch-wintun -- --arch $Arch
if ($LASTEXITCODE -ne 0) { throw 'fetch-wintun failed' }
& npm run stage-net-helper -- --arch $Arch
if ($LASTEXITCODE -ne 0) { throw 'stage-net-helper failed' }

$archFlag = if ($Arch -eq 'arm64') { '--arm64' } else { '--x64' }
Write-Host "-- Packaging Windows ($Arch)"
if ($NsisOnly) {
    & npx electron-builder --win nsis $archFlag
} else {
    & npx electron-builder --win nsis msi $archFlag
}
if ($LASTEXITCODE -ne 0) { throw 'electron-builder failed (MSI needs WiX; retry with -NsisOnly)' }

Write-Host ''
Write-Host 'Done:'
Get-ChildItem (Join-Path $Root 'porter\dist') -File -ErrorAction SilentlyContinue |
    Where-Object { $_.Extension -in '.exe', '.msi' } |
    Select-Object Name, Length |
    Format-Table -AutoSize

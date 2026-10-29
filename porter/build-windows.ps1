# Build the tporter overlay PC client on Windows (Go engine + net-helper + Electron).
# Output: porter\dist\tporter-<version>-win-<arch>.exe / .msi
#
# Usage (from any directory):
#   powershell -NoProfile -ExecutionPolicy Bypass -File .\porter\build-windows.ps1
#   powershell -NoProfile -ExecutionPolicy Bypass -File .\porter\build-windows.ps1 -Arch arm64
#   powershell -NoProfile -ExecutionPolicy Bypass -File .\porter\build-windows.ps1 -NsisOnly
#
# Version comes from the repository VERSION file and must match
# porter/ui/package.json; COMMIT/DATE are diagnostic metadata only.
# Signing: set CSC_LINK / CSC_KEY_PASSWORD and electron-builder will sign the
#          app and the staged engine/net-helper executables.
# Existing binaries: set TPORTER_ENGINE_BIN / TPORTER_NETHELPER_BIN to skip the
#          corresponding Go build.
# Wintun is downloaded at pinned version 0.14.1 and verified by SHA256; set
# TPORTER_WINTUN_ZIP for an offline, already-verified archive.
# Network mirrors: ELECTRON_MIRROR / ELECTRON_BUILDER_BINARIES_MIRROR.
# MSI needs WiX; use -NsisOnly if it cannot be downloaded.
#
# The NSIS installer is per-machine and registers the LocalSystem capture
# service at install time. The MSI installs the app only; the app installs or
# repairs the service through UAC on first use.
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

$versionPath = Join-Path $Root 'VERSION'
if (-not (Test-Path $versionPath)) { throw "Missing $versionPath" }
$AppVersion = (Get-Content $versionPath -Raw).Trim()
if ($AppVersion -notmatch '^\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$') {
    throw "VERSION must be a semantic version (for example 0.2.0), got: $AppVersion"
}

$pkgPath = Join-Path $Root 'porter\ui\package.json'
if (-not (Test-Path $pkgPath)) { throw "Missing $pkgPath" }
$PkgVersion = (Get-Content $pkgPath -Raw | ConvertFrom-Json).version
if ($PkgVersion -ne $AppVersion) {
    throw "VERSION ($AppVersion) does not match porter/ui/package.json ($PkgVersion)"
}

$Commit = 'none'
try {
    $out = & git rev-parse --short HEAD 2>$null
    if ($LASTEXITCODE -eq 0 -and $out) { $Commit = ($out | Out-String).Trim() }
} catch { }

$Date = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
$GoArch = if ($Arch -eq 'arm64') { 'arm64' } else { 'amd64' }
$Modules = 'github.com/lanmusec/teleporter'
$ldflags = "-s -w -X $Modules/shared/version.Version=$AppVersion -X $Modules/shared/version.Commit=$Commit -X $Modules/shared/version.Date=$Date"

Write-Host "== tporter overlay client $AppVersion (windows/$Arch, commit $Commit) =="

function Assert-ResourceSet([string]$Dir, [string[]]$Expected) {
    if (-not (Test-Path $Dir)) { throw "Missing resource directory: $Dir" }
    $unexpected = @(Get-ChildItem $Dir -File | Where-Object { $_.Name -notin $Expected })
    if ($unexpected.Count -gt 0) {
        throw "Unexpected files in ${Dir}: $($unexpected.Name -join ', ')"
    }
}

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

# Keep the development/smoke helper runnable from bin\ with the pinned DLL.
$wintunDir = Join-Path $Root 'porter\ui\resources\net-helper'
foreach ($file in @('wintun.dll', 'wintun.json', 'WINTUN-LICENSE.txt')) {
    Copy-Item (Join-Path $wintunDir $file) (Join-Path $Root "bin\$file") -Force
}

Assert-ResourceSet (Join-Path $Root 'porter\ui\resources\engine') @('tporter-engine.exe')
Assert-ResourceSet (Join-Path $Root 'porter\ui\resources\net-helper') @('tporter-net-helper.exe', 'wintun.dll', 'wintun.json', 'WINTUN-LICENSE.txt')

$archFlag = if ($Arch -eq 'arm64') { '--arm64' } else { '--x64' }
Write-Host "-- Packaging Windows ($Arch)"
# Some hardened hosts block Node from spawning powershell.exe with
# -EncodedCommand (electron-builder uses it to collect npm dependencies). Probe
# the exact condition from Node and fall back to its traversal collector.
$savedNodeOptions = $env:NODE_OPTIONS
$compatPreload = $null
$nodeProbe = @'
const { spawn } = require('child_process')
const encoded = Buffer.from('exit 0', 'utf16le').toString('base64')
try {
  const child = spawn('powershell.exe', ['-NoProfile', '-NonInteractive', '-EncodedCommand', encoded], { stdio: 'ignore' })
  child.on('error', () => process.exit(1))
  child.on('exit', (code) => process.exit(code === 0 ? 0 : 1))
} catch {
  // uv_spawn can throw EPERM synchronously when the policy blocks it.
  process.exit(1)
}
'@
# Do not redirect stderr here: PowerShell 5.1 turns redirected native stderr
# into NativeCommandError records, which $ErrorActionPreference = 'Stop' makes
# fatal. The probe exits nonzero instead and prints nothing.
& node -e $nodeProbe
$probeExit = $LASTEXITCODE
if ($probeExit -ne 0) {
    $compatPreload = Join-Path $Root 'porter\ui\scripts\electron-builder-compat.cjs'
    if (-not (Test-Path $compatPreload)) {
        throw "encoded PowerShell is blocked and the compatibility preload is missing: $compatPreload"
    }
    $env:NODE_OPTIONS = "--require=$($compatPreload -replace '\\','/')"
    Write-Warning 'Node cannot spawn powershell.exe -EncodedCommand; using the traversal node_modules collector for electron-builder.'
}
try {
    if ($NsisOnly) {
        & npx electron-builder --win nsis $archFlag
    } else {
        & npx electron-builder --win nsis msi $archFlag
    }
} finally {
    if ($null -eq $savedNodeOptions) {
        Remove-Item Env:NODE_OPTIONS -ErrorAction SilentlyContinue
    } else {
        $env:NODE_OPTIONS = $savedNodeOptions
    }
}
if ($LASTEXITCODE -ne 0) { throw 'electron-builder failed (MSI needs WiX; retry with -NsisOnly)' }

$unpacked = Join-Path $Root 'porter\dist\win-unpacked\resources'
Assert-ResourceSet (Join-Path $unpacked 'engine') @('tporter-engine.exe')
Assert-ResourceSet (Join-Path $unpacked 'net-helper') @('tporter-net-helper.exe', 'wintun.dll', 'wintun.json', 'WINTUN-LICENSE.txt')

Write-Host ''
Write-Host 'Done:'
Get-ChildItem (Join-Path $Root 'porter\dist') -File -ErrorAction SilentlyContinue |
    Where-Object { $_.Extension -in '.exe', '.msi' } |
    Select-Object Name, Length |
    Format-Table -AutoSize

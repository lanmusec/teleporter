# 单独构建 tporter PC 客户端（Go engine + Electron），Windows PowerShell 版本。
# 产物：porter\dist\tporter-<version>-win-<arch>.exe / .msi
#
# 用法（在仓库根目录或任意目录）：
#   powershell -NoProfile -ExecutionPolicy Bypass -File .\porter\build-windows.ps1
#   powershell -NoProfile -ExecutionPolicy Bypass -File .\porter\build-windows.ps1 -Arch arm64
#   powershell -NoProfile -ExecutionPolicy Bypass -File .\porter\build-windows.ps1 -NsisOnly
#
# 版本：使用 porter/ui/package.json 的 version；发布前先更新该值。
# 签名：设置 CSC_LINK / CSC_KEY_PASSWORD 后 electron-builder 会自动签名。
# 已有二进制：设置 TPORTER_ENGINE_BIN / TPORTER_HELPER_BIN / TPORTER_NETHELPER_BIN
#           可跳过对应 Go 编译。Wintun 会由脚本下载固定版本 0.14.1 并校验 SHA256；
#           离线时设置 TPORTER_WINTUN_ZIP 指向已校验的压缩包。
# 网络受限：可设置 ELECTRON_MIRROR / ELECTRON_BUILDER_BINARIES_MIRROR；
#           MSI 需要下载 WiX，失败时用 -NsisOnly 只打 NSIS。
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
        throw "缺少 $cmd，请先安装（Go 1.26+，Node.js 建议 24）"
    }
}

$pkgPath = Join-Path $Root 'porter\ui\package.json'
if (-not (Test-Path $pkgPath)) { throw "找不到 $pkgPath" }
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

Write-Host "== tporter client $AppVersion (windows/$Arch, commit $Commit) =="

New-Item -ItemType Directory -Force (Join-Path $Root 'porter\bin') | Out-Null
if ($env:TPORTER_ENGINE_BIN) {
    if (-not (Test-Path $env:TPORTER_ENGINE_BIN)) { throw "TPORTER_ENGINE_BIN 不存在：$env:TPORTER_ENGINE_BIN" }
    Copy-Item $env:TPORTER_ENGINE_BIN (Join-Path $Root 'porter\bin\tporter-engine.exe') -Force
    Write-Host "-- 使用已有 engine：$env:TPORTER_ENGINE_BIN"
} else {
    Write-Host '-- 编译 Go engine'
    $env:CGO_ENABLED = '0'
    $env:GOOS = 'windows'
    $env:GOARCH = $GoArch
    & go build -trimpath -ldflags $ldflags -o porter\bin\tporter-engine.exe .\porter\engine
    if ($LASTEXITCODE -ne 0) { throw 'Go engine 编译失败' }
}

if ($env:TPORTER_HELPER_BIN) {
    if (-not (Test-Path $env:TPORTER_HELPER_BIN)) { throw "TPORTER_HELPER_BIN 不存在：$env:TPORTER_HELPER_BIN" }
    Copy-Item $env:TPORTER_HELPER_BIN (Join-Path $Root 'porter\bin\tporter-helper.exe') -Force
    Write-Host "-- 使用已有 helper：$env:TPORTER_HELPER_BIN"
} else {
    Write-Host '-- 编译系统代理 helper'
    $env:CGO_ENABLED = '0'
    $env:GOOS = 'windows'
    $env:GOARCH = $GoArch
    & go build -trimpath -ldflags $ldflags -o porter\bin\tporter-helper.exe .\porter\helper
    if ($LASTEXITCODE -ne 0) { throw 'Go helper 编译失败' }
}

if ($env:TPORTER_NETHELPER_BIN) {
    if (-not (Test-Path $env:TPORTER_NETHELPER_BIN)) { throw "TPORTER_NETHELPER_BIN 不存在：$env:TPORTER_NETHELPER_BIN" }
    Copy-Item $env:TPORTER_NETHELPER_BIN (Join-Path $Root 'porter\bin\tporter-net-helper.exe') -Force
    Write-Host "-- 使用已有 TUN helper：$env:TPORTER_NETHELPER_BIN"
} else {
    Write-Host '-- 编译 TUN net-helper'
    $env:CGO_ENABLED = '0'
    $env:GOOS = 'windows'
    $env:GOARCH = $GoArch
    & go build -trimpath -ldflags $ldflags -o porter\bin\tporter-net-helper.exe .\porter\nethelper
    if ($LASTEXITCODE -ne 0) { throw 'Go TUN helper 编译失败' }
}

Set-Location (Join-Path $Root 'porter\ui')
if (-not $NoInstall) {
    Write-Host '-- 安装 Electron 依赖'
    & npm ci --no-audit --no-fund
    if ($LASTEXITCODE -ne 0) { throw 'npm ci 失败' }
}

if (-not $SkipTests) {
    Write-Host '-- 测试与类型检查'
    & npm test
    if ($LASTEXITCODE -ne 0) { throw 'npm test 失败' }
    & npm run typecheck
    if ($LASTEXITCODE -ne 0) { throw 'typecheck 失败' }
}

Write-Host '-- 构建 main/preload/renderer'
$env:VERSION = $AppVersion
& npm run build
if ($LASTEXITCODE -ne 0) { throw 'renderer/main 构建失败' }

Write-Host '-- 准备 engine/helper/net-helper extraResources'
& npm run stage-engine
if ($LASTEXITCODE -ne 0) { throw 'stage-engine 失败' }
& npm run stage-helper
if ($LASTEXITCODE -ne 0) { throw 'stage-helper 失败' }
& npm run fetch-wintun -- --arch $Arch
if ($LASTEXITCODE -ne 0) { throw 'fetch-wintun 失败' }
& npm run stage-net-helper -- --arch $Arch
if ($LASTEXITCODE -ne 0) { throw 'stage-net-helper 失败' }

$archFlag = if ($Arch -eq 'arm64') { '--arm64' } else { '--x64' }
Write-Host "-- 打包 Windows ($Arch)"
if ($NsisOnly) {
    & npx electron-builder --win nsis $archFlag
} else {
    & npx electron-builder --win nsis msi $archFlag
}
if ($LASTEXITCODE -ne 0) { throw 'electron-builder 失败（MSI 需要 WiX；可加 -NsisOnly 跳过）' }

Write-Host ''
Write-Host '完成：'
Get-ChildItem (Join-Path $Root 'porter\dist') -File -ErrorAction SilentlyContinue |
    Where-Object { $_.Extension -in '.exe', '.msi' } |
    Select-Object Name, Length |
    Format-Table -AutoSize

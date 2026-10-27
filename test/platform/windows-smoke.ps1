#requires -RunAsAdministrator
<#
Privileged Windows smoke test for the tporter net-helper service.

It installs an isolated LocalSystem service under a unique name/root/pipe,
starts a real Wintun capture through the service, kills the service process to
exercise journal recovery, restarts it, and uninstalls everything.

Run build-windows.ps1 first so bin\tporter-net-helper.exe has the pinned
wintun.dll/json/license beside it. Requires a disposable test machine or an
isolated environment; never run against production tporter resources.
#>
[CmdletBinding()]
param(
    [string]$HelperBin,
    [string]$RepoRoot = "",
    [int]$HoldMs = 20000
)
$ErrorActionPreference = 'Stop'
if (-not $RepoRoot) { $RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path }
$RepoRoot = (Resolve-Path $RepoRoot).Path
if (-not $HelperBin) { $HelperBin = Join-Path $RepoRoot 'bin\tporter-net-helper.exe' }
$HelperBin = (Resolve-Path $HelperBin).Path
$sourceDir = Split-Path $HelperBin -Parent
foreach ($file in @('wintun.dll', 'wintun.json', 'WINTUN-LICENSE.txt')) {
    if (-not (Test-Path (Join-Path $sourceDir $file))) {
        throw "Missing $file next to $HelperBin; run porter\build-windows.ps1 first"
    }
}

$id = [guid]::NewGuid().ToString('N').Substring(0, 8)
$serviceName = "tporter-smoke-$id"
$root = Join-Path $env:ProgramData "tporter-smoke-$id"
$controlPipe = "\\.\pipe\tporter-smoke-control-$id"
$conduitBase = "\\.\pipe\tporter-smoke-conduit-$id"
$tunName = 'tpsmoke'
$vip = '198.51.95.9'
$route = '198.51.96.0/24'
$holdJob = $null

function Wait-Adapter([bool]$Present, [int]$TimeoutSec) {
    $deadline = (Get-Date).AddSeconds($TimeoutSec)
    while ((Get-Date) -lt $deadline) {
        $found = [bool](Get-NetAdapter -Name $tunName -ErrorAction SilentlyContinue)
        if ($found -eq $Present) { return }
        Start-Sleep -Milliseconds 250
    }
    throw "adapter $tunName did not become present=$Present"
}
function Wait-ServiceState([string]$State, [int]$TimeoutSec) {
    $deadline = (Get-Date).AddSeconds($TimeoutSec)
    while ((Get-Date) -lt $deadline) {
        $svc = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
        if ($svc -and $svc.Status -eq $State) { return }
        Start-Sleep -Milliseconds 500
    }
    throw "service $serviceName did not reach $State"
}
function Wait-LogLine([string]$Pattern, [int]$TimeoutSec) {
    $path = Join-Path $root 'nethelper.log'
    $deadline = (Get-Date).AddSeconds($TimeoutSec)
    while ((Get-Date) -lt $deadline) {
        if (Test-Path $path) {
            $hit = Select-String -Path $path -Pattern $Pattern -SimpleMatch -ErrorAction SilentlyContinue | Select-Object -First 1
            if ($hit) { return }
        }
        Start-Sleep -Milliseconds 500
    }
    throw "log line not found: $Pattern"
}
function Assert-NoCaptureResources {
    if (Get-NetAdapter -Name $tunName -ErrorAction SilentlyContinue) { throw "adapter $tunName still present" }
    if (Get-NetIPAddress -IPAddress $vip -ErrorAction SilentlyContinue) { throw "address $vip still present" }
    if (Get-NetRoute -DestinationPrefix $route -ErrorAction SilentlyContinue) { throw "route $route still present" }
}

if (Get-NetAdapter -Name $tunName -ErrorAction SilentlyContinue) {
    throw "adapter $tunName already exists; clean it before running the smoke test"
}
if (Get-Service -Name $serviceName -ErrorAction SilentlyContinue) {
    throw "service $serviceName already exists"
}
$defaultRoute = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Select-Object -First 1

try {
    Write-Host "installing isolated service $serviceName"
    & $HelperBin install-service --root $root --service-name $serviceName `
        --source-dir $sourceDir --control-pipe $controlPipe --conduit-base $conduitBase
    if ($LASTEXITCODE -ne 0) { throw "install-service failed: $LASTEXITCODE" }
    Wait-ServiceState 'Running' 60

    $env:TPORTER_EXTERNAL_HELPER = $controlPipe
    Push-Location $RepoRoot
    try {
        Write-Host 'running capture start/stop test through the service pipe'
        go test ./porter/nethelper/internal/helper -run TestExternalHelperCapture -count=1 -v
        if ($LASTEXITCODE -ne 0) { throw 'external capture test failed' }

        Write-Host 'holding a capture, then killing the service'
        $holdJob = Start-Job -ScriptBlock {
            param($repo, $endpoint, $hold, $tun)
            Set-Location $repo
            $env:TPORTER_EXTERNAL_HELPER = $endpoint
            $env:TPORTER_HOLD_MS = "$hold"
            $env:TPORTER_HOLD_TUN = $tun
            go test ./porter/nethelper/internal/helper -run TestExternalHelperHold -count=1 -v 2>&1
        } -ArgumentList $RepoRoot, $controlPipe, $HoldMs, $tunName
        Wait-Adapter $true 60
        if (-not (Get-NetIPAddress -IPAddress $vip -ErrorAction SilentlyContinue)) { throw "VIP $vip missing" }
        if (-not (Get-NetRoute -DestinationPrefix $route -ErrorAction SilentlyContinue)) { throw "route $route missing" }
        $svc = Get-CimInstance Win32_Service -Filter "Name='$serviceName'"
        $servicePid = [int]$svc.ProcessId
        if ($servicePid -le 0) { throw 'cannot find the service process' }
        Write-Host "killing service pid $servicePid"
        Stop-Process -Id $servicePid -Force

        Wait-ServiceState 'Running' 90
        Wait-LogLine 'recovering stale net-helper capture' 90
        Wait-Adapter $false 30
        Assert-NoCaptureResources
        Write-Host 'journal recovery cleanup verified'

        Write-Host 'verifying the restarted service can capture again'
        go test ./porter/nethelper/internal/helper -run TestExternalHelperCapture -count=1 -v
        if ($LASTEXITCODE -ne 0) { throw 'capture after recovery failed' }
    } finally {
        Pop-Location
        if ($holdJob) {
            Stop-Job $holdJob -ErrorAction SilentlyContinue
            Remove-Job $holdJob -Force -ErrorAction SilentlyContinue
        }
    }

    Write-Host 'uninstalling the isolated service'
    & $HelperBin uninstall-service --root $root --service-name $serviceName
    if ($LASTEXITCODE -ne 0) { throw "uninstall-service failed: $LASTEXITCODE" }
    if (Get-Service -Name $serviceName -ErrorAction SilentlyContinue) { throw 'service still present after uninstall' }
    if (Test-Path $root) { throw "helper root still present: $root" }
    Assert-NoCaptureResources
    $after = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($defaultRoute -and $after -and ($defaultRoute.InterfaceAlias -ne $after.InterfaceAlias -or $defaultRoute.NextHop -ne $after.NextHop)) {
        throw 'default route changed'
    }
    Write-Host 'SMOKE PASS'
} finally {
    Remove-Item Env:TPORTER_EXTERNAL_HELPER, Env:TPORTER_HOLD_MS, Env:TPORTER_HOLD_TUN -ErrorAction SilentlyContinue
    if ($holdJob) {
        Stop-Job $holdJob -ErrorAction SilentlyContinue
        Remove-Job $holdJob -Force -ErrorAction SilentlyContinue
    }
    if (Test-Path $HelperBin) {
        & $HelperBin uninstall-service --root $root --service-name $serviceName *> $null
    }
    if (Get-Service -Name $serviceName -ErrorAction SilentlyContinue) {
        Stop-Service -Name $serviceName -Force -ErrorAction SilentlyContinue
        sc.exe delete $serviceName | Out-Null
    }
    if (Get-NetAdapter -Name $tunName -ErrorAction SilentlyContinue) {
        Remove-NetAdapter -Name $tunName -Confirm:$false -ErrorAction SilentlyContinue
    }
    if (Test-Path $root) { Remove-Item $root -Recurse -Force -ErrorAction SilentlyContinue }
}

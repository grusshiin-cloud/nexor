param(
    [Parameter(Mandatory = $true)][string]$Version
)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$out = Join-Path $root 'installer\output'
if (-not (Test-Path -LiteralPath $out)) { New-Item -ItemType Directory -Path $out | Out-Null }
$zip = Join-Path $out ('NEXOR-Portable-' + $Version + '.zip')
$stage = Join-Path $env:TEMP ('nexor-port-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $stage -Force | Out-Null

function Copy-Into([string]$rel) {
    $src = Join-Path $root $rel
    if (-not (Test-Path -LiteralPath $src)) { return }
    $dst = Join-Path $stage $rel
    $dir = Split-Path -Parent $dst
    if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    Copy-Item -LiteralPath $src -Destination $dst -Force
}

Copy-Into 'NEXOR.exe'
Copy-Into 'NEXOR.ps1'
Copy-Into 'NEXOR.ico'
Copy-Into 'lib\Scanner.ps1'
Copy-Into 'lib\DiskMap.ps1'
Copy-Into 'README.md'
Copy-Into 'КАК УСТАНОВИТЬ.txt'
Copy-Into 'tests\Test-Nexor.ps1'

# Конфиг для переносной копии: те же диски, без прав администратора, с адресом обновлений.
$cfg = Join-Path $root 'nexor.cfg'
if (Test-Path -LiteralPath $cfg) {
    Copy-Item -LiteralPath $cfg -Destination (Join-Path $stage 'nexor.cfg') -Force
} else {
    $body = @(
        'drives=C,D,E',
        'admin=0',
        'widget=0',
        'update_url=https://github.com/grusshiin-cloud/nexor/releases/latest/download'
    ) -join "`r`n"
    Set-Content -LiteralPath (Join-Path $stage 'nexor.cfg') -Value $body -Encoding ASCII
}

$startCmd = @"
@echo off
setlocal
rem Unblock files extracted from the ZIP (they carry the "from internet" mark),
rem then start NEXOR.
powershell -NoProfile -ExecutionPolicy Bypass -Command "Get-ChildItem -LiteralPath '%~dp0' -Recurse -File -ErrorAction SilentlyContinue | Unblock-File -ErrorAction SilentlyContinue; Start-Process -FilePath '%~dp0NEXOR.exe'"
"@
Set-Content -LiteralPath (Join-Path $stage 'Запустить NEXOR.cmd') -Value $startCmd -Encoding ASCII
if (Test-Path -LiteralPath $zip) { Remove-Item -LiteralPath $zip -Force }
Compress-Archive -Path (Join-Path $stage '*') -DestinationPath $zip -Force
Remove-Item -LiteralPath $stage -Recurse -Force -ErrorAction SilentlyContinue
Write-Output $zip

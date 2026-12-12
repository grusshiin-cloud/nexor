param(
    [Parameter(Mandatory = $true)][string]$Version
)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$ps1 = Join-Path $root 'NEXOR.ps1'
$cs = Join-Path $root 'launcher\NEXOR.cs'
$iss = Join-Path $root 'installer\nexor.iss'
$txt = Join-Path $root 'КАК УСТАНОВИТЬ.txt'

$src = [IO.File]::ReadAllText($ps1, [Text.Encoding]::UTF8)
$src = [regex]::Replace($src, '(\$Global:NexorVersion = '')([0-9.]+)('')', ('${1}' + $Version + '${3}'))
[IO.File]::WriteAllText($ps1, $src, (New-Object Text.UTF8Encoding($true)))

$csT = [IO.File]::ReadAllText($cs, [Text.Encoding]::UTF8)
$csT = [regex]::Replace($csT, 'AssemblyVersion\("[0-9.]+"\)', ('AssemblyVersion("' + $Version + '.0")'))
$csT = [regex]::Replace($csT, 'AssemblyFileVersion\("[0-9.]+"\)', ('AssemblyFileVersion("' + $Version + '.0")'))
[IO.File]::WriteAllText($cs, $csT, (New-Object Text.UTF8Encoding($false)))

$issT = [IO.File]::ReadAllText($iss, [Text.Encoding]::UTF8)
$issT = [regex]::Replace($issT, 'AppVersion "[0-9.]+"', ('AppVersion "' + $Version + '"'))
[IO.File]::WriteAllText($iss, $issT, (New-Object Text.UTF8Encoding($false)))

if (Test-Path -LiteralPath $txt) {
    $t = [IO.File]::ReadAllText($txt, [Text.Encoding]::UTF8)
    $t = [regex]::Replace($t, 'NEXOR [0-9]+\.[0-9]+\.[0-9]+ —', ('NEXOR ' + $Version + ' —'))
    [IO.File]::WriteAllText($txt, $t, (New-Object Text.UTF8Encoding($false)))
}
Write-Output ('version set: ' + $Version)

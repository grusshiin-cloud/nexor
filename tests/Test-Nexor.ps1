# NEXOR self-test (ASCII only: run with powershell.exe -File, no BOM needed).
# Checks the risky rules: path allow/deny, junk-name regex, uninstall parsing,
# registry residue matching, size formatting.
# Usage:  powershell.exe -NoProfile -ExecutionPolicy Bypass -File tests\Test-Nexor.ps1
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
. (Join-Path $root 'lib\Scanner.ps1')

$script:fail = 0
function Check([string]$name, $cond) {
    if ($cond) { Write-Host ("  ok   " + $name) }
    else { Write-Host ("  FAIL " + $name) -ForegroundColor Red; $script:fail++ }
}

Write-Host 'safe path rules'
Check 'windows temp is deletable'            (Test-NexorSafePath 'C:\Windows\Temp')
Check 'windows temp children declared'      (Test-NexorSafePath 'C:\Windows\Temp\abc')
Check 'system32 denied'                     (-not (Test-NexorSafePath 'C:\Windows\System32'))
Check 'winsxs denied'                       (-not (Test-NexorSafePath 'C:\Windows\WinSxS\Temp'))
Check 'installer denied'                    (-not (Test-NexorSafePath 'C:\Windows\Installer'))
Check 'driverstore denied'                  (-not (Test-NexorSafePath 'C:\Windows\System32\DriverStore\FileRepository'))
Check 'windowsapps denied'                  (-not (Test-NexorSafePath 'C:\Program Files\WindowsApps\X'))
Check 'drive root denied'                   (-not (Test-NexorSafePath 'C:\'))
Check 'program files root denied'           (-not (Test-NexorSafePath 'C:\Program Files'))
Check 'program files child allowed by path' (Test-NexorSafePath 'C:\Program Files\Foo')
Check 'recycle bin label denied'            (-not (Test-NexorSafePath 'RecycleBin'))
Check 'dot-dot canonicalized'               (Test-NexorSafePath 'C:\Foo\..\Windows\Temp')
Check 'plain appdata allowed'               (Test-NexorSafePath 'C:\Users\X\AppData\Local\SomeApp\Cache')

Write-Host 'junk name patterns'
$rx = New-NexorJunkNameRegex
Check 'a.tmp matches'        ('a.tmp' -match $rx)
Check 'a.temp matches'       ('a.temp' -match $rx)
Check 'a.old matches'        ('a.old' -match $rx)
Check 'a.dmp matches'        ('a.dmp' -match $rx)
Check 'thumbs.db matches'    ('thumbs.db' -match $rx)
Check 'x.db$ matches'        ('x.db$' -match $rx)
Check 'a.txt does not match' (-not ('a.txt' -match $rx))
Check 'a.dll does not match' (-not ('a.dll' -match $rx))

Write-Host 'uninstall string parsing'
$m1 = Parse-UninstallCommand 'MsiExec.exe /I{ABC}'
Check 'msi /I -> /X'         ($m1.Args -eq '/X{ABC}')
Check 'msi exe resolved'     ($m1.Exe -like '*\System32\msiexec.exe')
Check 'msi flag'             ($m1.IsMsi -eq $true)
$m2 = Parse-UninstallCommand 'MsiExec.exe /X{ABC}'
Check 'msi /X kept'          ($m2.Args -eq '/X{ABC}')
$q = Parse-UninstallCommand '"C:\Program Files\Foo\unins000.exe" /silent'
Check 'quoted exe'           ($q.Exe -eq 'C:\Program Files\Foo\unins000.exe')
Check 'quoted args'          ($q.Args -eq '/silent')
$u = Parse-UninstallCommand 'C:\Program Files\Bar\uninst.exe /S'
Check 'unquoted exe with space' ($u.Exe -eq 'C:\Program Files\Bar\uninst.exe')
Check 'unquoted args'        ($u.Args -eq '/S')
$v = Parse-UninstallCommand '"%ProgramFiles%\Baz\unins000.exe"'
Check 'percent variables expanded' ($v.Exe -notmatch '%')
$s = Parse-UninstallCommand '"E:\Steam\steam.exe" steam://uninstall/1172470'
Check 'steam uri args'       ($s.Args -eq 'steam://uninstall/1172470')
Check 'steam not msi'        ($s.IsMsi -eq $false)
$msiFile = Parse-UninstallCommand 'C:\x\setup.msi /qn'
Check 'msi file via msiexec' ($msiFile.Exe -like '*\msiexec.exe' -and $msiFile.Args -match '/x')
Check 'empty string safe'    ((Parse-UninstallCommand '').Exe -eq '')

Write-Host 'registry residue matching'
Check 'Microsoft umbrella skipped' (-not (Test-NexorResidueLeaf 'Microsoft' 'Microsoft Edge' 'Microsoft Corporation'))
Check 'Edge leaf matched'          (Test-NexorResidueLeaf 'Edge' 'Microsoft Edge' 'Microsoft Corporation')
Check 'exact name matched'         (Test-NexorResidueLeaf 'Node.js' 'Node.js' 'Node.js Foundation')
Check 'wow6432node skipped'        (-not (Test-NexorResidueLeaf 'WOW6432Node' 'Foo' 'Bar'))
Check 'unrelated leaf skipped'     (-not (Test-NexorResidueLeaf 'Nvidia' 'Apple Mobile Device Support' 'Apple Inc.'))
Check 'publisher prefix matched'   (Test-NexorResidueLeaf 'Python' 'Python 3.15.2' 'Python Software Foundation')

Write-Host 'folders and sizes'
Check 'folder prefix matched'      (Test-NexorUnderFolder 'C:\Apps\Foo\cache' @('C:\Apps\Foo'))
Check 'folder prefix not matched'  (-not (Test-NexorUnderFolder 'C:\AppsFoo' @('C:\Apps\Foo')))
Check 'size zero'                  ((Format-Size 0) -eq '0')
Check 'size kilobytes'             ((Format-Size 512000).StartsWith('500'))
Check 'size megabytes'             ((Format-Size 1572864).StartsWith('2'))
Check 'size gigabytes'             ((Format-Size 2147483648).StartsWith('2'))

Write-Host 'hash and big-file helpers'
$tmp = Join-Path $env:TEMP ('nexor-hash-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $tmp -Force | Out-Null
try {
    $a = Join-Path $tmp 'a.bin'
    $b = Join-Path $tmp 'b.bin'
    $c = Join-Path $tmp 'c.bin'
    $bytes = New-Object byte[] 1048576
    (New-Object Random 7).NextBytes($bytes)
    [IO.File]::WriteAllBytes($a, $bytes)
    [IO.File]::WriteAllBytes($b, $bytes)
    $bytes[0] = [byte](($bytes[0] + 1) % 256)
    [IO.File]::WriteAllBytes($c, $bytes)
    Check 'hash equal for copies'      ((Get-NexorFileHash $a) -eq (Get-NexorFileHash $b))
    Check 'hash differs for other'     ((Get-NexorFileHash $a) -ne (Get-NexorFileHash $c))
    Check 'quick hash equal'           ((Get-NexorFileHash $a 4096) -eq (Get-NexorFileHash $b 4096))
    Check 'quick hash differs'         ((Get-NexorFileHash $a 4096) -ne (Get-NexorFileHash $c 4096))
    Check 'skip system dir'            (Test-NexorSkipBigDir 'WinSxS')
    Check 'keep user dir'              (-not (Test-NexorSkipBigDir 'SteamLibrary'))
} finally {
    Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
}

Write-Host 'config exclude and schedule'
$td = Join-Path $env:TEMP ('nexor-cfg-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $td -Force | Out-Null
try {
    $cfgText = @(
        'drives=C',
        'admin=0',
        'widget=0',
        'schedule=1',
        'exclude=D:\Work;E:\Games'
    ) -join [Environment]::NewLine
    Set-Content -LiteralPath (Join-Path $td 'nexor.cfg') -Value $cfgText -Encoding ASCII
    $c = Get-NexorConfig -BaseDir $td
    Check 'exclude parsed'        (@($c.Exclude).Count -eq 2)
    Check 'exclude first path'    (@($c.Exclude)[0] -eq 'D:\Work')
    Check 'schedule parsed'       ([bool]$c.Schedule)
} finally {
    Remove-Item -LiteralPath $td -Recurse -Force -ErrorAction SilentlyContinue
}

Write-Host 'disk map'
$dm = Join-Path $env:TEMP ('nexor-map-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $dm -Force | Out-Null
try {
    $sub = Join-Path $dm 'sub'
    New-Item -ItemType Directory -Path $sub -Force | Out-Null
    [IO.File]::WriteAllBytes((Join-Path $dm 'a.bin'), (New-Object byte[] 4096))
    [IO.File]::WriteAllBytes((Join-Path $sub 'b.bin'), (New-Object byte[] 8192))
    $out = Join-Path $dm 'map.json'
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $root 'lib\DiskMap.ps1') -Root $dm -Out $out -MaxDepth 2 | Out-Null
    $j = Get-Content -LiteralPath $out -Raw -Encoding UTF8 | ConvertFrom-Json
    Check 'map json created'      (Test-Path -LiteralPath $out)
    Check 'map total size'        ([long]$j.s -ge 12288)
    Check 'map has children'      (@($j.c).Count -ge 1)
} finally {
    Remove-Item -LiteralPath $dm -Recurse -Force -ErrorAction SilentlyContinue
}

if ($script:fail -gt 0) {
    Write-Host ('FAILED: ' + $script:fail)
    exit 1
}
Write-Host 'ALL TESTS PASSED'
exit 0

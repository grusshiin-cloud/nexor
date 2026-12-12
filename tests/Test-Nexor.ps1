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

if ($script:fail -gt 0) {
    Write-Host ('FAILED: ' + $script:fail)
    exit 1
}
Write-Host 'ALL TESTS PASSED'
exit 0

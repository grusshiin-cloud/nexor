param(
    [Parameter(Mandatory = $true)][string]$Root,
    [Parameter(Mandatory = $true)][string]$Out,
    [int]$MaxDepth = 4,
    [int]$MaxFiles = 24,
    [int]$MaxDirs = 40
)
$ErrorActionPreference = 'SilentlyContinue'

function Get-DirSize([string]$Path) {
    try {
        $s = (Get-ChildItem -LiteralPath $Path -Recurse -File -Force -ErrorAction SilentlyContinue | Measure-Object Length -Sum).Sum
        if ($s) { return [long]$s }
    } catch {}
    return [long]0
}

function Get-Node([string]$Path, [int]$Level) {
    $name = Split-Path -Leaf $Path
    if (-not $name) { $name = $Path }
    $files = New-Object System.Collections.ArrayList
    $dirs = New-Object System.Collections.ArrayList
    [long]$sum = 0
    try {
        foreach ($f in [System.IO.Directory]::EnumerateFiles($Path)) {
            try {
                $fi = New-Object System.IO.FileInfo($f)
                [void]$files.Add([pscustomobject]@{ n = $fi.Name; s = [long]$fi.Length; t = 'f' })
            } catch {}
        }
    } catch {}
    if ($Level -lt $MaxDepth) {
        try {
            foreach ($d in [System.IO.Directory]::EnumerateDirectories($Path)) {
                if ($d -match '(?i)\\System Volume Information$') { continue }
                $child = Get-Node $d ($Level + 1)
                if ($child.s -gt 0) { [void]$dirs.Add($child) }
            }
        } catch {}
    } else {
        $sum = Get-DirSize $Path
    }

    $dirList = @($dirs | Sort-Object s -Descending | Select-Object -First $MaxDirs)
    if ($dirs.Count -gt $MaxDirs) {
        $restSize = [long]0
        foreach ($d in @($dirs | Sort-Object s -Descending | Select-Object -Skip $MaxDirs)) { $restSize += [long]$d.s }
        if ($restSize -gt 0) { $dirList += [pscustomobject]@{ n = 'other folders'; s = $restSize; t = 'd'; c = @() } }
    }
    $fileList = @($files | Sort-Object s -Descending | Select-Object -First $MaxFiles)
    if ($files.Count -gt $MaxFiles) {
        $restFiles = [long]0
        foreach ($f in @($files | Sort-Object s -Descending | Select-Object -Skip $MaxFiles)) { $restFiles += [long]$f.s }
        if ($restFiles -gt 0) { $fileList += [pscustomobject]@{ n = 'other files'; s = $restFiles; t = 'f' } }
    }
    foreach ($d in $dirList) { $sum += [long]$d.s }
    foreach ($f in $fileList) { $sum += [long]$f.s }

    return [pscustomobject]@{ n = $name; s = $sum; t = 'd'; c = @(@($dirList) + @($fileList)) }
}

try {
    $tree = Get-Node $Root 0
    $tree.n = $Root
    $json = $tree | ConvertTo-Json -Depth 12 -Compress
    [System.IO.File]::WriteAllText($Out, $json, (New-Object System.Text.UTF8Encoding($false)))
} catch {
    [System.IO.File]::WriteAllText($Out, ('{"n":"' + $Root + '","s":0,"t":"d","c":[],"err":"' + $_.Exception.Message.Replace('"', '') + '"}'), (New-Object System.Text.UTF8Encoding($false)))
}

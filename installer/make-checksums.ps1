param([Parameter(Mandatory = $true)][string]$Dir)
$ErrorActionPreference = 'Stop'
$out = Join-Path $Dir 'SHA256SUMS.txt'
$lines = @()
Get-ChildItem -LiteralPath $Dir -File | Where-Object { $_.Name -ne 'SHA256SUMS.txt' } | Sort-Object Name | ForEach-Object {
    $h = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash
    $lines += ($h + '  ' + $_.Name)
}
Set-Content -LiteralPath $out -Value ($lines -join "`r`n") -Encoding ASCII
Write-Output $out

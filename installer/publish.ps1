<#
.SYNOPSIS
  Собирает NEXOR и публикует обновление на GitHub Releases.

.DESCRIPTION
  Поднимает версию, пересобирает NEXOR.exe и установщик, вшивает адрес обновлений
  вида https://github.com/<owner>/<repo>/releases/latest/download, кладёт в
  installer\output\release два файла (version.txt и NEXOR-Setup.exe) и, если задан
  токен, создаёт релиз и загружает их через GitHub API.

.EXAMPLE
  powershell -NoProfile -ExecutionPolicy Bypass -File installer\publish.ps1 -Repo "tenttello/nexor"

.EXAMPLE
  $env:GITHUB_TOKEN = "ghp_xxx"
  powershell -NoProfile -ExecutionPolicy Bypass -File installer\publish.ps1 -Repo "tenttello/nexor" -Notes "Поиск, сортировка, история"
#>
param(
    [Parameter(Mandatory = $true)][string]$Repo,
    [string]$Version = '',
    [string]$Notes = '',
    [string]$Token = $env:GITHUB_TOKEN,
    [string]$Iscc = '',
    [switch]$SkipUpload,
    [switch]$OpenPage
)
$ErrorActionPreference = 'Stop'
function Fail([string]$m) { Write-Host ('ОШИБКА: ' + $m) -ForegroundColor Red; exit 1 }

$root = Split-Path -Parent $PSScriptRoot
$ps1 = Join-Path $root 'NEXOR.ps1'
$cs = Join-Path $root 'launcher\NEXOR.cs'
$iss = Join-Path $root 'installer\nexor.iss'
foreach ($f in @($ps1, $cs, $iss)) { if (-not (Test-Path -LiteralPath $f)) { Fail ('не найден ' + $f) } }

# ---- версия ----
$src = [IO.File]::ReadAllText($ps1, [Text.Encoding]::UTF8)
$m = [regex]::Match($src, '\$Global:NexorVersion = ''([0-9.]+)''')
if (-not $m.Success) { Fail 'не нашёл строку версии в NEXOR.ps1' }
$old = $m.Groups[1].Value
if (-not $Version) {
    $p = $old.Split('.')
    $p[$p.Length - 1] = [string]([int]$p[$p.Length - 1] + 1)
    $Version = ($p -join '.')
}
$Version = $Version.Trim()
if ($Version -notmatch '^\d+\.\d+\.\d+$') { Fail ('версия должна быть вида 1.2.3, а не ' + $Version) }
$url = 'https://github.com/' + $Repo.Trim('/') + '/releases/latest/download'
Write-Host ('Версия: ' + $old + ' -> ' + $Version) -ForegroundColor Cyan
Write-Host ('Адрес обновлений: ' + $url) -ForegroundColor Cyan

# ---- правки версии и адреса ----
$src = [regex]::Replace($src, '(\$Global:NexorVersion = '')([0-9.]+)('')', ('${1}' + $Version + '${3}'))
[IO.File]::WriteAllText($ps1, $src, (New-Object Text.UTF8Encoding($true)))

$csT = [IO.File]::ReadAllText($cs, [Text.Encoding]::UTF8)
$csT = [regex]::Replace($csT, 'AssemblyVersion\("[0-9.]+"\)', ('AssemblyVersion("' + $Version + '.0")'))
$csT = [regex]::Replace($csT, 'AssemblyFileVersion\("[0-9.]+"\)', ('AssemblyFileVersion("' + $Version + '.0")'))
[IO.File]::WriteAllText($cs, $csT, (New-Object Text.UTF8Encoding($false)))

$issT = [IO.File]::ReadAllText($iss, [Text.Encoding]::UTF8)
$issT = [regex]::Replace($issT, 'AppVersion "[0-9.]+"', ('AppVersion "' + $Version + '"'))
$issT = [regex]::Replace($issT, '#define UpdateUrl ".*"', ('#define UpdateUrl "' + $url + '"'))
[IO.File]::WriteAllText($iss, $issT, (New-Object Text.UTF8Encoding($false)))

# заголовок краткой инструкции
$txt = Join-Path $root 'КАК УСТАНОВИТЬ.txt'
if (Test-Path -LiteralPath $txt) {
    $t = [IO.File]::ReadAllText($txt, [Text.Encoding]::UTF8)
    $t = [regex]::Replace($t, 'NEXOR [0-9]+\.[0-9]+\.[0-9]+ —', ('NEXOR ' + $Version + ' —'))
    [IO.File]::WriteAllText($txt, $t, (New-Object Text.UTF8Encoding($false)))
}

# ---- сборка exe ----
$csc = 'C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe'
$sma = 'C:\Windows\Microsoft.NET\assembly\GAC_MSIL\System.Management.Automation\v4.0_3.0.0.0__31bf3856ad364e35\System.Management.Automation.dll'
if (-not (Test-Path -LiteralPath $csc)) { Fail 'не найден csc.exe (.NET Framework 4)' }
if (-not (Test-Path -LiteralPath $sma)) { Fail 'не найден System.Management.Automation.dll' }
$exePath = Join-Path $root 'NEXOR.exe'
$cscArgs = @(
    '/nologo', '/target:winexe', '/optimize+',
    ('/win32icon:"' + (Join-Path $root 'NEXOR.ico') + '"'),
    ('/out:"' + $exePath + '"'),
    ('/r:"' + $sma + '"'),
    '/r:System.dll', '/r:System.Core.dll', '/r:System.Windows.Forms.dll', '/r:System.Drawing.dll',
    (Join-Path $root 'launcher\NEXOR.cs')
)
Write-Host 'Собираю NEXOR.exe...'
& $csc @cscArgs
if ($LASTEXITCODE -ne 0) { Fail 'csc завершился с ошибкой' }
Write-Host ('  готово: ' + $exePath) -ForegroundColor Green

# ---- сборка установщика ----
$candidates = @(
    $Iscc,
    'D:\DSH-Reports\tmp-setup\Inno\ISCC.exe',
    (Join-Path $env:LOCALAPPDATA 'Programs\Inno Setup 6\ISCC.exe'),
    'C:\Program Files (x86)\Inno Setup 6\ISCC.exe',
    'C:\Program Files\Inno Setup 6\ISCC.exe'
)
$isccExe = $candidates | Where-Object { $_ -and (Test-Path -LiteralPath $_) } | Select-Object -First 1
if (-not $isccExe) { Fail 'не найден ISCC.exe (Inno Setup 6). Укажите путь через -Iscc' }
Write-Host ('Собираю установщик через ' + $isccExe + '...')
& $isccExe $iss
if ($LASTEXITCODE -ne 0) { Fail 'ISCC завершился с ошибкой' }
$setup = Join-Path $root ('installer\output\NEXOR-Setup-' + $Version + '.exe')
if (-not (Test-Path -LiteralPath $setup)) { Fail ('установщик не появился: ' + $setup) }

# ---- комплект для релиза ----
$stage = Join-Path $root 'installer\output\release'
if (Test-Path -LiteralPath $stage) { Remove-Item -LiteralPath $stage -Recurse -Force }
New-Item -ItemType Directory -Path $stage | Out-Null
Copy-Item -LiteralPath $setup -Destination (Join-Path $stage 'NEXOR-Setup.exe') -Force
Set-Content -LiteralPath (Join-Path $stage 'version.txt') -Value $Version -Encoding ASCII
Write-Host ('Комплект релиза: ' + $stage) -ForegroundColor Green

# ---- публикация ----
$tag = 'v' + $Version
if ($SkipUpload) {
    Write-Host 'Загрузка пропущена (-SkipUpload).' -ForegroundColor Yellow
} elseif (-not $Token) {
    Write-Host 'Токен GitHub не задан: загрузите файлы вручную.' -ForegroundColor Yellow
    Write-Host ('  1) https://github.com/' + $Repo + '/releases/new')
    Write-Host ('  2) тег ' + $tag + ', прикрепите NEXOR-Setup.exe и version.txt из ' + $stage)
    if ($OpenPage) { Start-Process ('https://github.com/' + $Repo + '/releases/new') }
} else {
    try { [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12 } catch {}
    $headers = @{
        Authorization = 'token ' + $Token
        'User-Agent'  = 'NEXOR-publish'
        Accept        = 'application/vnd.github+json'
    }
    $release = $null
    try {
        $body = @{ tag_name = $tag; name = ('NEXOR ' + $Version); body = $Notes; draft = $false; prerelease = $false } | ConvertTo-Json
        $release = Invoke-RestMethod -Method Post -Uri ('https://api.github.com/repos/' + $Repo + '/releases') -Headers $headers -Body ([Text.Encoding]::UTF8.GetBytes($body)) -ContentType 'application/json'
        Write-Host ('Релиз создан: ' + $release.html_url) -ForegroundColor Green
    } catch {
        try {
            $release = Invoke-RestMethod -Method Get -Uri ('https://api.github.com/repos/' + $Repo + '/releases/tags/' + $tag) -Headers $headers
            Write-Host ('Релиз уже есть: ' + $release.html_url) -ForegroundColor Yellow
        } catch { Fail ('не удалось создать релиз: ' + $_.Exception.Message) }
    }
    $upload = ($release.upload_url -replace '\{.*$', '')
    foreach ($f in @((Join-Path $stage 'NEXOR-Setup.exe'), (Join-Path $stage 'version.txt'))) {
        $name = Split-Path $f -Leaf
        try {
            Invoke-RestMethod -Method Post -Uri ($upload + '?name=' + $name) -Headers $headers -Body ([IO.File]::ReadAllBytes($f)) -ContentType 'application/octet-stream' | Out-Null
            Write-Host ('  загружен ' + $name) -ForegroundColor Green
        } catch {
            Write-Host ('  не удалось загрузить ' + $name + ': ' + $_.Exception.Message) -ForegroundColor Yellow
        }
    }
}

Write-Host ''
Write-Host ('Готово. Установщик: ' + $setup)
Write-Host ('Обновления для клиентов: ' + $url)
Write-Host 'Не забудьте закоммитить и запушить исходники в репозиторий.'

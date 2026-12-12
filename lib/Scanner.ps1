# NEXOR Scanner - read-only audit engine. No system changes.
# Finding: Category, Severity (Safe/Caution/Never/Info), Title, Detail, Path, SizeBytes, CanDelete, How, Meta

# Paths that must never be offered for deletion, whatever the severity says.
$Global:NexorProtected = @(
    'Windows', 'Program Files', 'Program Files (x86)', 'ProgramData',
    'Users', 'System Volume Information', 'Recovery', 'PerfLogs',
    'Windows.old', '$Recycle.Bin', 'Documents and Settings'
)
# Sub-paths inside protected roots that are still fine to clean.
$Global:NexorSafeSub = @(
    '\Temp', '\tmp', '\Cache', '\Caches', '\CrashDumps', '\Crashpad',
    '\Code Cache', '\GPUCache', '\DawnCache', '\ShaderCache', '\Logs',
    '\Download', '\WER', '\Minidump', '\LiveKernelReports', '\Panther',
    '\INetCache', '\WebCache', '\ScopedDir', '\cache2', '\updater'
)
# Явные исключения: эти пути безопасно чистить, хотя они лежат внутри
# защищённых областей Windows. Список намеренно узкий — только конкретные папки.
$Global:NexorSafeExact = @(
    '(?i)^[A-Za-z]:\\Windows\\Temp(\\|$)',
    '(?i)^[A-Za-z]:\\Windows\\LiveKernelReports(\\|$)',
    '(?i)^[A-Za-z]:\\Windows\\SoftwareDistribution\\Download(\\|$)',
    '(?i)^[A-Za-z]:\\Windows\\Minidump(\\|$)',
    '(?i)^[A-Za-z]:\\Windows\\Logs\\CBS(\\|$)',
    '(?i)^[A-Za-z]:\\Windows\\Panther(\\|$)'
)

# Разрешать удаление находок внутри папок установленных программ (по умолчанию нет).
# Включается точечно на время создания конкретной находки — например, для остатков
# удалённых игр: их можно удалить, но автоматически они не отмечаются.
$Global:NexorAllowInsideApp = $false

# Запрещённые пути — вторая линия обороны. Совпадение с любым шаблоном
# означает «не удалять никогда», независимо от того, что решила категория скана.
# Это системные папки Windows, которые нельзя чистить вручную.
$Global:NexorDeny = @(
    '(?i)^[A-Za-z]:\\?$',
    '(?i)^[A-Za-z]:\\(Windows|Program Files|Program Files \(x86\)|ProgramData|Users|Recovery|PerfLogs|Windows\.old|Documents and Settings|System Volume Information|\$Recycle\.Bin)\\?$',
    '(?i)\\System Volume Information(\\|$)',
    '(?i)^[A-Za-z]:\\Windows\\(System32|SysWOW64|WinSxS|Installer|servicing|assembly|Fonts|Boot|EFI|CSC|SystemApps|Speech|Speech_OneCore|SystemResources)(\\|$)',
    '(?i)\\Windows\\WinSxS(\\|$)',
    '(?i)\\Windows\\Installer(\\|$)',
    '(?i)\\WinSxS(\\|$)',
    '(?i)\\DriverStore\\FileRepository(\\|$)',
    '(?i)^[A-Za-z]:\\Windows\\System32\\config(\\|$)',
    '(?i)\\Windows\\System32\\(config|DriverStore|spool|wbem|winevt|Tasks)(\\|$)',
    '(?i)^[A-Za-z]:\\Program Files( \(x86\))?\\(Common Files|WindowsApps|Windows Defender|Windows Defender Advanced Threat Protection|Windows NT|Windows Sidebar|Windows Mail|Windows Media Player|Windows Photo Viewer|WindowsPowerShell|Internet Explorer|Microsoft|Microsoft\.NET|Microsoft Office|Microsoft SQL Server|Microsoft Update Health Tools|dotnet|Reference Assemblies|MSBuild|ModifiableWindowsApps|Uninstall Information|NVIDIA Corporation|Realtek|Intel|AMD)(\\|$)',
    '(?i)^[A-Za-z]:\\ProgramData\\(Package Cache|Microsoft\\Crypto|Microsoft\\Windows\\SystemData|Microsoft\\Windows Defender|Microsoft\\Windows\\AppRepository|Microsoft\\Windows\\Appx|Microsoft\\Windows\\Caches)(\\|$)',
    # Системные папки Windows, которые нельзя удалять целиком. Содержимое
    # некоторых из них чистится отдельными правилами, но сама папка - никогда.
    '(?i)^[A-Za-z]:\\Windows\\(Temp|Prefetch|Panther|Minidump|LiveKernelReports|Logs|SoftwareDistribution|MEMORY\.DMP|SystemTemp|WinSxS|Installer)(\\|$)',
    '(?i)^[A-Za-z]:\\Windows\\[^\\]+\.(dmp|etl|evtx)$'
)

function Get-NexorAppFolder {
    param($App)
    # 1) InstallLocation, если реально существует
    $cand = @()
    $cand += ([string]$App.InstallLocation)
    # 2) папка из UninstallString / QuietUninstallString
    foreach ($u in @([string]$App.UninstallString, [string]$App.QuietUninstallString)) {
        if ($u -and $u.Trim()) {
            $s = $u.Trim()
            $m = [regex]::Match($s, '^"([^"]+)"')
            if (-not $m.Success) { $m = [regex]::Match($s, '^([A-Za-z]:\\[^\s"]+)') }
            if ($m.Success) { $cand += (Split-Path -Parent $m.Groups[1].Value) }
        }
    }
    # 3) папка из DisplayIcon
    $di = ([string]$App.DisplayIcon).Trim().Trim('"')
    if ($di) {
        if ($di -match '^(.+?\.exe)') { $cand += (Split-Path -Parent $Matches[1]) }
        elseif ($di -match '^(.+),[0-9-]+$') { $cand += (Split-Path -Parent $Matches[1].Trim('"')) }
    }
    foreach ($c in $cand) {
        $p = ([Environment]::ExpandEnvironmentVariables($c)).Trim().Trim('"')
        if ($p.Length -gt 3 -and [System.IO.Directory]::Exists($p)) { return $p }
    }
    return ''
}

# Папка содержит саму программу (exe), а не только данные?
# Так бывает у Roblox, Discord, Telegram, VS Code — они ставятся прямо в AppData.
function Test-NexorFolderHasProgram {
    param([string]$Path, [int]$MaxDepth = 3)
    if (-not $Path -or -not [System.IO.Directory]::Exists($Path)) { return $false }
    $queue = New-Object System.Collections.Queue
    $queue.Enqueue(@($Path, 0))
    $seen = 0
    while ($queue.Count -gt 0 -and $seen -lt 4000) {
        $item = $queue.Dequeue()
        $dir = $item[0]; $depth = $item[1]
        $seen++
        try {
            $di = New-Object System.IO.DirectoryInfo($dir)
            foreach ($f in $di.EnumerateFiles()) {
                if ($f.Extension -ieq '.exe' -and $f.Length -gt 200KB) { return $true }
            }
            if ($depth -lt $MaxDepth) {
                foreach ($sd in $di.EnumerateDirectories()) {
                    if ($sd.Attributes -band [System.IO.FileAttributes]::ReparsePoint) { continue }
                    $queue.Enqueue(@($sd.FullName, ($depth + 1)))
                }
            }
        } catch {}
    }
    return $false
}

# ============================================================
#  Настройки NEXOR (создаётся установщиком, можно править руками):
#  nexor.cfg в папке программы:
#    drives=C,D,E   — каким дискам разрешён доступ (пусто = всем)
#    admin=1        — программа запускается с правами администратора
#    widget=1       — мониторинг в трее включён при установке
# ============================================================
function Get-NexorConfig {
    param([string]$BaseDir)
    $cfg = [pscustomobject]@{ Drives = @(); Admin = $false; Widget = $false; UpdateUrl = ''; Exclude = @(); Schedule = $false }
    $bases = @($BaseDir) + @($PSScriptRoot, (Split-Path -Parent $PSScriptRoot), 'D:\NEXOR', 'C:\Program Files\NEXOR')
    foreach ($base in $bases) {
        if (-not $base) { continue }
        $f = Join-Path $base 'nexor.cfg'
        if (-not [System.IO.File]::Exists($f)) { continue }
        try {
            foreach ($line in [System.IO.File]::ReadAllLines($f)) {
                $t = $line.Trim()
                if ($t -match '^(?i)drives\s*=\s*(.*)$') {
                    $cfg.Drives = @($Matches[1].ToUpper() -split '[^A-Z]+' | Where-Object { $_ }) | Sort-Object -Unique
                }
                if ($t -match '^(?i)admin\s*=\s*(\d+)$' -and $Matches[1] -eq '1') { $cfg.Admin = $true }
                if ($t -match '^(?i)widget\s*=\s*(\d+)$' -and $Matches[1] -eq '1') { $cfg.Widget = $true }
                if ($t -match '^(?i)update_url\s*=\s*(.+)$') { $cfg.UpdateUrl = $Matches[1].Trim() }
                if ($t -match '^(?i)schedule\s*=\s*(\d+)$') { $cfg.Schedule = ($Matches[1] -eq '1') }
                if ($t -match '^(?i)exclude\s*=\s*(.*)$') {
                    $cfg.Exclude = @($Matches[1] -split ';' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
                }
            }
        } catch {}
        break
    }
    return $cfg
}

# Сохранить настройки в nexor.cfg рядом с программой.
function Save-NexorConfig {
    param([string]$BaseDir, $Drives, [bool]$Admin, [bool]$Widget, [string]$UpdateUrl, $Exclude = @(), [bool]$Schedule = $false)
    if (-not $BaseDir) { return $false }
    $lines = @(
        '# NEXOR configuration',
        '# drives     = list of disks allowed to scan (A,B,C...). Empty = all fixed disks',
        '# admin      = 1 run as administrator',
        '# widget     = 1 monitoring widget in tray at logon',
        '# update_url = base URL of the update folder (version.txt + NEXOR-Setup.exe)',
        '# schedule   = 1 weekly scheduled scan (Sunday 10:00)',
        '# exclude    = paths (semicolon-separated) never to scan or delete',
        ('drives=' + (@($Drives) -join ',')),
        ('admin=' + $(if ($Admin) { '1' } else { '0' })),
        ('widget=' + $(if ($Widget) { '1' } else { '0' })),
        ('schedule=' + $(if ($Schedule) { '1' } else { '0' }))
    )
    if ($UpdateUrl) { $lines += ('update_url=' + $UpdateUrl.Trim()) }
    if (@($Exclude).Count -gt 0) { $lines += ('exclude=' + (@($Exclude) -join ';')) }
    try {
        [System.IO.File]::WriteAllLines((Join-Path $BaseDir 'nexor.cfg'), $lines, (New-Object System.Text.UTF8Encoding($false)))
        return $true
    } catch { return $false }
}

# Буквы дисков, разрешённых настройками (пусто = все фиксированные).
function Get-NexorAllowedLetters {
    $cfg = Get-NexorConfig
    if ($cfg.Drives -and @($cfg.Drives).Count -gt 0) { return @($cfg.Drives) }
    return @([System.IO.DriveInfo]::GetDrives() | Where-Object { $_.DriveType -eq [System.IO.DriveType]::Fixed -and $_.IsReady } | ForEach-Object { $_.Name.Substring(0,1).ToUpper() })
}

# Путь лежит на разрешённом диске? Для путей без буквы (реестр, службы) — да.
function Test-NexorDriveAllowed {
    param([string]$Path)
    if (-not $Path) { return $true }
    $m = [regex]::Match($Path, '^([A-Za-z]):\\')
    if (-not $m.Success) { return $true }
    $allowed = @(Get-NexorAllowedLetters)
    if ($allowed.Count -eq 0) { return $true }
    return ($allowed -contains $m.Groups[1].Value.ToUpper())
}

# Разрешённые пользователем диски. Пусто в настройках = все фиксированные диски.
function Get-NexorDrives {
    $cfg = Get-NexorConfig
    $all = @([System.IO.DriveInfo]::GetDrives() | Where-Object { $_.DriveType -eq [System.IO.DriveType]::Fixed -and $_.IsReady })
    if (-not $cfg.Drives -or $cfg.Drives.Count -eq 0) { return $all }
    return @($all | Where-Object { $cfg.Drives -contains $_.Name.Substring(0,1).ToUpper() })
}

# То же в виде списка букв с двоеточием: @('C:', 'D:')
function Get-NexorDriveLetters {
    return @((Get-NexorDrives) | ForEach-Object { $_.Name.Substring(0,1).ToUpper() + ':' })
}

function Test-NexorSafePath {
    param([string]$Path)
    if (-not $Path) { return $false }
    $p = $Path.Trim()
    if ($p -eq '' -or $p -eq 'Корзина') { return $false }
    if ($p -notmatch '^[A-Za-z]:\\') { return $false }
    if ($p -match '→') { return $false }
    # Канонизация: убирает '..', 8.3-имена (PROGRA~1), лишние слэши и точки,
    # чтобы обходные пути вроде C:\Foo\..\Windows\Temp не проскочили мимо проверок.
    try { $p = [System.IO.Path]::GetFullPath($p) } catch { return $false }
    if ($p -match '^[A-Za-z]:\\?$') { return $false }
    # a protected top-level folder exactly, e.g. C:\Windows
    foreach ($prot in $Global:NexorProtected) {
        $full = $p.TrimEnd('\')
        if ($full -match ('(?i)^[A-Za-z]:\\' + [regex]::Escape($prot) + '$')) { return $false }
    }
    # Явные исключения: эти пути безопасно чистить, хотя они лежат внутри
    # защищённых областей Windows.
    foreach ($ex in $Global:NexorSafeExact) {
        if ($p -match $ex) { return $true }
    }
    # Вторая линия обороны: системные подпапки, которые нельзя трогать ни при каких
    # обстоятельствах, даже если категория по ошибке пометит их как мусор.
    foreach ($deny in $Global:NexorDeny) {
        if ($p -match $deny) { return $false }
    }
    return $true
}

# Размер так, как его видит человек. Меньше мегабайта тоже показываем.
# Хеш файла. MaxBytes > 0 — быстрый «отпечаток» первых байтов (для больших файлов).
function Get-NexorFileHash {
    param([string]$Path, [long]$MaxBytes = 0)
    if (-not $Path) { return '' }
    $sha = $null
    try {
        $sha = [System.Security.Cryptography.SHA256]::Create()
        $fs = [System.IO.File]::Open($Path, 'Open', 'Read', 'Read')
        try {
            if ($MaxBytes -gt 0) {
                $buf = New-Object byte[] ([int]$MaxBytes)
                $read = $fs.Read($buf, 0, $buf.Length)
                $h = $sha.ComputeHash($buf, 0, $read)
            } else {
                $h = $sha.ComputeHash($fs)
            }
            return ([BitConverter]::ToString($h)).Replace('-', '')
        } finally { $fs.Dispose() }
    } catch { return '' }
    finally { if ($sha) { $sha.Dispose() } }
}

# Папки, которые не интересны при поиске больших файлов и дубликатов.
function Test-NexorSkipBigDir([string]$Name) {
    return ($Name -match '(?i)^(Windows|WinSxS|System32|SysWOW64|Installer|DriverStore|DriverStore\\FileRepository|System Volume Information|\$Recycle\.Bin|Recovery|node_modules|\.git|servicing|assembly|Catroot|Catroot2|Prefetch)$')
}

function Format-Size([long]$b) {
    if ($b -le 0) { return '0' }
    if ($b -ge 1GB) { return ('{0:N2} ГБ' -f ($b / 1GB)) }
    if ($b -ge 1MB) { return ('{0:N0} МБ' -f ($b / 1MB)) }
    if ($b -ge 1KB) { return ('{0:N0} КБ' -f ($b / 1KB)) }
    return ('{0} Б' -f $b)
}

# ============================================================
#  Поиск «мусорных» имён файлов (*.tmp, *.old, *.dmp ...).
#  Собираем один regex: так проверка одного имени дешевле 14 масок.
#  ВАЖНО: заменяем звёздочку в уже экранированной строке через .Replace,
#  а не через -replace (иначе остаётся обратный слэш и шаблон никогда
#  не совпадает с именем файла).
# ============================================================
function New-NexorJunkNameRegex {
    $masks = @('*.tmp', '*.temp', '*.old', '*.gid', '*.fts', '*.dmp', 'thumbs.db', '*.db$', '*.$db', '*.~mp', '*._mp', '*.___', '*.---', '*.??$', '*.??~')
    $parts = foreach ($m in $masks) {
        ([regex]::Escape($m)).Replace('\*', '.*').Replace('\?', '.')
    }
    return ('^(' + (@($parts) -join '|') + ')$')
}

# ============================================================
#  Разбор UninstallString из реестра.
#  Возвращает exe, аргументы и признак MSI. MSI-записи выглядят как
#  "MsiExec.exe /X{GUID}" — такого файла в текущей папке нет, поэтому
#  подставляем системный msiexec.exe и меняем /I на /X.
# ============================================================
function Parse-UninstallCommand {
    param([string]$Uninstall)
    $raw = ([string]$Uninstall).Trim()
    $res = [pscustomobject]@{ Exe = ''; Args = ''; IsMsi = $false; Raw = $raw }
    if (-not $raw) { return $res }

    $exe = ''
    $a = ''
    if ($raw -match '^\s*"([^"]+)"\s*(.*)$') {
        $exe = $Matches[1]; $a = $Matches[2]
    } elseif ($raw -match '^(?<exe>[A-Za-z]:\\[^\r\n]*?\.(?:exe|msi))\s*(?<args>.*)$') {
        $exe = $Matches['exe']; $a = $Matches['args']
    } elseif ($raw -match '^(?<exe>[^\s]+\.(?:exe|msi))\s*(?<args>.*)$') {
        $exe = $Matches['exe']; $a = $Matches['args']
    } else {
        $exe = $raw
    }

    $exe = ([Environment]::ExpandEnvironmentVariables($exe.Trim().Trim('"'))).Trim()
    $a = $a.Trim()

    if ($exe -match '^(?i)msiexec(\.exe)?$' -or $exe -match '(?i)\\msiexec\.exe$') {
        $res.IsMsi = $true
        $res.Exe = Join-Path $env:SystemRoot 'System32\msiexec.exe'
        # /I{GUID} открывает «изменить», для удаления нужен /X
        $a = $a -replace '(?i)^\s*/I(?=\s|$|\{)', '/X'
        $res.Args = $a
        return $res
    }
    if ($exe -match '(?i)\.msi$') {
        $res.IsMsi = $true
        $res.Exe = Join-Path $env:SystemRoot 'System32\msiexec.exe'
        $res.Args = ('/x "' + $exe + '" ' + $a).Trim()
        return $res
    }

    $res.Exe = $exe
    $res.Args = $a
    return $res
}

# Лист реестра относится к этой программе?
# Строгое совпадение по имени/издателю; общие слова (Microsoft, Google ...)
# сами по себе остатком не считаются, иначе удаляется весь HKLM\SOFTWARE\Microsoft.
function Test-NexorResidueLeaf {
    param([string]$Leaf, [string]$Name, [string]$Publisher)
    if (-not $Leaf) { return $false }
    $clean = { param($s) [regex]::Replace(([string]$s).ToLowerInvariant(), '[^a-z0-9а-яё]+', '') }
    $l = & $clean $Leaf
    if ($l.Length -lt 3) { return $false }
    # Общие «зонтичные» ключи: их удаление стирает данные десятков программ.
    $generic = @('microsoft', 'windows', 'wow6432node', 'classes', 'clients', 'policies',
                 'registeredapplications', 'uninstall', 'installer', 'commonfiles',
                 'programfiles', 'system', 'software')
    if ($generic -contains $l) { return $false }

    $n = & $clean $Name
    if ($n -and $l -eq $n) { return $true }

    # «Edge» для «Microsoft Edge», «Chrome» для «Google Chrome»
    $words = @([regex]::Split(([string]$Name).ToLowerInvariant(), '[^a-z0-9а-яё]+') | Where-Object { $_.Length -ge 3 })
    if ($words -contains ([string]$Leaf).ToLowerInvariant()) { return $true }

    $p = & $clean $Publisher
    if ($p.Length -ge 4) {
        if ($l -eq $p) { return $true }
        if ($l.Length -ge 4 -and ($p.StartsWith($l) -or $l.StartsWith($p))) { return $true }
    }
    if ($l.Length -ge 5 -and $n -and ($n.StartsWith($l) -or $l.StartsWith($n))) { return $true }
    return $false
}

# Папка находится внутри известной папки установки?
function Test-NexorUnderFolder {
    param([string]$Path, $Folders)
    if (-not $Path -or -not $Folders) { return $false }
    $p = $Path.TrimEnd('\')
    foreach ($f in $Folders) {
        if (-not $f) { continue }
        $r = ([string]$f).TrimEnd('\')
        if ($r.Length -le 3) { continue }
        if ($p -ieq $r) { return $true }
        if ($p.StartsWith($r + '\', [StringComparison]::OrdinalIgnoreCase)) { return $true }
    }
    return $false
}

# Пользователь нажал «Остановить»?
function Test-NexorCancelled {
    param($Progress)
    try { if ($Progress -and $Progress['Cancel']) { return $true } } catch {}
    return $false
}

# ============================================================
#  Единый индекс: что РЕАЛЬНО установлено на этом ПК прямо сейчас.
#  Источники: реестр Uninstall (MSI + обычные), Appx/Магазин, Steam,
#  Epic, GOG, Battle.net, Ubisoft, EA, Riot, Xbox, запущенные процессы
#  и факт существования установочной папки.
# ============================================================
function Get-NexorInstalledIndex {
    $idx = [pscustomobject]@{
        Names    = New-Object System.Collections.Generic.HashSet[string]  # нормализованные имена
        Words    = New-Object System.Collections.Generic.HashSet[string]  # отдельные слова из имён
        Folders  = New-Object System.Collections.Generic.List[string]     # папки установки
        Steam    = New-Object System.Collections.ArrayList
        All      = New-Object System.Collections.ArrayList
    }

    function Add-Name($n) {
        if (-not $n -or $n.Trim().Length -lt 2) { return }
        $t = $n.Trim()
        [void]$idx.Names.Add($t.ToLower())
        foreach ($w in ([regex]::Split($t.ToLower(), '[^a-z0-9а-яё]+'))) {
            if ($w.Length -ge 3) { [void]$idx.Words.Add($w) }
        }
    }
    function Add-Folder($f) {
        if (-not $f) { return }
        $p = ([Environment]::ExpandEnvironmentVariables($f)).Trim().Trim('"')
        if ($p.Length -gt 3 -and [System.IO.Directory]::Exists($p)) {
            $t = $p.TrimEnd('\')
            if (-not $idx.Folders.Contains($t)) { $idx.Folders.Add($t) }
        }
    }

    # --- 1. реестр: обычные программы и MSI ---
    foreach ($k in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*')) {
        foreach ($a in (Get-ItemProperty $k -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName })) {
            Add-Name ([string]$a.DisplayName)
            # издателя тоже учитываем: папки в AppData часто названы по издателю
            # (Larian Studios, Firaxis Games, Sports Interactive), а не по игре
            Add-Name ([string]$a.Publisher)
            Add-Folder ([string]$a.InstallLocation)
            $di = ([string]$a.DisplayIcon).Trim().Trim('"')
            if ($di -match '^(.+?\.exe)') { Add-Folder (Split-Path -Parent $Matches[1]) }
            foreach ($u in @([string]$a.UninstallString, [string]$a.QuietUninstallString)) {
                if ($u -and $u -match '([A-Za-z]:\\[^"]+\.(exe|msi))') { Add-Folder (Split-Path -Parent $Matches[1]) }
            }
            [void]$idx.All.Add([pscustomobject]@{ Source = 'Реестр'; Name = [string]$a.DisplayName; Uninstall = [string]$a.UninstallString })
        }
    }

    # --- 2. приложения Магазина (Appx) ---
    try {
        foreach ($p in (Get-AppxPackage -ErrorAction Stop | Where-Object { $_.Name })) {
            Add-Name ([string]$p.Name)
            if ($p.InstallLocation) { Add-Folder ([string]$p.InstallLocation) }
            [void]$idx.All.Add([pscustomobject]@{ Source = 'Магазин'; Name = [string]$p.Name; Uninstall = '' })
        }
    } catch {}

    # --- 3. игровые платформы ---
    $steam = @(Get-NexorSteamInfo)
    foreach ($s in $steam) {
        [void]$idx.Steam.Add($s)
        Add-Folder $s.Root
        foreach ($g in $s.Games) {
            Add-Name $g.Name
            Add-Folder $g.Dir
            [void]$idx.All.Add([pscustomobject]@{ Source = 'Steam'; Name = $g.Name; Uninstall = '' })
        }
    }
    # Epic
    $epicManifests = 'C:\ProgramData\Epic\EpicGamesLauncher\Data\Manifests'
    if ([System.IO.Directory]::Exists($epicManifests)) {
        foreach ($f in (Get-ChildItem -LiteralPath $epicManifests -Filter '*.item' -File -ErrorAction SilentlyContinue)) {
            try {
                $j = [System.IO.File]::ReadAllText($f.FullName) | ConvertFrom-Json
                if ($j.DisplayName) { Add-Name ([string]$j.DisplayName) }
                if ($j.InstallLocation) { Add-Folder ([string]$j.InstallLocation) }
                [void]$idx.All.Add([pscustomobject]@{ Source = 'Epic'; Name = [string]$j.DisplayName; Uninstall = '' })
            } catch {}
        }
    }
    # GOG
    foreach ($gk in @('HKLM:\SOFTWARE\WOW6432Node\GOG.com\Games\*', 'HKLM:\SOFTWARE\GOG.com\Games\*')) {
        foreach ($g in (Get-ItemProperty $gk -ErrorAction SilentlyContinue)) {
            if ($g.gameName) { Add-Name ([string]$g.gameName) }
            if ($g.path) { Add-Folder ([string]$g.path) }
        }
    }
    # Battle.net / Blizzard
    foreach ($bk in @('HKLM:\SOFTWARE\WOW6432Node\Blizzard Entertainment\*', 'HKLM:\SOFTWARE\Blizzard Entertainment\*')) {
        foreach ($b in (Get-ItemProperty $bk -ErrorAction SilentlyContinue)) {
            if ($b.PSChildName) { Add-Name ([string]$b.PSChildName) }
            if ($b.InstallPath) { Add-Folder ([string]$b.InstallPath) }
        }
    }
    # Ubisoft
    foreach ($uk in @('HKLM:\SOFTWARE\WOW6432Node\Ubisoft\Launcher\Installs\*', 'HKLM:\SOFTWARE\Ubisoft\Launcher\Installs\*')) {
        foreach ($u in (Get-ItemProperty $uk -ErrorAction SilentlyContinue)) {
            if ($u.InstallDir) { Add-Folder ([string]$u.InstallDir) }
        }
    }
    # EA / Origin
    foreach ($ek in @('HKLM:\SOFTWARE\WOW6432Node\EA Games\*', 'HKLM:\SOFTWARE\EA Games\*', 'HKLM:\SOFTWARE\Electronic Arts\*')) {
        foreach ($e in (Get-ItemProperty $ek -ErrorAction SilentlyContinue)) {
            Add-Name ([string]$e.PSChildName)
            if ($e.InstallLocation) { Add-Folder ([string]$e.InstallLocation) }
        }
    }
    # Xbox / XboxGames
    foreach ($d in @(Get-NexorDriveLetters)) {
        if ([System.IO.Directory]::Exists("$d\XboxGames")) { Add-Folder "$d\XboxGames" }
    }
    # Riot
    foreach ($rk in @('HKLM:\SOFTWARE\WOW6432Node\Riot Games\*', 'HKLM:\SOFTWARE\Riot Games\*')) {
        foreach ($r in (Get-ItemProperty $rk -ErrorAction SilentlyContinue)) { Add-Name ([string]$r.PSChildName) }
    }

    # --- 4. «тихие» установки в папке Programs ---
    # YandexMusic, VS Code, DeepSeek Harness и другие ставятся сюда,
    # не всегда оставляя запись в реестре Uninstall.
    foreach ($progRoot in @((Join-Path $env:LOCALAPPDATA 'Programs'), (Join-Path $env:LOCALAPPDATA 'Programs\Common'))) {
        if (-not [System.IO.Directory]::Exists($progRoot)) { continue }
        foreach ($d in (Get-ChildItem -LiteralPath $progRoot -Directory -Force -ErrorAction SilentlyContinue)) {
            Add-Name $d.Name
            Add-Folder $d.FullName
            [void]$idx.All.Add([pscustomobject]@{ Source = 'Programs'; Name = $d.Name; Uninstall = '' })
        }
    }

    # --- 5. что запущено прямо сейчас: точно установлено ---
    foreach ($pr in (Get-Process -ErrorAction SilentlyContinue)) {
        try {
            if ($pr.Path -and $pr.Path.Length -gt 3) {
                Add-Name ([System.IO.Path]::GetFileNameWithoutExtension($pr.Path))
                Add-Folder (Split-Path -Parent $pr.Path)
            }
        } catch {}
    }

    return $idx
}

# Проверка: папка принадлежит установленной программе/игре?
function Test-NexorKnownApp {
    param([string]$Name, $Index)
    if (-not $Name -or -not $Index) { return $false }
    $n = $Name.ToLower().Trim()
    if ($n.Length -lt 2) { return $false }
    if ($Index.Names.Contains($n)) { return $true }
    $clean = ($n -replace '[_\-\.]', ' ').Trim()
    if ($Index.Names.Contains($clean)) { return $true }
    foreach ($w in ([regex]::Split($clean, '\s+'))) {
        if ($w.Length -ge 3 -and $Index.Words.Contains($w)) { return $true }
    }
    foreach ($nm in $Index.Names) {
        if ($nm.Length -ge 4 -and ($nm.Contains($clean) -or $clean.Contains($nm))) { return $true }
    }
    return $false
}

# Папки установленных программ и игр: внутри них NEXOR никогда ничего не удаляет.
function Get-NexorAppRoots {
    param($Index)
    $roots = New-Object System.Collections.Generic.List[string]
    if ($Index) { foreach ($f in $Index.Folders) { $roots.Add($f.TrimEnd('\')) } }
    if ($Index -and $Index.Steam) {
        foreach ($s in $Index.Steam) {
            if ($s.Root -and [System.IO.Directory]::Exists($s.Root)) { $roots.Add($s.Root.TrimEnd('\')) }
        }
    }
    foreach ($d in @(Get-NexorDriveLetters)) {
        if (-not [System.IO.Directory]::Exists($d + '\')) { continue }
        foreach ($c in @("$d\Epic Games", "$d\Wargaming.net", "$d\Riot Games", "$d\Battle.net", "$d\Origin Games", "$d\Ubisoft", "$d\GOG Galaxy", "$d\XboxGames", "$d\Games")) {
            if ([System.IO.Directory]::Exists($c)) { $roots.Add($c.TrimEnd('\')) }
        }
    }
    return @($roots | Sort-Object -Unique)
}

# Steam: что установлено сейчас (есть appmanifest) и что осталось от удалённых игр.
function Get-NexorSteamInfo {
    $out = New-Object System.Collections.ArrayList
    foreach ($d in @(Get-NexorDriveLetters)) {
        if (-not [System.IO.Directory]::Exists($d + '\')) { continue }
        foreach ($c in @("$d\Steam", "$d\SteamLibrary", "$d\Program Files (x86)\Steam", "$d\Program Files\Steam")) {
            if (-not [System.IO.Directory]::Exists($c)) { continue }
            if (-not [System.IO.Directory]::Exists($c + '\steamapps')) { continue }
            $libs = New-Object System.Collections.ArrayList
            [void]$libs.Add($c + '\steamapps')
            $lf = $c + '\steamapps\libraryfolders.vdf'
            if ([System.IO.File]::Exists($lf)) {
                foreach ($line in [System.IO.File]::ReadAllLines($lf)) {
                    $m = [regex]::Match($line, '"path"\s+"([^"]+)"')
                    if ($m.Success) {
                        $p = $m.Groups[1].Value -replace '\\\\', '\'
                        $sa = $p.TrimEnd('\') + '\steamapps'
                        if (-not $libs.Contains($sa)) { [void]$libs.Add($sa) }
                    }
                }
            }
            $games = New-Object System.Collections.ArrayList
            $byId = @{}
            foreach ($lib in $libs) {
                if (-not [System.IO.Directory]::Exists($lib)) { continue }
                foreach ($acf in @(Get-ChildItem -LiteralPath $lib -Filter 'appmanifest_*.acf' -File -ErrorAction SilentlyContinue)) {
                    $txt = ''
                    try { $txt = [System.IO.File]::ReadAllText($acf.FullName) } catch { continue }
                    $id = ''; $nm = ''; $inst = ''
                    $m1 = [regex]::Match($txt, '"appid"\s+"(\d+)"'); if ($m1.Success) { $id = $m1.Groups[1].Value }
                    $m2 = [regex]::Match($txt, '"name"\s+"([^"]+)"'); if ($m2.Success) { $nm = $m2.Groups[1].Value }
                    $m3 = [regex]::Match($txt, '"installdir"\s+"([^"]+)"'); if ($m3.Success) { $inst = $m3.Groups[1].Value }
                    if (-not $id) { $id = ($acf.BaseName -replace 'appmanifest_', '') }
                    $dir = ''
                    if ($inst) { $dir = (Split-Path -Parent $lib) + '\steamapps\common\' + $inst }
                    $g = [pscustomobject]@{ Id = $id; Name = $nm; Dir = $dir; Installed = $true }
                    [void]$games.Add($g)
                    if ($id) { $byId[$id] = $g }
                }
            }
            $common = $c + '\steamapps\common'
            $folders = @()
            if ([System.IO.Directory]::Exists($common)) {
                foreach ($f in @(Get-ChildItem -LiteralPath $common -Directory -Force -ErrorAction SilentlyContinue)) {
                    $known = $false
                    foreach ($g in $games) { if ($g.Dir -and ($g.Dir.TrimEnd('\') -ieq $f.FullName.TrimEnd('\'))) { $known = $true; break } }
                    if (-not $known) { $folders += [pscustomobject]@{ Name = $f.Name; Path = $f.FullName } }
                }
            }
            $ud = $c + '\userdata'
            $udOrphan = @()
            if ([System.IO.Directory]::Exists($ud)) {
                foreach ($u in @(Get-ChildItem -LiteralPath $ud -Directory -Force -ErrorAction SilentlyContinue)) {
                    if ($u.Name -eq '0' -or $u.Name -eq 'anonymous') { continue }
                    foreach ($aid in @(Get-ChildItem -LiteralPath $u.FullName -Directory -Force -ErrorAction SilentlyContinue)) {
                        if ($byId.ContainsKey($aid.Name)) { continue }
                        $udOrphan += [pscustomobject]@{ AppId = $aid.Name; Path = $aid.FullName }
                    }
                }
            }
            [void]$out.Add([pscustomobject]@{ Root = $c; Games = @($games); LeftoverFolders = @($folders); LeftoverUserdata = @($udOrphan) })
        }
    }
    return @($out)
}

function Test-NexorInsideApp {
    param([string]$Path, $Roots)
    if (-not $Path -or -not $Roots) { return $false }
    $p = $Path.Trim()
    foreach ($r in $Roots) {
        if ($p.Length -le $r.Length) { continue }
        if ($p.StartsWith($r + '\', [StringComparison]::OrdinalIgnoreCase)) { return $true }
    }
    return $false
}

function New-Finding {
    param($Category, $Severity, $Title, $Detail, $Path, [long]$SizeBytes, $CanDelete, $How, $Meta, $AutoCheck)
    # Hard guard: nothing outside a protected root may be marked deletable.
    $safeDel = $false
    if ($CanDelete) {
        # Проверяем КАЖДУЮ строку многострочного пути, а не только первую:
        # если хоть одна не проходит — вся находка не удаляется.
        $safeDel = $true
        foreach ($l in ($Path -split "`n")) {
            $line = $l.Trim()
            if (-not $line) { continue }
            if (-not (Test-NexorSafePath $line)) { $safeDel = $false; break }
            # ...и ничего внутри установленной программы или игровой папки.
            # Исключение — остатки удалённых игр: они помечены $Global:NexorAllowInsideApp,
            # пользователь вправе их удалить, но галочка сама не ставится.
            if ($Global:NexorAppRoots -and (Test-NexorInsideApp $line $Global:NexorAppRoots)) {
                if (-not $Global:NexorAllowInsideApp) { $safeDel = $false; break }
            }
        }
    }
    # AutoCheck = должен ли пункт попадать под «Выбрать всё безопасное».
    # По умолчанию — да, только для реально безопасного и удаляемого.
    $auto = $true
    if ($null -ne $AutoCheck) { $auto = [bool]$AutoCheck }
    return [pscustomobject]@{
        Category  = $Category
        Severity  = $Severity
        Title     = $Title
        Detail    = $Detail
        Path      = $Path
        SizeBytes = $SizeBytes
        CanDelete = $safeDel
        AutoCheck = ($auto -and $safeDel)
        How       = $How
        Meta      = $Meta
    }
}

function Get-NexorDirInfo {
    param([string]$Path)
    $files = 0; [long]$bytes = 0; $denied = 0
    if (-not [System.IO.Directory]::Exists($Path)) { return [pscustomobject]@{ Files = 0; Bytes = 0; Denied = 0; Exists = $false } }
    $stack = New-Object System.Collections.Stack
    $stack.Push($Path)
    while ($stack.Count -gt 0) {
        $d = $stack.Pop()
        try {
            $di = New-Object System.IO.DirectoryInfo($d)
            foreach ($f in $di.EnumerateFiles()) { $files++; $bytes += $f.Length }
            foreach ($sd in $di.EnumerateDirectories()) {
                if ($sd.Attributes -band [System.IO.FileAttributes]::ReparsePoint) { continue }
                $stack.Push($sd.FullName)
            }
        } catch { $denied++ }
    }
    return [pscustomobject]@{ Files = $files; Bytes = $bytes; Denied = $denied; Exists = $true }
}

function Invoke-NexorScan {
    param([string]$Mode = 'All', $Progress, $Results)

    function Say($pct, $phase) {
        if (-not $Progress) { return }
        # Проценты только растут: этапы идут не строго по возрастанию,
        # иначе полоса ползёт назад.
        $prev = 0
        try { $prev = [double]$Progress['Percent'] } catch {}
        if ([double]$pct -gt $prev) { $Progress['Percent'] = $pct }
        if ($phase) { $Progress['Phase'] = $phase }
    }
    # Mode may be 'All' or a comma list: 'Junk,Games,Duplicates'.
    $modes = @($Mode -split '[,; ]+' | Where-Object { $_ } | ForEach-Object { $_.Trim() })
    function Want($k) { return ($modes -contains 'All') -or ($modes -contains $k) }

    $up = $env:USERPROFILE
    $la = $env:LOCALAPPDATA
    $ra = $env:APPDATA
    $win = $env:SystemRoot

    # Список папок установленных программ и игр. Внутри них ничего не помечается к удалению.
    # Единый индекс установленного: реестр, Магазин, все игровые платформы, запущенные процессы.
    $Global:NexorIndex = Get-NexorInstalledIndex
    $Global:NexorAppRoots = Get-NexorAppRoots $Global:NexorIndex

    # ---------- 1. Disks ----------
    if (Want 'Disks') {
        Say 2 'Собираю информацию о дисках'
        foreach ($d in (Get-NexorDrives)) {
            $total = $d.TotalSize; $free = $d.TotalFreeSpace; $used = $total - $free
            $pct = if ($total -gt 0) { [math]::Round(($used / $total) * 100, 0) } else { 0 }
            $freeGB = [math]::Round($free / 1GB, 1)
            $sev = 'Info'
            if ($freeGB -lt 10) { $sev = 'Caution' }
            $detail = 'Свободно ' + $freeGB + ' ГБ из ' + [math]::Round($total / 1GB, 1) + ' ГБ. Занято ' + $pct + '%.'
            [void]$Results.Add((New-Finding 'Диски' $sev ('Диск ' + $d.Name.TrimEnd('\')) $detail ($d.Name) 0 $false 'Это справка о заполненности диска. Здесь ничего удалять не нужно.'))
        }
    }

    # ---------- 2. Junk ----------
    if (Want 'Junk') {
        Say 10 'Проверяю временные файлы и кэши'
        $junk = @(
            @{ P = (Join-Path $la 'Temp'); T = 'Временные файлы пользователя'; D = 'Файлы, которые программы создают на время работы и обычно забывают удалить. Это самый частый источник мусора на диске C.'; S = 'Safe'; H = 'Нажмите «Удалить отмеченное» — папка отправится в Корзину. Или Параметры → Система → Память → Временные файлы.' },
            @{ P = (Join-Path $win 'Temp'); T = 'Системные временные файлы Windows\Temp'; D = 'Временные файлы самой Windows и служб. Без прав администратора часть папок может быть недоступна.'; S = 'Safe'; H = 'Очистка диска → «Временные файлы». Для полного доступа запустите NEXOR от имени администратора.' },
            @{ P = (Join-Path $la 'Microsoft\Windows\Explorer'); T = 'Кэш миниатюр проводника'; D = 'Windows хранит уменьшенные копии картинок и видео, чтобы показывать их в папках быстрее. Пересоздаётся автоматически.'; S = 'Safe'; H = 'Очистка диска → «Эскизы». Можно удалить содержимое папки — проводник построит превью заново.' },
            @{ P = (Join-Path $la 'Microsoft\Windows\INetCache'); T = 'Кэш Internet Explorer / Edge (INetCache)'; D = 'Старый интернет-кэш. Современные браузеры им почти не пользуются.'; S = 'Safe'; H = 'Удалить содержимое папки.' },
            @{ P = (Join-Path $la 'CrashDumps'); T = 'Дампы сбоев программ'; D = 'Файлы с техническим описанием аварийного завершения программ. Нужны только разработчикам при разборе ошибок.'; S = 'Safe'; H = 'Удалить содержимое папки.' },
            @{ P = (Join-Path $win 'Minidump'); T = 'Мини-дампы синих экранов'; D = 'Отчёты о критических сбоях Windows (BSOD). Если система работает стабильно — они не нужны.'; S = 'Caution'; H = 'Если синие экраны повторяются — сначала сохраните дампы для диагностики. Иначе можно удалять.' },
            @{ P = (Join-Path $win 'LiveKernelReports'); T = 'Отчёты ядра (LiveKernelReports)'; D = 'Технические отчёты о сбоях ядра. Обычно папка пуста.'; S = 'Safe'; H = 'Удалить содержимое (требуются права администратора).' },
            @{ P = (Join-Path $win 'SoftwareDistribution\Download'); T = 'Загруженные обновления Windows'; D = 'Установочные файлы обновлений, которые уже установлены. Windows чистит их сама, но иногда копится.'; S = 'Safe'; H = 'Очистка диска → «Очистка обновлений Windows». Вручную — только остановив службу wuauserv.' },
            @{ P = (Join-Path $win 'Logs\CBS'); T = 'Журналы обслуживания CBS'; D = 'Подробные логи установки обновлений и компонентов Windows. Нужны только при поиске причины сбоя обновлений.'; S = 'Caution'; H = 'Удалять, только если вы не разбираете проблему с обновлениями.' },
            @{ P = (Join-Path $la 'Microsoft\Windows\WebCache'); T = 'Кэш браузеров и приложений (WebCache)'; D = 'Общий кэш данных для Edge, Internet Explorer и приложений Магазина.'; S = 'Safe'; H = 'Очистка диска или Параметры → Временные файлы.' },
            @{ P = "C:\ProgramData\Microsoft\Windows\WER"; T = 'Отчёты об ошибках Windows (WER)'; D = 'Собранные отчёты о падениях программ, которые отправляются в Microsoft. Локально — просто мусор.'; S = 'Safe'; H = 'Очистка диска → «Отчёты об ошибках» (нужны права администратора).' },
            @{ P = (Join-Path $win 'Panther'); T = 'Журналы установки Windows (Panther)'; D = 'Логи установки и обновления системы. Нужны при диагностике проблем с установкой.'; S = 'Caution'; H = 'Можно удалить, если установка прошла успешно.' }
        )
        foreach ($j in $junk) {
            if ([System.IO.Directory]::Exists($j.P)) {
                $i = Get-NexorDirInfo $j.P
                if ($i.Bytes -gt 0) {
                    [void]$Results.Add((New-Finding 'Ненужные файлы' $j.S $j.T $j.D $j.P $i.Bytes ($j.S -eq 'Safe') $j.H))
                }
            }
        }

        # browser caches
        Say 16 'Проверяю кэши браузеров'
        foreach ($b in @(
            @{ P = (Join-Path $la 'Google\Chrome\User Data\Default\Cache'); T = 'Кэш браузера Chrome' },
            @{ P = (Join-Path $la 'Google\Chrome\User Data\Default\Code Cache'); T = 'Кэш скриптов Chrome' },
            @{ P = (Join-Path $la 'Microsoft\Edge\User Data\Default\Cache'); T = 'Кэш браузера Edge' },
            @{ P = (Join-Path $la 'Microsoft\Edge\User Data\Default\Code Cache'); T = 'Кэш скриптов Edge' }
        )) {
            if ([System.IO.Directory]::Exists($b.P)) {
                $i = Get-NexorDirInfo $b.P
                if ($i.Bytes -gt 50MB) {
                    $d = 'Сохранённые копии страниц, скриптов и картинок. Нужны только для ускорения загрузки сайтов — восстанавливаются сами.'
                    $h = 'Очищать лучше из самого браузера: Ctrl+Shift+Del → «Изображения и другие файлы в кэше».'
                    [void]$Results.Add((New-Finding 'Ненужные файлы' 'Safe' $b.T $d $b.P $i.Bytes $true $h))
                }
            }
        }
        # Firefox: ищем только папки cache2 внутри профилей, не трогаем саму Profiles
        $ffProf = Join-Path $la 'Mozilla\Firefox\Profiles'
        if ([System.IO.Directory]::Exists($ffProf)) {
            $ffCacheBytes = 0; $ffCachePath = ''
            foreach ($prof in (Get-ChildItem -LiteralPath $ffProf -Directory -Force -ErrorAction SilentlyContinue)) {
                $c2 = Join-Path $prof.FullName 'cache2'
                if ([System.IO.Directory]::Exists($c2)) {
                    $ci = Get-NexorDirInfo $c2
                    $ffCacheBytes += $ci.Bytes
                    if (-not $ffCachePath) { $ffCachePath = $c2 }
                }
            }
            if ($ffCacheBytes -gt 50MB) {
                $d = 'Кэш Firefox (папка cache2 внутри профилей). Восстанавливается сам — закладки, пароли и история в другой папке и не затрагиваются.'
                $h = 'Закрыть Firefox и удалить папки cache2 внутри профилей. Или: Firefox → Настройки → Конфиденциальность → Куки и данные сайта → Очистить.'
                [void]$Results.Add((New-Finding 'Ненужные файлы' 'Safe' 'Кэш браузера Firefox' $d $ffCachePath $ffCacheBytes $true $h))
            }
        }

        # GPU shader caches
        Say 20 'Проверяю кэши видеокарты'
        foreach ($g in @(
            @{ P = (Join-Path $la 'NVIDIA\DXCache'); T = 'Кэш шейдеров NVIDIA DXCache' },
            @{ P = (Join-Path $la 'NVIDIA\GLCache'); T = 'Кэш шейдеров NVIDIA GLCache' },
            @{ P = (Join-Path $la 'NVIDIA Corporation\NV_Cache'); T = 'Кэш NVIDIA NV_Cache' },
            @{ P = (Join-Path $la 'D3DSCache'); T = 'Кэш шейдеров DirectX' },
            @{ P = (Join-Path $la 'AMD\DxCache'); T = 'Кэш шейдеров AMD' },
            @{ P = (Join-Path $la 'AMD\GLCache'); T = 'Кэш шейдеров AMD GL' }
        )) {
            if ([System.IO.Directory]::Exists($g.P)) {
                $i = Get-NexorDirInfo $g.P
                if ($i.Bytes -gt 50MB) {
                    $d = 'Скомпилированные шейдеры игр — они ускоряют запуск. После удаления игры создадут их заново при первом запуске.'
                    $h = 'Закрыть игры и удалить содержимое папки. Первый запуск игры после этого будет чуть дольше.'
                    [void]$Results.Add((New-Finding 'Ненужные файлы' 'Safe' $g.T $d $g.P $i.Bytes $true $h))
                }
            }
        }

        # dev caches
        foreach ($c in @(
            @{ P = (Join-Path $la 'npm-cache'); T = 'Кэш пакетов npm'; Cmd = 'npm cache clean --force' },
            @{ P = (Join-Path $ra 'npm-cache'); T = 'Кэш пакетов npm (Roaming)'; Cmd = 'npm cache clean --force' },
            @{ P = (Join-Path $la 'pip\cache'); T = 'Кэш пакетов pip (Python)'; Cmd = 'pip cache purge' },
            @{ P = (Join-Path $la 'Yarn\Cache'); T = 'Кэш пакетов Yarn'; Cmd = 'yarn cache clean' },
            @{ P = (Join-Path $la 'pnpm-cache'); T = 'Кэш пакетов pnpm'; Cmd = 'pnpm store prune' },
            @{ P = (Join-Path $la 'uv\cache'); T = 'Кэш пакетов uv (Python)'; Cmd = 'uv cache clean' }
        )) {
            if ([System.IO.Directory]::Exists($c.P)) {
                $i = Get-NexorDirInfo $c.P
                if ($i.Bytes -gt 50MB) {
                    $d = 'Скачанные пакеты для разработки. При следующей установке скачаются заново — ничего не сломается.'
                    $h = 'Выполнить в терминале: ' + $c.Cmd + ' — это безопаснее, чем удалять папку вручную.'
                    [void]$Results.Add((New-Finding 'Ненужные файлы' 'Safe' $c.T $d $c.P $i.Bytes $true $h))
                }
            }
        }

        # updater leftovers
        Say 24 'Ищу остатки обновлений программ'
        Get-ChildItem -LiteralPath $la -Directory -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -like '@*updater' -or $_.Name -like '*-updater' } | ForEach-Object {
            $i = Get-NexorDirInfo $_.FullName
            if ($i.Bytes -gt 20MB) {
                $nm = $_.Name.TrimStart('@')
                $d = 'Установщик, который программа скачала для своего обновления и забыла удалить. Обновление уже установлено.'
                [void]$Results.Add((New-Finding 'Ненужные файлы' 'Safe' ('Остаток обновления: ' + $nm) $d $_.FullName $i.Bytes $true 'Удалить папку целиком — программа создаст её заново при следующем обновлении.'))
            }
        }

        # ---- deep AppData junk scan (like Revo uninstaller junk cleaner) ----
        Say 26 'Ищу мусор внутри программ в AppData'
        $safeNames = '^(cache|caches|cache_data|cachestorage|code cache|gpucache|dawncache|dawngraphitecache|dawnwebgpucache|grshadercache|shadercache|graphitedawncache|shader-cache|blob_storage|crashpad|crash reports|crashes|logs|log|temp|tmp|temporary|temporary items|webcache|startupcache|cacheddata|service worker|cache2|cache\.default|squirreltemp|package cache|dnscache|font cache)$'
        $careNames = '^(updater|updates|update|installer|old|backup|backups|dumps|leftovers)$'
        $roots = @($la, $ra, (Join-Path $up 'AppData\LocalLow'), 'C:\ProgramData')
        $bigItems = New-Object System.Collections.ArrayList
        $seen = New-Object System.Collections.Generic.HashSet[string]
        [long]$smallBytes = 0
        $smallCount = 0
        $visited = 0

        function Test-JunkName($n) { return ($n -match $safeNames) -or ($n -match $careNames) }

        foreach ($root in $roots) {
            if (-not [System.IO.Directory]::Exists($root)) { continue }
            foreach ($app in (Get-ChildItem -LiteralPath $root -Directory -Force -ErrorAction SilentlyContinue)) {
                if ($visited -gt 40000) { break }
                $appName = $app.Name
                # depth 1: Local\<App>\<junk>
                foreach ($s in @(Get-ChildItem -LiteralPath $app.FullName -Directory -Force -ErrorAction SilentlyContinue)) {
                    if ($visited -gt 40000) { break }
                    if ($s.Attributes -band [System.IO.FileAttributes]::ReparsePoint) { continue }
                    if (-not (Test-JunkName $s.Name)) { continue }
                    $visited++
                    $i = Get-NexorDirInfo $s.FullName
                    if ($i.Bytes -lt 1MB) { continue }
                    if ($i.Bytes -ge 5MB) {
                        if ($seen.Add($s.FullName)) {
                            [void]$bigItems.Add([pscustomobject]@{
                                App = $appName; Name = $s.Name; Full = $s.FullName; Bytes = $i.Bytes
                                Care = ($s.Name -match $careNames)
                            })
                        }
                    } else { $smallBytes += $i.Bytes; $smallCount++ }
                }
                # depth 2: Local\<App>\<Sub>\<junk>
                foreach ($s in @(Get-ChildItem -LiteralPath $app.FullName -Directory -Force -ErrorAction SilentlyContinue)) {
                    if ($visited -gt 40000) { break }
                    if ($s.Attributes -band [System.IO.FileAttributes]::ReparsePoint) { continue }
                    if (Test-JunkName $s.Name) { continue }
                    foreach ($t in @(Get-ChildItem -LiteralPath $s.FullName -Directory -Force -ErrorAction SilentlyContinue)) {
                        if ($visited -gt 40000) { break }
                        if (-not (Test-JunkName $t.Name)) { continue }
                        $visited++
                        $i = Get-NexorDirInfo $t.FullName
                        if ($i.Bytes -lt 1MB) { continue }
                        if ($i.Bytes -ge 5MB) {
                            if ($seen.Add($t.FullName)) {
                                [void]$bigItems.Add([pscustomobject]@{
                                    App = ($appName + ' \ ' + $s.Name); Name = $t.Name; Full = $t.FullName; Bytes = $i.Bytes
                                    Care = ($t.Name -match $careNames)
                                })
                            }
                        } else { $smallBytes += $i.Bytes; $smallCount++ }
                    }
                }
            }
        }

        $pdRoot = [Environment]::GetFolderPath('CommonApplicationData')
        foreach ($b in (@($bigItems | Sort-Object Bytes -Descending | Select-Object -First 40))) {
            # ProgramData — общесистемная зона: по одному имени папки нельзя судить,
            # что внутри мусор. Такие находки только показываем, не удаляем.
            $inPd = $pdRoot -and $b.Full.StartsWith($pdRoot.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase)
            $sev = if ($b.Care -or $inPd) { 'Caution' } else { 'Safe' }
            $d = 'Внутри данных программы «' + $b.App + '» найдена папка «' + $b.Name + '». Программа держит здесь кэш, логи и временные файлы, которые создаёт сама.'
            $h = 'Закройте программу и удалите папку — она создастся заново при следующем запуске. На работу программы это не влияет.'
            if ($b.Care) {
                $d = $d + ' Название говорит о резервной копии или остатке обновления.'
                $h = 'Это резервная копия или остаток обновления: удаляйте вручную и только если уверены, что программа работает. Отметить галочкой нельзя — специально, для безопасности.'
            } elseif ($inPd) {
                $d = $d + ' Папка лежит в ProgramData — общей зоне для всех пользователей и служб.'
                $h = 'NEXOR не удаляет в ProgramData автоматически. Закройте программу и удалите папку вручную, если уверены — она создастся заново.'
            }
            [void]$Results.Add((New-Finding 'Ненужные файлы' $sev ('Кэш программы: ' + $b.App) $d $b.Full $b.Bytes (-not ($b.Care -or $inPd)) $h))
        }

        if ($smallCount -gt 0 -and $smallBytes -gt 50MB) {
            $d = 'Мелких кэшей и логов размером до 5 МБ: ' + $smallCount + ' шт, суммарно ' + [math]::Round($smallBytes / 1MB, 0) + ' МБ. По отдельности незаметны, вместе занимают место.'
            [void]$Results.Add((New-Finding 'Ненужные файлы' 'Info' 'Мелкий мусор в AppData' $d $la $smallBytes $false 'Разбросан по десяткам папок — удалять по одной неудобно. Очищайте внутри самих программ.'))
        }

        # ---- orphaned AppData folders (программа удалена, данные остались) ----
        Say 30 'Ищу данные удалённых программ'
        $keep = '^(microsoft|windows|packages|temp|programs|virtualstore|connecteddevicesplatform|comms|d3dscache|nvidia|amd|intel|google|mozilla|adobe|dsh|claude|codebuff|deepseek|npm|npm-cache|pip|pnpm|uv|yarn|node|nodejs|electron|steam|epic|battle\.net|origin|ubisoft|gog|minecraft|discord|slack|teams|zoom|dropbox|onedrive|spotify|vlc|obs|python|git|java|oracle|jetbrains|postman|figma|vscode|cursor|warp|anydesk|teamviewer|ccleaner|revo|7-zip|winrar|notepad|everything|powertoys|sharex|obsidian|telegram|whatsapp|viber|skype|thunderbird|opera|brave|vivaldi|yandex|firefox|edge|chrome|msedge|squirrel|githubdesktop|filezilla|putty|winscp|publishers|elevateddiagnostics|placeholder|iconcache|peerdistcache|application data)$'
        $orphans = New-Object System.Collections.ArrayList
        foreach ($root in @($la, $ra)) {
            if (-not [System.IO.Directory]::Exists($root)) { continue }
            foreach ($f in (Get-ChildItem -LiteralPath $root -Directory -Force -ErrorAction SilentlyContinue)) {
                $nm = $f.Name.ToLower()
                if ($nm -match '^\{') { continue }
                if ($nm -match $keep) { continue }
                if ($nm -match '(?i)(cache|temp|log|dump|installer|updater|setup|package)') { continue }
                if ($seen.Contains($f.FullName)) { continue }
                # сверяем с единым индексом: стоит ли эта программа сейчас
                if (Test-NexorKnownApp $f.Name $Global:NexorIndex) { continue }
                # папка входит в известную папку установки (реестр, Магазин, Steam, Epic ...)
                if (Test-NexorUnderFolder $f.FullName $Global:NexorIndex.Folders) { continue }
                # внутри папки лежит сама программа (Roblox, Discord, Telegram) — установлена
                if (Test-NexorFolderHasProgram $f.FullName) { continue }
                $dup = $false
                $prefix = $f.FullName + '\'
                foreach ($p in $seen) { if ($p.StartsWith($prefix)) { $dup = $true; break } }
                if ($dup) { continue }
                $i = Get-NexorDirInfo $f.FullName
                if ($i.Bytes -lt 30MB) { continue }
                [void]$orphans.Add([pscustomobject]@{ Name = $f.Name; Full = $f.FullName; Bytes = $i.Bytes; Root = $root })
            }
        }
        foreach ($o in (@($orphans | Sort-Object Bytes -Descending | Select-Object -First 15))) {
            $d = 'Папка «' + $o.Name + '» с данными программы, которой нет среди установленных на этом ПК. NEXOR сверил её с реестром, Магазином, Steam, Epic, GOG, Battle.net, Ubisoft, EA, Riot и списком запущенных процессов — совпадений нет. Похоже, программа удалена, а данные остались.'
            $h = 'Откройте папку кнопкой «Открыть папку» и посмотрите, что внутри. Если программа удалена и данные не нужны — удалите папку вручную. Если сомневаетесь — оставьте: галочкой NEXOR её специально не отмечает, здесь могут быть настройки или сохранения.'
            [void]$Results.Add((New-Finding 'Ненужные файлы' 'Caution' ('Данные удалённой программы: ' + $o.Name) $d $o.Full $o.Bytes $false $h))
        }

    }

    # ---------- 2b. Games (отдельный раздел: игры и их следы) ----------
    if (Want 'Games') {
        # ---- Steam: остатки удалённых игр ----
        Say 31 'Проверяю остатки удалённых игр в Steam'
        foreach ($s in @($Global:NexorIndex.Steam)) {
            # Установленные игры: пользователь может решить, что игра больше не нужна.
            foreach ($g in @($s.Games)) {
                if (-not $g.Dir -or -not [System.IO.Directory]::Exists($g.Dir)) { continue }
                $gi = Get-NexorDirInfo $g.Dir
                if ($gi.Bytes -lt 50MB) { continue }
                $gname = if ($g.Name) { $g.Name } else { Split-Path -Leaf $g.Dir }
                $gd = 'Установленная игра «' + $gname + '» в Steam. Занимает ' + [math]::Round($gi.Bytes / 1GB, 1) + ' ГБ.'
                $gh = 'Если игра больше не нужна — поставьте галочку и нажмите «Удалить»: папка игры уйдёт в Корзину. Лучше удалять через сам Steam (правый клик по игре → Управление → Удалить). Галочка сама не ставится.'
                $paths = New-Object System.Collections.Generic.List[string]
                $paths.Add($g.Dir)
                $ud = Join-Path $s.Root 'userdata'
                if ([System.IO.Directory]::Exists($ud)) {
                    foreach ($u in @(Get-ChildItem -LiteralPath $ud -Directory -Force -ErrorAction SilentlyContinue)) {
                        $up = Join-Path $u.FullName ([string]$g.Id)
                        if ([System.IO.Directory]::Exists($up)) { $paths.Add($up) }
                    }
                }
                $meta = [pscustomobject]@{ Kind = 'SteamGame'; Name = $gname; Root = $s.Root; AppId = [string]$g.Id; Dir = [string]$g.Dir }
                $Global:NexorAllowInsideApp = $true
                try {
                    [void]$Results.Add((New-Finding 'Игры' 'Caution' ('Игра: ' + $gname) $gd ($paths -join "`n") $gi.Bytes $true $gh $meta $false))
                } finally { $Global:NexorAllowInsideApp = $false }
            }
            foreach ($lf in @($s.LeftoverFolders)) {
                $i = Get-NexorDirInfo $lf.Path
                if ($i.Bytes -lt 10MB) { continue }
                $d = 'Папка игры «' + $lf.Name + '» лежит в steamapps\common, но в Steam нет её манифеста — значит игра удалена, а файлы остались. Это чистый мусор, он не нужен ни Steam, ни системе.'
                $h = 'Отметьте галочкой и нажмите «Удалить», если игра вам не нужна — папка уйдёт в Корзину. Галочка сама не ставится: это всё-таки игра, решать вам. Если захотите вернуть — Steam скачает её заново.'
                $meta = [pscustomobject]@{ Kind = 'SteamLeftover'; Name = $lf.Name; Root = $s.Root; AppId = ''; Dir = [string]$lf.Path }
                # Разрешаем удаление внутри Steam-папки именно для этой находки,
                # но под «Выбрать всё» она не попадает (AutoCheck = $false).
                $Global:NexorAllowInsideApp = $true
                try {
                    [void]$Results.Add((New-Finding 'Игры' 'Safe' ('Остатки удалённой игры: ' + $lf.Name) $d $lf.Path $i.Bytes $true $h $meta $false))
                } finally {
                    $Global:NexorAllowInsideApp = $false
                }
            }
            $orphanUd = @($s.LeftoverUserdata)
            if ($orphanUd.Count -gt 0 -and $s.Root) {
                [long]$udBytes = 0
                foreach ($o in $orphanUd) {
                    $ii = Get-NexorDirInfo $o.Path
                    $udBytes += $ii.Bytes
                }
                if ($udBytes -gt 20MB) {
                    $names = ($orphanUd | Select-Object -First 12 | ForEach-Object { $_.AppId }) -join ', '
                    $d = 'В Steam\userdata остались папки игр (' + $orphanUd.Count + ' шт: ' + $names + '), которых нет в списке установленных. Там лежат настройки, конфиги и иногда сохранения этих игр.'
                    $h = 'Трогать не обязательно. Внутри могут быть ваши сохранения — проверьте папки кнопкой «Открыть папку» и удаляйте вручную только если игра вам не нужна.'
                    [void]$Results.Add((New-Finding 'Игры' 'Caution' 'Настройки удалённых игр в Steam' $d ($s.Root + '\userdata') $udBytes $false $h))
                }
            }
        }

    }

    # ---------- 2c. Прочие временные папки и Корзина (часть «Мусор») ----------
    if (Want 'Junk') {
        # ---- generic temp dirs on all drives + system dumps ----
        Say 32 'Проверяю прочие временные папки'
        foreach ($d in (Get-NexorDrives)) {
            foreach ($nm in 'Temp', 'tmp', 'TEMP') {
                $p = Join-Path $d.Name $nm
                if (-not [System.IO.Directory]::Exists($p)) { continue }
                $i = Get-NexorDirInfo $p
                if ($i.Bytes -gt 20MB) {
                    $dd = 'Временная папка в корне диска ' + $d.Name + '. Обычно создаётся программами-установщиками и забывается. В неё пользователи иногда складывают свои файлы, поэтому NEXOR не удаляет её автоматически.'
                    [void]$Results.Add((New-Finding 'Ненужные файлы' 'Caution' ('Временная папка ' + $p) $dd $p $i.Bytes $false 'Откройте папку в Проводнике и проверьте глазами, что внутри нет нужных файлов. Если всё — мусор от установщиков, удалите вручную (в Корзину).'))
                }
            }
        }

        foreach ($f in @(
            @{ P = (Join-Path $win 'MEMORY.DMP'); T = 'Полный дамп памяти (MEMORY.DMP)'; D = 'Снимок всей оперативной памяти в момент синего экрана. Обычно весит больше гигабайта и нужен только для детальной диагностики.' },
            @{ P = (Join-Path $win 'Prefetch'); T = 'Файлы предзагрузки (Prefetch)'; D = 'Подсказки Windows о том, какие программы запускаются чаще, чтобы открывать их быстрее. Периодически пересоздаются.' }
        )) {
            if ([System.IO.File]::Exists($f.P) -or [System.IO.Directory]::Exists($f.P)) {
                $i = if ([System.IO.Directory]::Exists($f.P)) { Get-NexorDirInfo $f.P } else { [pscustomobject]@{ Bytes = (New-Object System.IO.FileInfo($f.P)).Length; Files = 1 } }
                if ($i.Bytes -gt 20MB) {
                    [void]$Results.Add((New-Finding 'Ненужные файлы' 'Caution' $f.T $f.D $f.P ([long]$i.Bytes) $false 'Чистится штатной «Очисткой диска» (cleanmgr) или «Хранилищем» в Параметрах — NEXOR системные файлы Windows не трогает.'))
                }
            }
        }
        # recycle bin
        Say 34 'Проверяю корзину'
        $rbFiles = 0; [long]$rbBytes = 0
        foreach ($d in (Get-NexorDrives)) {
            $p = Join-Path $d.Name '$Recycle.Bin'
            if ([System.IO.Directory]::Exists($p)) {
                $i = Get-NexorDirInfo $p
                $rbFiles += $i.Files; $rbBytes += $i.Bytes
            }
        }
        if ($rbBytes -gt 1MB) {
            $d = 'Удалённые файлы, которые всё ещё занимают место на диске: ' + $rbFiles + ' шт.'
            [void]$Results.Add((New-Finding 'Ненужные файлы' 'Safe' 'Корзина' $d 'Корзина' $rbBytes $true 'Правый клик по значку Корзины на рабочем столе → «Очистить корзину».'))
        }

        # ---- поиск по шаблонам имён (как «Чистильщик ненужных файлов» в Revo Uninstaller) ----
        # Отличие от проверок выше: те смотрят в заранее известные папки, а этот этап
        # проходит по дискам и ищет файлы с «мусорными» именами где угодно.
        Say 36 'Ищу ненужные файлы по шаблонам имён'
        $jpMasks = @('*.tmp', '*.temp', '*.old', '*.gid', '*.fts', '*.dmp', 'thumbs.db', '*.db$', '*.$db', '*.~mp', '*._mp', '*.___', '*.---', '*.??$', '*.??~')
        # Компилируем регекс для быстрой проверки имени файла (быстрее 14-х масок)
        $jpRegex = New-NexorJunkNameRegex
        $jpMaxFiles = 500
        $jpSkipNames = @(
            'Windows', 'Windows.old', 'Program Files', 'Program Files (x86)',
            'ProgramData', 'System Volume Information', '$Recycle.Bin',
            'Recovery', 'PerfLogs', 'WinSxS', 'System32', 'SysWOW64', 'Installer',
            'node_modules', '.git', '.svn', 'i386', 'Themes', 'Catroot', 'Catroot2',
            'Security', 'Common Program Files', 'Common Program Files (x86)',
            'ServiceProfiles', 'SendTo', 'Config.Msi', 'Documents and Settings'
        )
        # Эти папки уже проверены фиксированными правилами выше — не дублируем.
        $jpSkipTemp = '^(temp|tmp|cache|caches|cache2|code cache|gpucache|crashdumps|crashpad|logs?|webcache|inetcache|minidump|livekernelreports|panther|softwaredistribution)$'
        $jpDirs = @{}
        $jpSeen = New-Object System.Collections.Generic.HashSet[string]
        $jpVisited = 0
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        $jpCutoff = (Get-Date).AddHours(-24)

        $jpAllDrives = @(Get-NexorDrives)
        $jpStoppedDrives = @()
        for ($drvIdx = 0; $drvIdx -lt $jpAllDrives.Count; $drvIdx++) {
            $drv = $jpAllDrives[$drvIdx]
            if ($sw.Elapsed.TotalSeconds -gt 60 -or $jpVisited -gt 80000 -or (Test-NexorCancelled $Progress)) {
                $jpStoppedDrives = @($jpAllDrives | Select-Object -Skip $drvIdx | ForEach-Object { $_.Name.TrimEnd('\') })
                break
            }
            $stack = New-Object System.Collections.Stack
            $stack.Push($drv.Name)
            while ($stack.Count -gt 0) {
                if ($sw.Elapsed.TotalSeconds -gt 60) { break }
                if ($jpVisited -gt 80000) { break }
                if (Test-NexorCancelled $Progress) { break }
                $dir = [string]$stack.Pop()
                $jpVisited++
                # подпапки
                try {
                    foreach ($sd in [System.IO.Directory]::EnumerateDirectories($dir)) {
                        $nm = [System.IO.Path]::GetFileName($sd)
                        if ($jpSkipNames -contains $nm) { continue }
                        if ($nm -match $jpSkipTemp) { continue }
                        try {
                            $at = [System.IO.File]::GetAttributes($sd)
                            if ($at -band [System.IO.FileAttributes]::ReparsePoint) { continue }
                        } catch { continue }
                        $stack.Push($sd)
                    }
                } catch { }

                # файлы: один проход + regex (быстрее 14 EnumerateFiles)
                try {
                    foreach ($f in [System.IO.Directory]::EnumerateFiles($dir)) {
                        $fn = [System.IO.Path]::GetFileName($f)
                        if (-not ($fn -match $jpRegex)) { continue }
                        try {
                            $fi = New-Object System.IO.FileInfo($f)
                            if ($fi.Length -le 0) { continue }
                            if ($fi.LastWriteTime -gt $jpCutoff) { continue }
                            $full = $fi.FullName
                            if (-not $jpSeen.Add($full)) { continue }
                            $key = $fi.DirectoryName
                            if (-not $jpDirs.ContainsKey($key)) {
                                $jpDirs[$key] = [pscustomobject]@{
                                    Bytes = [long]0; Count = 0; Busy = 0; Sample = @()
                                    Paths = New-Object System.Collections.ArrayList
                                }
                            }
                            $e = $jpDirs[$key]
                            $e.Bytes += $fi.Length
                            $e.Count++
                            if ($e.Sample.Count -lt 3) { $e.Sample += $fi.Name }
                            # Список самих файлов: удаляем именно их, а не всю папку.
                            if ($e.Paths.Count -lt $jpMaxFiles) { [void]$e.Paths.Add($full) }
                            try {
                                $fs = [System.IO.File]::Open($full, 'Open', 'ReadWrite', 'None')
                                $fs.Close(); $fs.Dispose()
                            } catch { $e.Busy++ }
                        } catch { }
                    }
                } catch { }
            }
        }
        $sw.Stop()

        $jpTop = @($jpDirs.GetEnumerator() | Sort-Object { $_.Value.Bytes } -Descending | Select-Object -First 25)
        foreach ($kv in $jpTop) {
            $e = $kv.Value
            if ($e.Bytes -lt 1MB) { continue }
            $where = $kv.Key
            $busyTxt = ''
            if ($e.Busy -gt 0) {
                $busyTxt = ' ' + $e.Busy + ' из них сейчас заняты работающей программой — NEXOR их пропустит.'
            }
            $shown = @($e.Paths)
            $moreTxt = ''
            if ($e.Count -gt $shown.Count) { $moreTxt = ' В список для удаления попали первые ' + $shown.Count + ' из ' + $e.Count + ' — остальные удалите вручную.' }
            $d = 'Файлы с «мусорными» именами в папке «' + $where + '»: ' + $e.Count + ' шт, ' + [math]::Round($e.Bytes / 1MB, 1) + ' МБ. Например: ' + (($e.Sample) -join ', ') + '.' + $busyTxt + $moreTxt
            $h = 'Это остатки от установщиков, старые копии и служебные файлы программ (*.tmp, *.old, *.dmp и подобные). Файлы, изменённые за последние сутки, NEXOR не показывает — их может использовать работающая программа. Удаляются только перечисленные файлы, сама папка остаётся.'
            if ($shown.Count -gt 0) {
                # Path = сами файлы: галочка удаляет их, а не всю папку.
                [void]$Results.Add((New-Finding 'Ненужные файлы' 'Caution' ('Ненужные файлы по шаблону: ' + $where) $d ($shown -join "`n") $e.Bytes $true $h $null $false))
            }
        }
        if ($jpStoppedDrives.Count -gt 0) {
            $dd = 'Поиск по именам файлов остановлен по лимиту времени (60 с), просканировано не всё. Не проверены: ' + ($jpStoppedDrives -join ', ') + '. Результат по этим дискам неполный — запустите раздел «Ненужные файлы» ещё раз, когда программа не занята.'
            [void]$Results.Add((New-Finding 'Ненужные файлы' 'Info' 'Поиск по шаблонам имён не завершён' $dd '' 0 $false 'Это не ошибка: NEXOR ограничивает время поиска, чтобы не работать бесконечно. Повторите проверку позже.'))
        }

        # leftover upgrade folders
        foreach ($l in @(
            @{ P = (Join-Path $win '.old'); T = 'Windows.old — предыдущая версия Windows'; D = 'Файлы прежней установки Windows. Нужны только для отката на старую версию в первые 10 дней после обновления.'; S = 'Caution'; H = 'Параметры → Система → Память → Временные файлы → «Предыдущие установки Windows». Не удалять вручную через проводник.' },
            @{ P = 'C:\$WINDOWS.~BT'; T = 'Временные файлы установки обновления ($WINDOWS.~BT)'; D = 'Остатки установки обновления Windows. Если система уже обновилась — бесполезный балласт.'; S = 'Caution'; H = 'Очистка диска → «Временные файлы установки Windows».' },
            @{ P = 'C:\$WINDOWS.~WS'; T = 'Временные файлы установки ($WINDOWS.~WS)'; D = 'Служебные файлы процесса обновления.'; S = 'Caution'; H = 'Очистка диска → «Временные файлы установки Windows».' },
            @{ P = 'C:\$GetCurrent'; T = 'Журнал обновления ($GetCurrent)'; D = 'Логи Центра обновлений.'; S = 'Caution'; H = 'Очистка диска.' },
            @{ P = 'C:\$SysReset'; T = 'Журнал сброса системы ($SysReset)'; D = 'Логи последнего сброса Windows.'; S = 'Safe'; H = 'Удалить папку.' },
            @{ P = 'C:\ESD'; T = 'Установочные файлы Windows (ESD)'; D = 'Распакованные файлы установки Windows, остались после обновления или создания носителя.'; S = 'Caution'; H = 'Удалить, если не планируете переустанавливать систему с этих файлов.' }
        )) {
            if ([System.IO.Directory]::Exists($l.P)) {
                $i = Get-NexorDirInfo $l.P
                if ($i.Bytes -gt 50MB) {
                    [void]$Results.Add((New-Finding 'Ненужные файлы' $l.S $l.T $l.D $l.P $i.Bytes $false $l.H))
                }
            }
        }

        # service folders: never delete
        $winst = Join-Path $win 'Installer'
        if ([System.IO.Directory]::Exists($winst)) {
            $i = Get-NexorDirInfo $winst
            if ($i.Bytes -gt 100MB) {
                $d = 'Здесь лежат установочные пакеты (.msi/.msp), которые нужны для восстановления, обновления и удаления программ. ' + [math]::Round($i.Bytes / 1MB, 0) + ' МБ — это нормальный размер.'
                [void]$Results.Add((New-Finding 'Служебные файлы' 'Never' 'Кэш установщиков Windows (Windows\Installer)' $d $winst $i.Bytes $false 'НЕ удалять вручную — перестанет работать удаление и обновление программ. Чистить только программой PatchCleaner.'))
            }
        }
        $sx = Join-Path $win 'WinSxS'
        if ([System.IO.Directory]::Exists($sx)) {
            $i = Get-NexorDirInfo $sx
            $d = 'Хранилище системных компонентов Windows. Реальный размер меньше видимого из-за жёстких ссылок — около ' + [math]::Round($i.Bytes / 1GB, 1) + ' ГБ на диске это норма.'
            [void]$Results.Add((New-Finding 'Служебные файлы' 'Never' 'Хранилище компонентов Windows (WinSxS)' $d $sx $i.Bytes $false 'НЕ трогать вручную. Освободить место можно только командой от администратора: Dism /Online /Cleanup-Image /StartComponentCleanup'))
        }
        $ds = Join-Path $win 'System32\DriverStore\FileRepository'
        if ([System.IO.Directory]::Exists($ds)) {
            $i = Get-NexorDirInfo $ds
            $n = @(Get-ChildItem -LiteralPath $ds -Directory -Force -ErrorAction SilentlyContinue).Count
            if ($n -gt 300) {
                $d = 'Папок с драйверами: ' + $n + '. Здесь часто копятся старые версии драйверов видеокарты и звука.'
                [void]$Results.Add((New-Finding 'Служебные файлы' 'Caution' 'Хранилище драйверов (DriverStore)' $d $ds $i.Bytes $false 'Удалять только утилитой DriverStore Explorer (RAPR) или командой pnputil /delete-driver. Вручную — нельзя.'))
            }
        }
    }

    # ---------- 3. Empty directories ----------
    if (Want 'EmptyDirs') {
        Say 34 'Ищу пустые папки'
        $noise = '(?i)(__pycache__|\\en-US$|\\en-GB$|System Volume Information|\\WinSxS\\|\\servicing\\|\\DriverStore\\|\\shadercache\\|\\ugc$|\\Crashpad\\|\\Cache$|\\Code Cache|\\GPUCache|node_modules|\\\.git$|\\\.svn$|_chromeprof|_cp2|_cp3|_edgeprof|\\steamapps\\|\\Steam\\|\\Wargaming|\\Games\\|\\Riot Games|\\Epic Games|\\Battle\.net|\\Origin Games|\\Ubisoft|\\GOG Galaxy)'
        $skip = @('Windows', 'Program Files', 'Program Files (x86)', 'ProgramData', '$Recycle.Bin', '$RECYCLE.BIN', 'System Volume Information', 'Recovery', 'PerfLogs', 'Documents and Settings', 'Windows.old')
        # папки установленных программ и игр — не трогаем вообще
        # (список уже собран один раз в $Global:NexorAppRoots)
        $appRoots = @($Global:NexorAppRoots | Where-Object { $_ -and $_.Length -gt 3 })
        if ($appRoots.Count -eq 0) { $appRoots = @() }
        foreach ($d in (Get-NexorDrives)) {
            $tops = Get-ChildItem -LiteralPath $d.Name -Directory -Force -ErrorAction SilentlyContinue | Where-Object { $skip -notcontains $_.Name -and -not ($_.Attributes -band [System.IO.FileAttributes]::ReparsePoint) }
            foreach ($t in $tops) {
                $stack = New-Object System.Collections.Stack
                $stack.Push($t.FullName)
                $found = New-Object System.Collections.ArrayList
                $visited = 0
                while ($stack.Count -gt 0 -and $found.Count -lt 200 -and $visited -lt 50000 -and -not (Test-NexorCancelled $Progress)) {
                    $cur = $stack.Pop()
                    $visited++
                    try {
                        $di = New-Object System.IO.DirectoryInfo($cur)
                        $subs = @($di.GetDirectories())
                        $files = @($di.GetFiles())
                        if ($subs.Count -eq 0 -and $files.Count -eq 0) {
                            if ($cur -notmatch $noise) { [void]$found.Add($cur) }
                        } else {
                            foreach ($s in $subs) {
                                if ($s.Attributes -band [System.IO.FileAttributes]::ReparsePoint) { continue }
                                if ($s.FullName -match $noise) { continue }
                                $inApp = $false
                                foreach ($ar in $appRoots) { if ($s.FullName.StartsWith($ar + '\', [StringComparison]::OrdinalIgnoreCase)) { $inApp = $true; break } }
                                if ($inApp) { continue }
                                $stack.Push($s.FullName)
                            }
                        }
                    } catch {}
                }
                if ($found.Count -gt 0) {
                    $shown = @($found | Select-Object -First 40)
                    $more = if ($found.Count -gt 40) { "`n… и ещё " + ($found.Count - 40) } else { '' }
                    $d2 = 'Найдено пустых папок: ' + $found.Count + '. Места на диске они НЕ занимают (0 байт) — это только визуальный хлам в проводнике.'
                    $h2 = 'Удалять их не нужно и NEXOR не даёт их отметить: пользы ноль, а некоторые программы и игры создают нужные им папки заранее — удаление может сломать запуск. Просто примите к сведению.'
                    [void]$Results.Add((New-Finding 'Пустые папки' 'Info' ('Пустые папки: ' + $t.Name) $d2 (($shown -join "`n") + $more) 0 $false $h2))
                }
            }
        }
    }

    # ---------- 4. Broken shortcuts ----------
    if (Want 'Shortcuts') {
        Say 44 'Проверяю ярлыки'
        $sh = New-Object -ComObject WScript.Shell
        $roots = @((Join-Path $up 'Desktop'), 'C:\Users\Public\Desktop', (Join-Path $ra 'Microsoft\Windows\Start Menu'), 'C:\ProgramData\Microsoft\Windows\Start Menu')
        $broken = @()
    $brokenInfo = @()
        foreach ($r in $roots) {
            if (-not [System.IO.Directory]::Exists($r)) { continue }
            foreach ($f in Get-ChildItem -LiteralPath $r -Recurse -Filter '*.lnk' -Force -ErrorAction SilentlyContinue) {
                try {
                    $tgt = $sh.CreateShortcut($f.FullName).TargetPath
                    if ($tgt -and $tgt -match '^[A-Za-z]:\\' -and -not (Test-Path -LiteralPath $tgt)) { $broken += $f.FullName; $brokenInfo += ($f.Name + '  →  ' + $tgt) }
                } catch {}
            }
        }
        if ($broken.Count -gt 0) {
            $d = 'Ярлыков, которые ведут на удалённые файлы: ' + $broken.Count + '. При запуске выдадут ошибку «файл не найден».'
            if ($brokenInfo.Count -gt 0) { $d += ' Откуда вели: ' + (($brokenInfo | Select-Object -First 6) -join '; ') }
            $h = 'Поставьте галочку и нажмите «Удалить» — сами .lnk-файлы уйдут в Корзину (не ярлык-цель, а только ярлык). Если программа нужна — переустановите её, ярлык создастся заново.'
            [void]$Results.Add((New-Finding 'Ярлыки' 'Safe' 'Битые ярлыки' $d ($broken -join "`n") 0 $true $h))
        }
    }

    # ---------- 5. Services ----------
    if (Want 'Services') {
        Say 54 'Анализирую службы'
        $states = @{}
        Get-Service -ErrorAction SilentlyContinue | ForEach-Object { $states[$_.Name] = $_.Status }
        $startMap = @('Boot', 'System', 'Auto', 'Manual', 'Disabled')
        $knownSystem = @('WinDefend', 'WdNisSvc', 'MDCoreSvc', 'wuauserv', 'sppsvc', 'svchost', 'TrustedInstaller', 'Appinfo', 'Audiosrv', 'BFE', 'CryptSvc', 'Dhcp', 'Dnscache', 'EventLog', 'FontCache', 'LanmanServer', 'LanmanWorkstation', 'ProfSvc', 'RpcSs', 'Schedule', 'Themes', 'Winmgmt', 'W32Time', 'AudioEndpointBuilder', 'CoreMessagingRegistrar', 'DcomLaunch', 'LSM', 'Power', 'SamSs', 'ShellHWDetection', 'Spooler', 'UserManager', 'WdiServiceHost', 'wscsvc', 'NlaSvc', 'netprofm', 'nsi', 'StateRepository', 'StorSvc', 'SysMain', 'TimeBrokerSvc', 'TokenBroker', 'EventSystem', 'gpsvc', 'iphlpsvc', 'PolicyAgent', 'RpcEptMapper', 'DPS', 'CDPSvc', 'CertPropSvc', 'DeviceInstall', 'DsmSvc', 'hidserv', 'InstallService', 'KeyIso', 'LicenseManager', 'NcaSvc', 'NcbService', 'Netman', 'PcaSvc', 'SDRSVC', 'Seclogon', 'SENS', 'SSDPSRV', 'TabletInputService', 'TapiSrv', 'TrkWks', 'VaultSvc', 'vds', 'VSS', 'WpnService', 'WudfSvc', 'WwanSvc', 'DiagTrack', 'dmwappushservice', 'WSearch', 'vmcompute', 'hvhost', 'mpssvc', 'Sense', 'SecurityHealthService', 'BcastDVRUserService', 'XblAuthManager', 'XblGameSave', 'XboxGipSvc', 'XboxNetApiSvc')
        $thirdParty = @()
        $autostopped = @()
        $missing = @()
        foreach ($s in Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services' -ErrorAction SilentlyContinue) {
            $p = Get-ItemProperty $s.PSPath -ErrorAction SilentlyContinue
            if ($null -eq $p.Start) { continue }
            $name = $s.PSChildName
            $state = [string]$states[$name]
            $img = [string]$p.ImagePath
            $stMode = $startMap[[int]$p.Start]
            $exe = $null
            $m = [regex]::Match($img, '^"([^"]+)"')
            if ($m.Success) { $exe = $m.Groups[1].Value }
            else { $m2 = [regex]::Match($img, '^([A-Za-z]:\\[^\s]+?\.exe)'); if ($m2.Success) { $exe = $m2.Groups[1].Value } }
            if ($exe) { $exe = [Environment]::ExpandEnvironmentVariables($exe) }
            if ($exe -and [int]$p.Start -ne 4 -and -not [System.IO.File]::Exists($exe)) {
                $missing += ($name + '  →  ' + $exe)
            }
            $isSystem = ($knownSystem -contains $name) -or ($img -match '(?i)C:\\Windows|(?i)^"?%SystemRoot%')
            if (-not $isSystem) {
                if ($state -eq 'Running') { $thirdParty += [pscustomobject]@{ Name = $name; Display = [string]$p.DisplayName; Mode = $stMode; Path = $exe; Raw = [int]$p.Start } }
                if ([int]$p.Start -eq 2 -and $state -ne 'Running') { $autostopped += [pscustomobject]@{ Name = $name; Display = [string]$p.DisplayName; Mode = $stMode } }
            }
        }
        if ($missing.Count -gt 0) {
            $d = 'В реестре зарегистрированы службы, файлы которых уже удалены: ' + $missing.Count + ' шт. Это «мёртвые» записи, они ни на что не влияют.'
            $h = 'Записи остались в реестре от удалённых программ. Трогать их не нужно — вреда нет. Если хотите навести порядок, делайте это через regedit с резервной копией реестра.'
            [void]$Results.Add((New-Finding 'Службы' 'Info' 'Службы с отсутствующим файлом' $d ($missing -join "`n") 0 $false $h))
        }
        if ($autostopped.Count -gt 0) {
            $nl = ($autostopped | ForEach-Object { $_.Name + '  (' + $_.Display + ')' }) -join "`n"
            $d = 'Службы включены в автозапуск, но сейчас не работают: ' + $autostopped.Count + ' шт. Обычно это нормально — многие стартуют «по требованию».'
            $h = 'Если какая-то функция не работает — проверьте журнал событий. Отключать их без причины не нужно.'
            [void]$Results.Add((New-Finding 'Службы' 'Info' 'В автозапуске, но не запущены' $d $nl 0 $false $h))
        }
        foreach ($t in $thirdParty) {
            $verdict = 'Сторонняя служба работает постоянно и занимает память. Решите, нужна ли вам эта программа в фоне.'
            $sev = 'Caution'
            $canToggle = $true
            if ($t.Name -match '(?i)nvidia|steam|gameinput|gamingservices|amd|radeon|intel' -or
                $t.Display -match '(?i)nvidia|steam|gameinput|gaming services|amd|radeon|intel') {
                $verdict = 'Нужна для работы драйвера видеокарты или игровой платформы. Лучше не отключать.'
                $sev = 'Info'; $canToggle = $false
            }
            if ($t.Name -match '(?i)apple|bonjour|xboxservice|mapsbroker|fax|remote|telnet|diagtrack|wersvc') {
                $verdict = 'Обычно не нужна. Если не пользуетесь этой функцией — службу можно отключить, а потом включить обратно.'
            }
            $d = 'Сторонняя служба, не от Microsoft. ' + $verdict
            $h = 'Кнопка «Отключить службу» переводит её в ручной запуск и останавливает сейчас. Это обратимо: кнопка «Включить» вернёт всё как было. Удалять службу не нужно и нельзя.'
            $meta = [pscustomobject]@{ Kind = 'Service'; Name = $t.Name; Display = $t.Display; Raw = $t.Raw; CanToggle = $canToggle }
            [void]$Results.Add((New-Finding 'Службы' $sev ('Служба: ' + $t.Display) $d $t.Path 0 $false $h $meta))
        }
        foreach ($k in 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run') {
            $p = Get-ItemProperty $k -ErrorAction SilentlyContinue
            if ($p) {
                $p.PSObject.Properties | Where-Object { $_.Name -notmatch '^PS' } | ForEach-Object {
                    $v = [string]$_.Value
                    $m = [regex]::Match($v, '"([^"]+\.exe)"')
                    if (-not $m.Success) { $m = [regex]::Match($v, '([A-Za-z]:\\[^ ]+?\.exe)') }
                    if ($m.Success -and -not (Test-Path -LiteralPath $m.Groups[1].Value)) {
                        $d = 'В автозапуске прописана программа, которой больше нет: ' + $m.Groups[1].Value
                        [void]$Results.Add((New-Finding 'Автозагрузка' 'Safe' ('Битая запись автозагрузки: ' + $_.Name) $d $k 0 $false 'Диспетчер задач → вкладка «Автозагрузка» → отключить запись.'))
                    }
                }
            }
        }
    }

    # ---------- 6. Programs ----------
    if (Want 'Apps') {
        Say 66 'Проверяю установленные программы'
        $keys = @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*')
        $apps = @()
        foreach ($k in $keys) { $apps += Get-ItemProperty $k -ErrorAction SilentlyContinue }
        $apps = @($apps | Where-Object { $_.DisplayName })
        foreach ($a in $apps) {
            $loc = [string]$a.InstallLocation
            $locClean = $loc.Trim().Trim('"')
            if ($locClean.Length -gt 3 -and -not (Test-Path -LiteralPath $locClean)) {
                $d = 'В списке установленных программ есть запись «' + $a.DisplayName + '», но папка установки отсутствует. Запустить её нельзя.'
                $h = 'Сначала попробуйте удалить через кнопку «Удалить программу» — запустится штатный деинсталлятор. Если он не сработает, запись можно убрать вручную через regedit.'
                $meta = [pscustomobject]@{ Kind = 'App'; Name = [string]$a.DisplayName; Uninstall = [string]$a.UninstallString; RegistryPath = [string]$a.PSPath; BuiltIn = $false }
                [void]$Results.Add((New-Finding 'Программы' 'Caution' ('Программа без папки: ' + $a.DisplayName) $d $locClean 0 $false $h $meta))
            }
        }
        $grouped = @($apps | Group-Object DisplayName | Where-Object { $_.Count -gt 1 })
        if ($grouped.Count -gt 0) {
            $names = ($grouped | ForEach-Object { $_.Name + ' ×' + $_.Count }) -join ', '
            $d = 'Несколько записей с одинаковым названием: ' + $names + '. Обычно это разные компоненты одной программы, а не ошибка.'
            [void]$Results.Add((New-Finding 'Программы' 'Info' 'Одинаковые названия в списке программ' $d '' 0 $false 'Ничего делать не нужно — это косметическая особенность реестра.'))
        }

        # --- ordinary programs: list so they can be uninstalled from NEXOR ---
        Say 70 'Собираю список программ для удаления'
        $size = @{}
        $listed = @($apps | Where-Object { $_.UninstallString } | Sort-Object DisplayName -Unique)
        foreach ($a in $listed) {
            $loc = Get-NexorAppFolder $a
            # Steam пишет в InstallLocation корень библиотеки (E:\Steam) — берём папку
            # самой игры из steamapps\common, иначе размер и путь врут в разы.
            if ($loc -and $loc -match '(?i)\\(Steam|SteamLibrary)$') {
                foreach ($s in @($Global:NexorIndex.Steam)) {
                    $gm = @($s.Games) | Where-Object { $_.Name -and $_.Name -ieq [string]$a.DisplayName } | Select-Object -First 1
                    if ($gm -and $gm.Dir -and [System.IO.Directory]::Exists($gm.Dir)) { $loc = $gm.Dir; break }
                }
            }
            [long]$bytes = 0
            if ($loc -and [System.IO.Directory]::Exists($loc)) {
                if (-not $size.ContainsKey($loc)) { $size[$loc] = (Get-NexorDirInfo $loc).Bytes }
                $bytes = $size[$loc]
            }
            $ver = [string]$a.DisplayVersion
            $pub = [string]$a.Publisher
            $meta = [pscustomobject]@{ Kind = 'App'; Name = [string]$a.DisplayName; Uninstall = [string]$a.UninstallString; RegistryPath = [string]$a.PSPath; BuiltIn = $false }
            $d = 'Установлена на этом компьютере.'
            if ($ver) { $d += ' Версия: ' + $ver + '.' }
            if ($pub) { $d += ' Издатель: ' + $pub + '.' }
            if ($loc) { $d += ' Папка программы: ' + $loc }
            else { $d += ' Папка установки в реестре не указана — программа может быть установлена в Магазине или нестандартным способом.' }
            $h = 'Кнопка «Открыть папку» покажет, где лежит программа. Кнопка «Удалить программу» запустит штатный деинсталлятор — NEXOR сам ничего не стирает.'
            [void]$Results.Add((New-Finding 'Программы' 'Info' ('Установлена: ' + $a.DisplayName) $d $loc $bytes $false $h $meta))
        }

        # --- built-in Windows apps (Appx): can be removed safely via system API ---
        Say 74 'Проверяю встроенные приложения Windows'
        try {
            $appx = @(Get-AppxPackage -ErrorAction Stop | Where-Object { -not $_.IsFramework -and $_.Name -and $_.Name -notmatch '^(Microsoft\.Windows\.ShellExperienceHost|Microsoft\.Windows\.StartMenuExperienceHost|Microsoft\.Windows\.Search|Microsoft\.Windows\.Cortana|Microsoft\.Windows\.InputExperience|Microsoft\.Windows\.OOBENetworkConnectionFlow|Microsoft\.Windows\.SecHealthUI|Microsoft\.Windows\.FileExplorer|Microsoft\.Windows\.Shell|Microsoft\.Windows\.ImmersiveControlShell|Microsoft\.VCLibs|Microsoft\.NET\.Native|Microsoft\.UI\.Xaml|Microsoft\.WindowsAppRuntime|Microsoft\.DirectX|Microsoft\.VisualC|Microsoft\.Advertising|Microsoft\.WindowsStore|Microsoft\.WindowsTerminal|Microsoft\.WindowsNotepad|Microsoft\.WindowsPhotos|Microsoft\.WindowsCalculator|Microsoft\.WindowsCamera|Microsoft\.WindowsSoundRecorder|Microsoft\.ScreenSketch|Microsoft\.Paint|Microsoft\.Windows\.Photos|Microsoft\.Windows\.Calculator|Microsoft\.Windows\.Store|Microsoft\.Winget\.Source|Microsoft\.MicrosoftEdge|Microsoft\.WindowsAppRuntime|Microsoft\.Windows\.Notepad|Microsoft\.Windows\.Terminal|Microsoft\.Windows\.Camera|Microsoft\.Windows\.SoundRecorder|Microsoft\.Windows\.Client\.WebExperience|Microsoft\.Windows\.LockApp|Microsoft\.Windows\.CloudExperienceHost|Microsoft\.Windows\.PeopleExperienceHost|Microsoft\.Windows\.PinningConfirmationDialog|Microsoft\.Windows\.XGpuEjectDialog|Microsoft\.Windows\.SecureAssessmentBrowser|Microsoft\.Windows\.PrintQueueActionCenter|Microsoft\.Windows\.ParentalControls|Microsoft\.Windows\.NarratorQuickStart|Microsoft\.Windows\.OOBENetworkCaptivePortal|Microsoft\.Windows\.OOBENetworkConnectionFlow|Microsoft\.Windows\.XboxGameCallableUI|windows\.Microsoft\.Windows\.)' })
            foreach ($pk in ($appx | Sort-Object Name -Unique | Select-Object -First 80)) {
                $pkLoc = [string]$pk.InstallLocation
                $meta = [pscustomobject]@{ Kind = 'Appx'; Name = [string]$pk.Name; Pkg = [string]$pk.PackageFullName; BuiltIn = $true }
                $d = 'Встроенное приложение Windows («' + $pk.Name + '»). Удаляется средствами системы. Вернуть можно через Магазин Microsoft, но не всегда с первого раза — удаляйте только то, чем не пользуетесь.'
                if ($pkLoc) { $d += ' Папка: ' + $pkLoc }
                $h = 'Кнопка «Открыть папку» покажет, где лежит приложение. Кнопка «Удалить приложение» убирает его через систему (не в корзину). Вернуть можно через Магазин Microsoft.'
                [void]$Results.Add((New-Finding 'Программы' 'Info' ('Встроенное приложение: ' + $pk.Name) $d $pkLoc 0 $false $h $meta))
            }
        } catch {}
    }

    # ---------- 7. Downloads ----------
    if (Want 'Downloads') {
        Say 78 'Проверяю папку Загрузки'
        $dl = Join-Path $up 'Downloads'
        if ([System.IO.Directory]::Exists($dl)) {
            $inst = @(Get-ChildItem -LiteralPath $dl -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.Extension -match '^\.(exe|msi|msix|iso)$' -and $_.Length -gt 20MB })
            if ($inst.Count -gt 0) {
                $sum = ($inst | Measure-Object Length -Sum).Sum
                $list = ($inst | Select-Object -First 15 | ForEach-Object { [math]::Round($_.Length / 1MB, 0).ToString() + ' МБ  ' + $_.Name }) -join "`n"
                $d = 'Скачанные установщики: ' + $inst.Count + ' шт. Если программа уже установлена — файл больше не нужен.'
                [void]$Results.Add((New-Finding 'Загрузки' 'Caution' 'Установщики в папке Загрузки' $d $list ([long]$sum) $false 'Сверьте список с установленными программами и удалите лишние установщики вручную.'))
            }
            $old = @(Get-ChildItem -LiteralPath $dl -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -lt (Get-Date).AddDays(-180) -and $_.Length -gt 100MB })
            if ($old.Count -gt 0) {
                $sum2 = ($old | Measure-Object Length -Sum).Sum
                $list2 = ($old | ForEach-Object { [math]::Round($_.Length / 1MB, 0).ToString() + ' МБ  ' + $_.LastWriteTime.ToString('yyyy-MM-dd') + '  ' + $_.Name }) -join "`n"
                $d = 'Файлы старше полугода размером больше 100 МБ: ' + $old.Count + ' шт.'
                [void]$Results.Add((New-Finding 'Загрузки' 'Caution' 'Старые большие файлы в Загрузках' $d $list2 ([long]$sum2) $false 'Просмотрите список и удалите то, что уже не нужно.'))
            }
        }
    }

    # ---------- 8. Duplicates (по содержимому) ----------
    if (Want 'Duplicates') {
        Say 86 'Ищу дубликаты: сравниваю содержимое по SHA-256'
        $bySize = @{}
        foreach ($d in (Get-NexorDrives)) {
            $stack = New-Object System.Collections.Stack
            $stack.Push($d.Name)
            $seen = 0
            while ($stack.Count -gt 0 -and $seen -lt 300000 -and -not (Test-NexorCancelled $Progress)) {
                $cur = $stack.Pop()
                if ($cur -match '(?i)(EdgeCore|EdgeWebView|\\\\Microsoft\\\\Edge\\\\|WinSxS|DriverStore|$Recycle\.Bin|System Volume Information)') { continue }
                try {
                    $di = New-Object System.IO.DirectoryInfo($cur)
                    foreach ($f in $di.EnumerateFiles()) {
                        $seen++
                        if ($f.Length -lt 100MB -or $f.Length -gt 1GB) { continue }
                        $k = [string]$f.Length
                        if (-not $bySize.ContainsKey($k)) { $bySize[$k] = New-Object System.Collections.ArrayList }
                        [void]$bySize[$k].Add($f.FullName)
                    }
                    foreach ($sub in $di.EnumerateDirectories()) {
                        if ($sub.Attributes -band [System.IO.FileAttributes]::ReparsePoint) { continue }
                        if (Test-NexorSkipBigDir $sub.Name) { continue }
                        $stack.Push($sub.FullName)
                    }
                } catch {}
            }
        }
        $sizeGroups = @($bySize.GetEnumerator() | Where-Object { $_.Value.Count -gt 1 -and $_.Value.Count -le 8 } | Sort-Object { [long]$_.Key } -Descending | Select-Object -First 10)
        $dups = New-Object System.Collections.ArrayList
        [long]$hashedBytes = 0
        foreach ($g in $sizeGroups) {
            $byHash = @{}
            foreach ($f in $g.Value) {
                if ($hashedBytes -gt 6GB) { break }
                $h = Get-NexorFileHash $f 0
                if (-not $h) { continue }
                $hashedBytes += [long]$g.Key
                if (-not $byHash.ContainsKey($h)) { $byHash[$h] = New-Object System.Collections.ArrayList }
                [void]$byHash[$h].Add($f)
            }
            foreach ($kv in $byHash.GetEnumerator()) {
                if ($kv.Value.Count -lt 2) { continue }
                [void]$dups.Add([pscustomobject]@{ Size = [long]$g.Key; Files = @($kv.Value) })
            }
        }
        foreach ($d2 in ($dups | Select-Object -First 8)) {
            $keep = @($d2.Files | Sort-Object { (Get-Item -LiteralPath $_).LastWriteTime } -Descending)[0]
            $extra = @($d2.Files | Where-Object { $_ -ne $keep })
            if ($extra.Count -eq 0) { continue }
            $lines = @('Копий: ' + $d2.Files.Count + ' по ' + [math]::Round($d2.Size / 1MB, 0) + ' МБ — содержимое совпадает (SHA-256)')
            $lines += ('    оставить: ' + $keep)
            foreach ($v in $extra) { $lines += ('    удалить:  ' + $v) }
            $dd = ($lines -join "`n")
            $hh = 'Оставлен самый свежий файл. Галочка удалит только копии из списка — оставленный файл не тронет.'
            [void]$Results.Add((New-Finding 'Дубликаты' 'Caution' ('Дубликат: ' + (Split-Path -Leaf $keep) + ' (' + $d2.Files.Count + ' копии)') $dd ($extra -join "`n") ($d2.Size * ($d2.Files.Count - 1)) $true $hh))
        }
    }

    # ---------- 8b. Big files ----------
    if (Want 'BigFiles') {
        Say 88 'Ищу самые большие файлы'
        $big = New-Object System.Collections.ArrayList
        foreach ($d in (Get-NexorDrives)) {
            $stack = New-Object System.Collections.Stack
            $stack.Push($d.Name)
            $seen = 0
            while ($stack.Count -gt 0 -and $seen -lt 250000 -and -not (Test-NexorCancelled $Progress)) {
                $cur = $stack.Pop()
                if ($cur -match '(?i)(EdgeCore|EdgeWebView|\\\\Microsoft\\\\Edge\\\\|WinSxS|DriverStore|$Recycle\.Bin|System Volume Information)') { continue }
                try {
                    $di = New-Object System.IO.DirectoryInfo($cur)
                    foreach ($f in $di.EnumerateFiles()) {
                        $seen++
                        if ($f.Length -ge 100MB) { [void]$big.Add($f) }
                    }
                    foreach ($sub in $di.EnumerateDirectories()) {
                        if ($sub.Attributes -band [System.IO.FileAttributes]::ReparsePoint) { continue }
                        if (Test-NexorSkipBigDir $sub.Name) { continue }
                        $stack.Push($sub.FullName)
                    }
                } catch {}
            }
        }
        foreach ($f in (@($big | Where-Object { $_.Name -notmatch '(?i)^(pagefile|hiberfil|swapfile)\.sys$' } | Sort-Object Length -Descending | Select-Object -First 25))) {
            $dd = 'Большой файл: ' + [math]::Round($f.Length / 1MB, 0) + ' МБ, изменён ' + $f.LastWriteTime.ToString('dd.MM.yyyy') + '. Папка: ' + (Split-Path -Parent $f.FullName)
            $hh = 'Решите, нужен ли файл: видео, образы, архивы и старые установщики часто занимают десятки гигабайт. Если сомневаетесь — откройте папку.'
            [void]$Results.Add((New-Finding 'Большие файлы' 'Caution' ('Большой файл: ' + $f.Name) $dd $f.FullName $f.Length $true $hh))
        }
    }

    # ---------- 9. Stability ----------
    if (Want 'Stability') {
        Say 94 'Анализирую стабильность системы'
        $since = (Get-Date).AddDays(-30)
        $bsod = 0; $hard = 0; $appErr = 0
        try { $bsod = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; Id = 1001; StartTime = $since } -ErrorAction SilentlyContinue).Count } catch {}
        try { $hard = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; Id = 41; StartTime = $since } -ErrorAction SilentlyContinue).Count } catch {}
        try { $appErr = @(Get-WinEvent -FilterHashtable @{ LogName = 'Application'; Level = 1, 2; StartTime = $since } -ErrorAction SilentlyContinue).Count } catch {}
        $sev = 'Info'
        if ($bsod -gt 0 -or $hard -gt 2) { $sev = 'Caution' }
        $d = 'За последние 30 дней: синих экранов (BSOD) — ' + $bsod + ', жёстких сбоев питания — ' + $hard + ', ошибок приложений — ' + $appErr + '.'
        $h = if ($sev -eq 'Caution') { 'Проверьте журнал событий (eventvwr.msc) и обновите драйверы. При повторяющихся синих экранах проверьте память через mdsched.exe.' } else { 'Система работает стабильно — делать ничего не нужно.' }
        [void]$Results.Add((New-Finding 'Стабильность' $sev 'Надёжность системы' $d '' 0 $false $h))
        try {
            $os = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
            $d2 = 'ОЗУ: ' + [math]::Round($os.TotalVisibleMemorySize / 1MB, 1) + ' ГБ, свободно ' + [math]::Round($os.FreePhysicalMemory / 1MB, 1) + ' ГБ. Система загружена: ' + $os.LastBootUpTime
            [void]$Results.Add((New-Finding 'Стабильность' 'Info' 'Память и время работы' $d2 '' 0 $false 'Справка — действия не требуются.'))
        } catch {}
    }

    # ---------- 12. Startup apps ----------
    if (Want 'Startup') {
        Say 90 'Смотрю автозагрузку'
        $startup = New-Object System.Collections.ArrayList
        $runKeys = @(
            @{ Hive = 'HKCU'; Path = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' },
            @{ Hive = 'HKCU'; Path = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce' },
            @{ Hive = 'HKLM'; Path = 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run' },
            @{ Hive = 'HKLM'; Path = 'HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce' },
            @{ Hive = 'HKLM'; Path = 'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run' },
            @{ Hive = 'HKLM'; Path = 'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce' }
        )
        foreach ($rk in $runKeys) {
            try {
                $item = Get-Item -LiteralPath $rk.Path -ErrorAction Stop
                foreach ($name in $item.GetValueNames()) {
                    if (-not $name) { continue }
                    $cmd = [string]$item.GetValue($name)
                    [void]$startup.Add([pscustomobject]@{ Name = $name; Cmd = $cmd; Key = $rk.Path; Hive = $rk.Hive })
                }
            } catch {}
        }
        foreach ($sf in @(
            (Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs\Startup'),
            (Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\Startup')
        )) {
            if (-not [System.IO.Directory]::Exists($sf)) { continue }
            foreach ($f in (Get-ChildItem -LiteralPath $sf -File -Force -ErrorAction SilentlyContinue)) {
                [void]$startup.Add([pscustomobject]@{ Name = $f.BaseName; Cmd = $f.FullName; Key = $sf; Hive = 'Папка'; Link = $f.FullName })
            }
        }
        foreach ($st in $startup) {
            $exe = ''
            if ($st.Cmd -match '^(?:"([^"]+)"|(\S+?\.exe))') {
                $exe = if ($Matches[1]) { $Matches[1] } else { $Matches[2] }
            }
            $pub = ''
            if ($exe -and [System.IO.File]::Exists($exe)) {
                try { $pub = [string]([System.Diagnostics.FileVersionInfo]::GetVersionInfo($exe)).CompanyName } catch {}
            }
            $leaf = if ($exe) { Split-Path -Leaf $exe } else { '' }
            $lname = ([string]$st.Name + ' ' + $leaf).ToLower()
            $impact = 'низкое'; $why = 'небольшая утилита, почти не влияет на загрузку'
            if ($pub -match '(?i)Microsoft') { $impact = 'низкое'; $why = 'системный компонент Microsoft' }
            elseif ($lname -match '(onedrive|teams|discord|steam|adobe|docker|vmware|jetbrains|dropbox|yandex|telegram|skype|zoom|autodesk|unity|epic)') {
                $impact = 'высокое'; $why = 'крупное приложение стартует вместе с Windows'
            } elseif ($lname -match '(update|updater|launcher|helper|agent|sync|tray|report|crash|installer)') {
                $impact = 'среднее'; $why = 'фоновый обновлятор или служба'
            } elseif ($pub -match '(?i)(Valve|NVIDIA|Intel|Realtek|AMD)') {
                $impact = 'низкое'; $why = 'системный или драйверный компонент'
            }
            $dd = 'Влияние: ' + $impact + ' — ' + $why + '.'
            if ($pub) { $dd += ' Издатель: ' + $pub + '.' }
            $dd += ' Место: ' + $st.Hive + ' · ' + [string]$st.Key
            if ($exe) { $dd += ' Файл: ' + $exe }
            $dd += "`n`nКоманда: " + [string]$st.Cmd
            $canDel = ($st.Hive -eq 'Папка')
            $hh = if ($canDel) { 'Ярлык из папки автозагрузки можно удалить в Корзину. Запись реестра отключается в Диспетчере задач → Автозагрузка.' } else { 'Запись реестра: отключается в Диспетчере задач → Автозагрузка. NEXOR её только показывает.' }
            $sev = if ($pub -match '(?i)Microsoft') { 'Safe' } else { 'Caution' }
            $pth = if ($st.Link) { $st.Link } else { '' }
            [void]$Results.Add((New-Finding 'Автозагрузка' $sev ('Автозагрузка: ' + $st.Name + ' (' + $st.Hive + ')') $dd $pth 0 $canDel $hh))
        }
    }

    # ---------- 13. Leftovers ----------
    if (Want 'Leftovers') {
        Say 92 'Ищу остатки удалённых программ'
        $idx = Get-NexorInstalledIndex
        $roots = @($env:ProgramFiles, ${env:ProgramFiles(x86)}, $env:ProgramData, $env:LOCALAPPDATA, $env:APPDATA) |
            Where-Object { $_ -and [System.IO.Directory]::Exists($_) } | Select-Object -Unique
        $skipNames = '(?i)^(microsoft|windows|common files|package cache|temp|temp2|nvidia|intel|amd|realtek|google|mozilla|apple|com\.adobe\.|adobe|steam|epic|gog|battle\.net|ubisoft|electronic arts|ea games|riot games|xboxgames|programs|packages|connecteddevicesplatform|comms|d3dscache|publishers|zoom|dropbox|docker|vmware|jetbrains|yandex|telegram|skype|autodesk|unity|squirrelmachineinstalls|usoshared|battleye|easyanticheat|windows defender|windef|installer|recovery)'
        foreach ($root in $roots) {
            $found = 0
            foreach ($dir in (Get-ChildItem -LiteralPath $root -Directory -Force -ErrorAction SilentlyContinue)) {
                if ($found -ge 12 -or (Test-NexorCancelled $Progress)) { break }
                if ($dir.Name -match $skipNames) { continue }
                if ($dir.LastWriteTime -gt (Get-Date).AddDays(-60)) { continue }
                $full = $dir.FullName.TrimEnd('\')
                $known = $false
                foreach ($f in $idx.Folders) {
                    if ($full -eq $f -or $full.StartsWith($f + '\') -or $f.StartsWith($full + '\')) { $known = $true; break }
                }
                if (-not $known) {
                    $n = $dir.Name.ToLower()
                    foreach ($nm in $idx.Names) {
                        if ($nm.Length -ge 4 -and ($n -eq $nm -or $n.Contains($nm) -or $nm.Contains($n))) { $known = $true; break }
                    }
                }
                if ($known) { continue }
                [long]$size = 0
                try { $size = [long](Get-ChildItem -LiteralPath $full -Recurse -File -Force -ErrorAction SilentlyContinue | Measure-Object Length -Sum).Sum } catch {}
                if ($size -lt 50MB) { continue }
                $dd = 'Папка ' + [math]::Round($size / 1MB, 0) + ' МБ, изменена ' + $dir.LastWriteTime.ToString('dd.MM.yyyy') + '. В списке установленных программ не найдена.'
                $hh = 'Проверьте, что программа действительно удалена: зайдите в папку. Удаляйте галочкой, только если уверены: это данные, а не программа.'
                [void]$Results.Add((New-Finding 'Остатки программ' 'Caution' ('Остаток: ' + $dir.Name) $dd $full $size $true $hh $null $false))
                $found++
            }
        }
    }

    # Диски, которые пользователь не отмечал, выкидываем из результатов —
    # включая пути профиля на C: и программы, стоящие на «запрещённом» диске.
    $driveCats = @('Ненужные файлы', 'Служебные файлы', 'Программы', 'Игры', 'Пустые папки', 'Ярлыки', 'Загрузки', 'Дубликаты', 'Диски', 'Большие файлы', 'Остатки программ', 'Автозагрузка')
    $allowedSet = @(Get-NexorAllowedLetters)
    foreach ($f in @($Results)) {
        if ($driveCats -notcontains [string]$f.Category) { continue }
        $paths = @(($f.Path -split "`n") | Where-Object { $_ -match '^[A-Za-z]:\\' })
        if ($paths.Count -eq 0) { continue }
        $allowedPath = $false
        foreach ($pth in $paths) {
            $letter = [regex]::Match($pth, '^([A-Za-z]):\\').Groups[1].Value.ToUpper()
            if ($allowedSet.Count -eq 0 -or $allowedSet -contains $letter) { $allowedPath = $true; break }
        }
        if (-not $allowedPath) { [void]$Results.Remove($f) }
    }

    # Исключённые пользователем папки: находки внутри них не показываем.
    try {
        $excl = @((Get-NexorConfig).Exclude | Where-Object { $_ })
        if ($excl.Count -gt 0) {
            foreach ($f in @($Results)) {
                $paths = @(($f.Path -split "`n") | Where-Object { $_ -match '^[A-Za-z]:\\' })
                if ($paths.Count -eq 0) { continue }
                $allEx = $true
                foreach ($pth in $paths) {
                    if (-not (Test-NexorUnderFolder $pth $excl)) { $allEx = $false; break }
                }
                if ($allEx) { [void]$Results.Remove($f) }
            }
        }
    } catch {}

    if ($Progress) { $Progress['Percent'] = 100; $Progress['Phase'] = 'Готово' }
    return $Results
}

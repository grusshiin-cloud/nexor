; =============================================================
;  NEXOR installer - Inno Setup 6
;  Dark black/silver wizard with atom artwork.
;  Custom pages: disk access + privileges + shortcut.
; =============================================================

#define AppName "NEXOR"
#define AppVersion "1.2.2"
#define AppPublisher "NEXOR"
; Адрес папки обновлений (version.txt + NEXOR-Setup.exe). Пусто — не задаётся.
#define UpdateUrl "https://github.com/grusshiin-cloud/nexor/releases/latest/download"


[Setup]
AppId={{8F3C1D42-7A6B-4E19-9C55-1A2B3C4D5E6F}
AppName={#AppName}
AppVersion={#AppVersion}
AppPublisher={#AppPublisher}
DefaultDirName={autopf}\NEXOR
DefaultGroupName=NEXOR
DisableProgramGroupPage=yes
UninstallDisplayIcon={app}\NEXOR.exe
UninstallDisplayName=NEXOR - аудит и чистка системы
OutputDir=output
OutputBaseFilename=NEXOR-Setup-{#AppVersion}
SetupIconFile=setup-icon.ico
WizardImageFile=wizard-bg.bmp
WizardSmallImageFile=wizard-small.bmp
WizardStyle=modern dark
WizardSizePercent=110
DisableWelcomePage=no
Compression=lzma2/max
SolidCompression=yes
; Установщик запускается с правами администратора (UAC), чтобы можно было
; поставить программу на любой диск, включая диски только для чтения (D:, E:).
PrivilegesRequired=admin
CloseApplications=yes
PrivilegesRequiredOverridesAllowed=commandline
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0
ShowLanguageDialog=no

[Languages]
Name: "russian"; MessagesFile: "compiler:Languages\Russian.isl"

[Messages]
WelcomeLabel1=Установка NEXOR
WelcomeLabel2=Программа для безопасного аудита и чистки компьютера.%n%nNEXOR находит мусор, кэши, остатки удалённых программ и лишние службы, объясняет каждую находку и удаляет только то, что вы отметите.%n%nНичего не удаляется само. Всё, что удаляется, попадает в Корзину.
FinishedLabel=Установка NEXOR завершена.%n%nПрограмма готова к работе.
SelectDirDesc=Куда установить NEXOR?
SelectDirLabel3=Установщик скопирует NEXOR в следующую папку.
SelectStartMenuFolderDesc=Где создать ярлыки в меню «Пуск»?

[Tasks]
Name: "quicklaunchicon"; Description: "Закрепить в меню «Пуск»"; GroupDescription: "Ярлыки:"; Flags: unchecked

[Files]
Source: "..\NEXOR.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\NEXOR.ps1"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\NEXOR.ico"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\README.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\КАК УСТАНОВИТЬ.txt"; DestDir: "{app}"; Flags: ignoreversion isreadme
Source: "..\lib\Scanner.ps1"; DestDir: "{app}\lib"; Flags: ignoreversion
Source: "..\lib\DiskMap.ps1"; DestDir: "{app}\lib"; Flags: ignoreversion
Source: "..\tests\Test-Nexor.ps1"; DestDir: "{app}\tests"; Flags: ignoreversion

[Icons]
Name: "{group}\NEXOR - аудит и чистка"; Filename: "{app}\NEXOR.exe"; WorkingDir: "{app}"; IconFilename: "{app}\NEXOR.exe"; Comment: "Аудит и чистка системы"
Name: "{group}\Удалить NEXOR"; Filename: "{uninstallexe}"
Name: "{autodesktop}\NEXOR"; Filename: "{app}\NEXOR.exe"; WorkingDir: "{app}"; IconFilename: "{app}\NEXOR.exe"; Check: ShouldCreateDesktopIcon
Name: "{group}\NEXOR - мониторинг в трее"; Filename: "{app}\NEXOR.exe"; Parameters: "--widget"; WorkingDir: "{app}"; IconFilename: "{app}\NEXOR.exe"; Comment: "Показатели системы в трее, рядом с часами"
Name: "{userstartup}\NEXOR - Мониторинг"; Filename: "{app}\NEXOR.exe"; Parameters: "--widget"; WorkingDir: "{app}"; IconFilename: "{app}\NEXOR.exe"; Comment: "Мониторинг NEXOR при входе в систему"; Check: ShouldStartWidget

[Run]
Filename: "{app}\NEXOR.exe"; WorkingDir: "{app}"; Description: "Запустить NEXOR"; Flags: postinstall nowait skipifsilent; Check: ShouldLaunchAfter

[UninstallDelete]
Type: filesandordirs; Name: "{app}\nexor.cfg"

[Code]
var
  PageAccess: TInputOptionWizardPage;
  PageOptions: TInputOptionWizardPage;
  DriveCount: Integer;
  DriveLetters: array[0..25] of string;

{ ---------- helpers ---------- }

function GetDriveList: TStringList;
var
  Drives: TStringList;
  I: Integer;
  Root: string;
  FreeBytes, TotalBytes: Int64;
begin
  Drives := TStringList.Create;
  { перебираем все буквы, какие есть на ЭТОМ компьютере — ничего не зашито }
  for I := Ord('C') to Ord('Z') do
  begin
    Root := Chr(I) + ':\';
    if not DirExists(Root) then
      continue;
    { пропускаем пустые приводы: у них нулевой общий размер }
    if not GetSpaceOnDisk64(Root, FreeBytes, TotalBytes) then
      continue;
    if TotalBytes <= 0 then
      continue;
    Drives.Add(Chr(I) + ':');
  end;
  Result := Drives;
end;

function DriveLabel(Letter: string): string;
var
  FSO: Variant;
  D: Variant;
begin
  Result := '';
  try
    FSO := CreateOleObject('Scripting.FileSystemObject');
    D := FSO.GetDrive(Letter);
    if not VarIsClear(D) then
    begin
      if D.IsReady then
        Result := D.VolumeName;
    end;
  except
    Result := '';
  end;
end;

function DriveSummary(Letter: string): string;
var
  FreeBytes, TotalBytes: Int64;
  Label2: string;
begin
  Result := '';
  Label2 := DriveLabel(Letter);
  if Label2 <> '' then
    Result := Label2 + '  ·  ';
  if GetSpaceOnDisk64(Letter + '\', FreeBytes, TotalBytes) then
    Result := Result
      + IntToStr(FreeBytes div 1073741824) + ' ГБ свободно из '
      + IntToStr(TotalBytes div 1073741824) + ' ГБ'
  else
    Result := Result + 'размер неизвестен';
end;

{ ---------- wizard ---------- }

procedure InitializeWizard;
var
  I: Integer;
  Drives: TStringList;
begin
  { --- page: which disks NEXOR may scan --- }
  { False = обычные флажки (мультивыбор); True дал бы радиокнопки — только один диск }
  PageAccess := CreateInputOptionPage(wpWelcome,
    'Доступ к дискам',
    'Какие диски разрешить проверять?',
    'Отметьте диски, которые NEXOR может проверять — можно выбрать несколько. Остальные он не тронет, это защита от случайной очистки.',
    False, False);

  Drives := GetDriveList;
  try
    for I := 0 to Drives.Count - 1 do
    begin
      PageAccess.Add(Format('%s   —   %s', [Drives[I], DriveSummary(Drives[I])]));
      { check everything by default }
      PageAccess.Values[I] := True;
      DriveLetters[I] := Drives[I];
      DriveCount := I + 1;
    end;
  finally
    Drives.Free;
  end;

  { --- page: options --- }
  PageOptions := CreateInputOptionPage(PageAccess.ID,
    'Параметры запуска',
    'Как запускать NEXOR?',
    'Права администратора нужны, чтобы чистить системные папки Windows, папку предзагрузки и хранилище драйверов. Без них NEXOR работает, но эти места будут недоступны.',
    False, False);

  PageOptions.Add('Запускать NEXOR с правами администратора (рекомендуется)');
  PageOptions.Add('Создавать ярлык на рабочем столе');
  PageOptions.Add('Открыть NEXOR после установки');
  PageOptions.Add('Показывать мониторинг в трее — иконка рядом с часами');
  PageOptions.Values[0] := True;
  PageOptions.Values[1] := True;
  PageOptions.Values[2] := True;
  PageOptions.Values[3] := True;
end;

{ ---------- build config ---------- }

function SelectedDrives: string;
var
  I: Integer;
  S: string;
begin
  S := '';
  for I := 0 to DriveCount - 1 do
  begin
    { в тихом режиме берём все диски; иначе — только отмеченные }
    if WizardSilent or (PageAccess = nil) or PageAccess.Values[I] then
    begin
      if S <> '' then S := S + ',';
      S := S + Copy(DriveLetters[I], 1, 1);
    end;
  end;
  if S = '' then S := 'C';
  Result := S;
end;

function AdminEnabled: Boolean;
begin
  Result := WizardSilent or (PageOptions = nil) or PageOptions.Values[0];
end;

function ShouldCreateDesktopIcon: Boolean;
begin
  Result := WizardSilent or (PageOptions = nil) or PageOptions.Values[1];
end;

function ShouldLaunchAfter: Boolean;
begin
  Result := (not WizardSilent) and (PageOptions <> nil) and PageOptions.Values[2];
end;

function ShouldStartWidget: Boolean;
begin
  { виджет в трее: ярлык в автозапуске. В тихом режиме — не включаем, }
  { чтобы не менять систему без ведома пользователя. }
  Result := (not WizardSilent) and (PageOptions <> nil) and PageOptions.Values[3];
end;

procedure WriteConfig;
var
  Cfg: string;
  DriveStr: string;
begin
  DriveStr := SelectedDrives;
  Cfg := '# NEXOR configuration' + #13#10;
  Cfg := Cfg + '# drives  = список дисков, которые разрешено проверять (A,B,C...)' + #13#10;
  Cfg := Cfg + '# admin   = 1 запускать программу от имени администратора' + #13#10;
  Cfg := Cfg + '# widget  = 1 мониторинг в трее при входе в систему' + #13#10;
  Cfg := Cfg + 'drives=' + DriveStr + #13#10;
  if AdminEnabled then
    Cfg := Cfg + 'admin=1' + #13#10
  else
    Cfg := Cfg + 'admin=0' + #13#10;
  if ShouldStartWidget then
    Cfg := Cfg + 'widget=1' + #13#10
  else
    Cfg := Cfg + 'widget=0' + #13#10;
  if '{#UpdateUrl}' <> '' then
    Cfg := Cfg + 'update_url={#UpdateUrl}' + #13#10;
  SaveStringToFile(ExpandConstant('{app}\nexor.cfg'), Cfg, False);
end;

{ ---------- next-button validation ---------- }

function NextButtonClick(CurPageID: Integer): Boolean;
var
  I, Count: Integer;
begin
  Result := True;
  if (PageAccess <> nil) and (CurPageID = PageAccess.ID) then
  begin
    Count := 0;
    for I := 0 to DriveCount - 1 do
      if PageAccess.Values[I] then Count := Count + 1;
    if Count = 0 then
    begin
      MsgBox('Выберите хотя бы один диск — иначе NEXOR нечего будет проверять.', mbError, MB_OK);
      Result := False;
    end;
  end;
end;

{ write config after files are copied }
procedure CurStepChanged(CurStep: TSetupStep);
begin
  if CurStep = ssPostInstall then
  begin
    WriteConfig;
    { Файлы, которые распаковывает сам установщик, метки «скачано из интернета»
      не имеют — она остаётся только на самом NEXOR-Setup.exe. Для него рядом
      лежит «Запустить установку.cmd». }
  end;
end;

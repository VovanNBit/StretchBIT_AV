; Установщик StretchBIT (Inno Setup 6.6+). Собирается из dev_tools/build_release.py --installer:
;   ISCC installer.iss /DEdition=release|test /DAppVersion=... /DAppNumericVersion=1.3.0.0 /DSourceDir=dist\StretchBIT
; Релизная ставится в C:\Program Files\StretchBIT, тестовая — в C:\Program Files\StretchBIT-test
; (свои AppId: не мешают друг другу). Нужны права администратора: папка программы закрыта от
; записи. Поверх прежней версии: заменяются только файлы программы — журналы, кэш и карантин
; в папке и настройки в %APPDATA%\StretchBitConfiguration[-test] остаются. Прежнее место
; (C:\Utils\SBIT[-test], до 1.0.0 включительно) переносится: карантин, журналы и отчёты —
; в новую папку, старая копия удаляется своим «--uninstall --silent» и папкой целиком.
; Удаление: StretchBIT.exe --uninstall --silent [--wipe] (uninstall.py: сеть после VPN,
; брандмауэр, ETW, ловушки, автозапуск, меню Проводника), затем Inno удаляет папку целиком.
; Флажок «Удалить все настройки пользователя» — ещё и папку конфигурации (userdata.py).
; Служба Windows (service/, с 1.1): защита файлов, карантин и журнал защиты работают в службе
; StretchBITService[-test] от имени системы, окно программы — без прав администратора. Перед
; заменой файлов служба останавливается (net stop ждёт остановки: иначе StretchBIT.exe занят),
; после — «StretchBIT.exe --service-install» создаёт или обновляет её и запускает. Удаление:
; шаги uninstall.py останавливают и удаляют службу; на крайний случай — sc delete.
; Другая версия (релизная при установке тестовой и наоборот, 14.11.2026): две службы сразу
; мешают друг другу (общие сеансы ETW, канал AMSI, kill switch, меню Проводника). Установщик
; спрашивает: удалить её (её деинсталлятором, тихо; настройки в AppData остаются) или оставить —
; тогда её служба останавливается и переводится в ручной запуск, её окно закрывается, а окно
; той версии при запуске работает без своих защит (service/editions.py).

#ifndef Edition
  #define Edition "release"
#endif
#ifndef AppVersion
  #error "AppVersion is required. Build with python dev_tools/build_release.py --installer."
#endif
#ifndef AppNumericVersion
  #error "AppNumericVersion is required. Build with python dev_tools/build_release.py --installer."
#endif
#ifndef LegalFile
  #error "LegalFile is required. Build with python dev_tools/build_release.py --installer."
#endif
#ifndef LegalRevision
  #error "LegalRevision is required. Build with python dev_tools/build_release.py --installer."
#endif
#ifndef InstallModeFile
  #error "InstallModeFile is required. Build with python dev_tools/build_release.py --installer."
#endif
#ifndef SourceDir
  #define SourceDir "dist\StretchBIT"
#endif
#ifndef OutputDir
  #define OutputDir "release"
#endif

#define ExeName "StretchBIT.exe"
#if Edition == "test"
  #define ServiceName "StretchBITService-test"
  #define AppKey "StretchBIT-test"
  #define DisplayName "StretchBIT (тест)"
  #define InstallDir "{autopf}\StretchBIT-test"
  #define OldDir "C:\Utils\SBIT-test"
  #define ConfigName "StretchBitConfiguration-test"
  #define OtherService "StretchBITService"
  #define OtherKey "StretchBIT"
  #define OtherName "релизная версия StretchBIT"
#else
  #define ServiceName "StretchBITService"
  #define AppKey "StretchBIT"
  #define DisplayName "StretchBIT"
  #define InstallDir "{autopf}\StretchBIT"
  #define OldDir "C:\Utils\SBIT"
  #define ConfigName "StretchBitConfiguration"
  #define OtherService "StretchBITService-test"
  #define OtherKey "StretchBIT-test"
  #define OtherName "тестовая версия StretchBIT"
#endif
#define OtherUninstallKey "Software\Microsoft\Windows\CurrentVersion\Uninstall\" + OtherKey + "_is1"

[Setup]
SetupMutex=Global\StretchBIT-Archive-Maintenance
; 64-битный режим: без него {autopf} — «Program Files (x86)», а записи реестра установщика —
; в WOW6432Node (13.11.2026 тестовая так и встала: C:\Program Files (x86)\StretchBIT-test)
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
AppId={#AppKey}
AppName={#DisplayName}
AppVersion={#AppVersion}
AppVerName={#DisplayName} {#AppVersion}
; Числовые поля ресурса EXE не принимают суффикс beta/rc; текстовые сохраняют его.
VersionInfoVersion={#AppNumericVersion}
VersionInfoTextVersion={#AppVersion}
VersionInfoProductVersion={#AppNumericVersion}
VersionInfoProductTextVersion={#AppVersion}
AppPublisher=StretchBIT
DefaultDirName={#InstallDir}
DisableDirPage=yes
; установка 1.0.0 в C:\Utils не должна удерживать новую там же: переезд — PrepareToInstall
UsePreviousAppDir=no
DisableProgramGroupPage=yes
DisableReadyPage=no
; Установка — с правами администратора: программа работает с ними же (автозапуск — задание
; с наивысшими правами), а папку, куда может писать любая программа пользователя, можно
; было подменить (положить свою DLL — и получить права администратора при следующем входе).
; После копирования файлов права папки закрываются ([Run], icacls): пользователям только
; чтение, целиком, включая журналы, кэш и отчёты. Программа с правами пишет только сюда;
; без прав (отказ в окне UAC) — в %LOCALAPPDATA%\StretchBIT (datadirs.py). Раньше logs,
; cache и reports были открыты всем: процесс без прав подменял вложенную папку ссылкой
; (junction) — и программа с правами писала и удаляла файлы уже в чужой папке. Базы, карантин
; и всё остальное — только администраторам. Правила YARA — в %ProgramData%\StretchBIT\yara.
PrivilegesRequired=admin
OutputDir={#OutputDir}
OutputBaseFilename={#AppKey}-{#AppVersion}-setup
SetupIconFile=ui\assets\icon.ico
UninstallDisplayIcon={app}\{#ExeName}
UninstallDisplayName={#DisplayName}
Compression=lzma2/ultra64
SolidCompression=yes
LZMAUseSeparateProcess=yes
WizardStyle=modern dynamic
; запущенную программу просит закрыть (Restart Manager), сама потом не перезапускает
CloseApplications=yes
RestartApplications=no
ShowLanguageDialog=no
; Документы и адрес получателя определяет профиль сборки.
LicenseFile={#LegalFile}

[Languages]
Name: "ru"; MessagesFile: "compiler:Languages\Russian.isl"

[Messages]
#ifdef ReportsHost
LicenseAccepted=Принимаю условия MIT, EULA и политики конфиденциальности
LicenseLabel3=По умолчанию на {#ReportsHost} отправляются сводки ошибок и технические сводки с данными об оборудовании и нагрузке. Прежние отказы сохраняются.
#else
LicenseAccepted=Я ознакомился с документами
LicenseLabel3=Диагностический архив сохраняется на компьютере по вашему запросу.
#endif

[Tasks]
Name: "desktopicon"; Description: "Ярлык на рабочем столе"; GroupDescription: "Ярлыки:"
Name: "startmenuicon"; Description: "Ярлык в меню «Пуск»"; GroupDescription: "Ярлыки:"
Name: "autostart"; Description: "Запускать вместе с Windows"; GroupDescription: "Автозапуск:"; Flags: unchecked

[Dirs]
; папки данных — только для программы с правами (запись пользователям не выдаётся)
Name: "{app}\app\logs"
Name: "{app}\app\cache"
Name: "{app}\app\reports"
Name: "{app}\app\quarantine_data"
Name: "{app}\app\signatures"
#if Edition == "test"
Name: "{app}\app\diag"
#endif

[Files]
Source: "{#SourceDir}\*"; DestDir: "{app}"; Excludes: "\app\native\windivert,\app\install-mode.json,\app\archive-files.json,\archive-ready.json"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "{#InstallModeFile}"; DestDir: "{app}\app"; DestName: "install-mode.json"; Flags: ignoreversion
; WinDivert (сборка кладёт по умолчанию) — отдельно: драйвер WinDivert64.sys, загруженный из этой
; папки, держит файл, пока работает. Остановка службы не помогает, если к драйверу подключился
; zapret (winws.exe): он не грузит свою копию, а берёт уже загруженную. С ignoreversion
; установка падала «DeleteFile: код 5» (Windows 10, 14.11.2026). Теперь та же версия не
; заменяется вовсе, новая при занятом файле — после перезагрузки (restartreplace), при
; удалении занятый файл удаляется после перезагрузки (uninsrestartdelete)
Source: "{#SourceDir}\app\native\windivert\*"; DestDir: "{app}\app\native\windivert"; Flags: restartreplace uninsrestartdelete skipifsourcedoesntexist

[Icons]
Name: "{autoprograms}\{#DisplayName}"; Filename: "{app}\{#ExeName}"; WorkingDir: "{app}"; Tasks: startmenuicon
Name: "{autodesktop}\{#DisplayName}"; Filename: "{app}\{#ExeName}"; WorkingDir: "{app}"; Tasks: desktopicon
Name: "{autoprograms}\Удалить {#DisplayName}"; Filename: "{uninstallexe}"; Tasks: startmenuicon

[Registry]
; Машинная регистрация, но процесс Windows запускает в контексте вошедшего пользователя.
; У редакций отдельные значения: удаление одной не убирает автозапуск другой.
Root: HKLM; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "{#AppKey}"; ValueData: """{app}\{#ExeName}"" --session-start"; Flags: uninsdeletevalue
Root: HKLM; Subkey: "Software\{#AppKey}\Startup"; ValueType: dword; ValueName: "GuiEnabled"; ValueData: "1"; Tasks: autostart; Flags: uninsdeletevalue uninsdeletekeyifempty
Root: HKLM; Subkey: "Software\{#AppKey}\Startup"; ValueType: dword; ValueName: "GuiEnabled"; ValueData: "0"; Tasks: not autostart; Flags: uninsdeletevalue uninsdeletekeyifempty

[Run]
; владелец — «Администраторы» (файлы прежней установки без прав принадлежали пользователю, а
; владелец может вернуть себе запись); наследуемые права сброшены; S-1-5-32-544 —
; администраторы, S-1-5-18 — система, S-1-5-32-545 — пользователи
Filename: "{sys}\icacls.exe"; Parameters: """{app}"" /setowner *S-1-5-32-544 /T /C /Q"; Flags: runhidden; StatusMsg: "Закрываю папку программы от изменений..."
Filename: "{sys}\icacls.exe"; Parameters: """{app}"" /reset /T /C /Q"; Flags: runhidden
Filename: "{sys}\icacls.exe"; Parameters: """{app}"" /inheritance:r /grant:r *S-1-5-32-544:(OI)(CI)F *S-1-5-18:(OI)(CI)F *S-1-5-32-545:(OI)(CI)RX /C /Q"; Flags: runhidden; AfterInstall: InstallServiceChecked
; служба защиты: создать или обновить (путь, автозапуск, перезапуск при сбое) и запустить
Filename: "{app}\{#ExeName}"; Parameters: "--service-launcher-policy on"; WorkingDir: "{app}"; Flags: runhidden waituntilterminated; StatusMsg: "Настраиваю безопасный брокер системных операций..."
; Прежнее общее задание запускало GUI с наивысшими правами под установившим администратором.
; Новые задания создаются отдельно для каждого пользователя без повышения прав.
Filename: "{sys}\schtasks.exe"; Parameters: "/Delete /TN StretchBIT /F"; Flags: runhidden waituntilterminated
Filename: "{sys}\schtasks.exe"; Parameters: "/Delete /TN StudyAV /F"; Flags: runhidden waituntilterminated
; Не писать HKCU/AppData и DPAPI от имени администратора, чей пароль ввели в UAC.
; В тихой установке ознакомления не было: приложение покажет документы при первом запуске.
Filename: "{app}\{#ExeName}"; Parameters: "--accept-installed-legal {#LegalRevision} {code:DiagnosticsMode}"; WorkingDir: "{app}"; Flags: runhidden waituntilterminated runasoriginaluser skipifsilent; StatusMsg: "Сохраняю ознакомление с документами..."
Filename: "{app}\{#ExeName}"; Description: "Запустить {#DisplayName}"; Flags: nowait postinstall skipifsilent runasoriginaluser

[UninstallDelete]
; карантин, журналы работы, кэш, скачанные базы — всё, что программа создала в своей папке
Type: filesandordirs; Name: "{app}"

[Code]
var
  WipeSettings: Boolean;
  OtherPage: TInputOptionWizardPage;
  OtherFound: Boolean;
  LauncherHint: TNewStaticText;
#ifdef ReportsHost
  SendReports: TNewCheckBox;
#endif

function DiagnosticsMode(Param: String): String;
begin
  Result := 'local';
#ifdef ReportsHost
  if not WizardSilent and SendReports.Checked then
    Result := 'automatic';
#endif
end;

{ прежний установщик (installer.py) писал запись «Приложения» под именем без _is1;
  версии до 1.0.0 ставились без прав администратора: их запись «Приложения» и ярлыки были
  у пользователя (HKCU, меню «Пуск» пользователя) — убираем, иначе всё задвоится }
procedure CurStepChanged(CurStep: TSetupStep);
begin
  if CurStep = ssPostInstall then
  begin
    RegDeleteKeyIncludingSubkeys(HKCU,
      'Software\Microsoft\Windows\CurrentVersion\Uninstall\{#AppKey}');
    RegDeleteKeyIncludingSubkeys(HKCU,
      'Software\Microsoft\Windows\CurrentVersion\Uninstall\{#AppKey}_is1');
    DeleteFile(ExpandConstant('{userprograms}\{#DisplayName}.lnk'));
    DeleteFile(ExpandConstant('{userprograms}\Удалить {#DisplayName}.lnk'));
    if FileExists(ExpandConstant('{commondesktop}\{#DisplayName}.lnk')) then
      DeleteFile(ExpandConstant('{userdesktop}\{#DisplayName}.lnk'));
  end;
end;

{ DirExists не отличает отсутствие от отказа в доступе. Не переходить по ссылкам
  старой установки и не принимать ошибку чтения за пустую папку. }
function DataAttributes(Name: String): Integer;
  external 'GetFileAttributesW@kernel32.dll stdcall';
function ReplaceDataFile(Src, Dst: String; Flags: Integer): Boolean;
  external 'MoveFileExW@kernel32.dll stdcall';

function DataExists(const Name: String; IsDir: Boolean): Boolean;
var
  Attr, Err: Integer;
begin
  Attr := DataAttributes(Name);
  Result := Attr <> -1;
  if not Result then
  begin
    Err := DLLGetLastError;
    if (Err <> 2) and (Err <> 3) then
      RaiseException(Name + ': ' + SysErrorMessage(Err));
  end
  else if ((Attr and $400) <> 0) or (((Attr and $10) <> 0) <> IsDir) then
    RaiseException('Ссылка или неподходящий тип файла: ' + Name);
end;

{ До копирования исключить подмену и конфликты. После — проверить каждый
  исходный файл, включая пропущенные robocopy из-за совпадения размера и даты. }
procedure CheckTree(const Src, Dst: String; Required: Boolean);
var
  Entry: TFindRec;
  FromPath, ToPath: String;
  IsDir: Boolean;
begin
  if not DataExists(Dst, True) and Required then
    RaiseException('Не создан каталог ' + Dst);
  if not FindFirst(Src + '\*', Entry) then
    RaiseException('Не удалось прочитать каталог ' + Src);
  try
    repeat
      if (Entry.Name <> '.') and (Entry.Name <> '..') then
      begin
        FromPath := Src + '\' + Entry.Name;
        ToPath := Dst + '\' + Entry.Name;
        IsDir := (Entry.Attributes and $10) <> 0;
        if not DataExists(FromPath, IsDir) then
          RaiseException('Исчез источник ' + FromPath);
        if IsDir then
          CheckTree(FromPath, ToPath, Required)
        else if DataExists(ToPath, False) then
        begin
          if GetSHA256OfFile(FromPath) <> GetSHA256OfFile(ToPath) then
            RaiseException('Не совпадает содержимое файлов ' + FromPath + ' и ' + ToPath);
        end
        else if Required then
          RaiseException('Не скопирован файл ' + FromPath);
      end;
    until not FindNext(Entry);
  finally
    FindClose(Entry);
  end;
end;

procedure CopyData(const Src, Dst: String);
var
  Code: Integer;
begin
  if not DataExists(Src, True) then
    exit;
  CheckTree(Src, Dst, False);
  if not Exec(ExpandConstant('{sys}\robocopy.exe'),
         '"' + Src + '" "' + Dst + '" /E /XC /XN /XO /XJ /R:1 /W:1 /NFL /NDL /NJH /NJS /NP',
         '', SW_HIDE, ewWaitUntilTerminated, Code) then
    RaiseException('Не удалось запустить robocopy: ' + SysErrorMessage(Code));
  if (Code < 0) or (Code >= 8) then
    RaiseException('Ошибка robocopy при переносе ' + Src + ' (код ' + IntToStr(Code) + ')');
  CheckTree(Src, Dst, True);
end;

{ Локальные хэши не входят в дистрибутив. Заменять базу только целиком, после
  сохранения объединённого списка рядом с ней. }
procedure MergeHashes(const Src, Dst: String);
var
  I: Integer;
  Theirs, Ours: TStringList;
  Temp: String;
begin
  if not DataExists(ExtractFileDir(Src), True) or not DataExists(Src, False) then
    exit;
  if not DataExists(ExtractFileDir(Dst), True) and not ForceDirectories(ExtractFileDir(Dst)) then
    RaiseException('Не создан каталог для ' + Dst);
  Temp := Dst + '.transfer.tmp';
  if DataExists(Temp, False) then
    RaiseException('Осталась незавершённая копия ' + Temp);
  Theirs := TStringList.Create;
  Ours := TStringList.Create;
  try
    Theirs.LoadFromFile(Src);
    if DataExists(Dst, False) then
      Ours.LoadFromFile(Dst);
    for I := 0 to Theirs.Count - 1 do
      if (Trim(Theirs[I]) <> '') and (Ours.IndexOf(Theirs[I]) < 0) then
        Ours.Add(Theirs[I]);
    try
      Ours.SaveToFile(Temp);
      if not ReplaceDataFile(Temp, Dst, 1) then
        RaiseException('Не удалось сохранить ' + Dst);
    finally
      DeleteFile(Temp);
    end;
  finally
    Theirs.Free;
    Ours.Free;
  end;
end;

function StageData(const Dir: String; Other: Boolean): Boolean;
var
  App, Src, Dst, Suffix: String;
begin
  Result := False;
  App := ExpandConstant('{app}');
  if Dir = '' then
    RaiseException('Не удалось определить папку установленной версии.');
  if not Other and (CompareText(Dir, App) = 0) then
    exit;
  Src := Dir + '\app';
  Dst := App + '\app';
  if not DataExists(Dir, True) or not DataExists(Src, True) then
  begin
    if Other then
      RaiseException('Не найден каталог другой версии ' + Src);
    exit;
  end;
  if (Pos(Lowercase(AddBackslash(Dir)), Lowercase(AddBackslash(App))) = 1) or
     (Pos(Lowercase(AddBackslash(App)), Lowercase(AddBackslash(Dir))) = 1) then
    RaiseException('Папки установок пересекаются: ' + Dir + ' и ' + App);
  if not DataExists(Dst, True) and not ForceDirectories(Dst) then
    RaiseException('Не удалось создать ' + Dst);
  Suffix := '';
  if Other then
  begin
    { Не писать через junction в промежуточной папке и не смешивать
      одноимённые журналы разных редакций. }
    DataExists(Dst + '\logs', True);
    DataExists(Dst + '\reports', True);
    Suffix := '\from-{#OtherKey}';
  end;
  CopyData(Src + '\quarantine_data', Dst + '\quarantine_data');
  CopyData(Src + '\logs', Dst + '\logs' + Suffix);
  CopyData(Src + '\reports', Dst + '\reports' + Suffix);
  MergeHashes(Src + '\signatures\hashes.txt', Dst + '\signatures\hashes.txt');
  Result := True;
end;

{ служба держит StretchBIT.exe открытым: остановить до замены файлов. net stop ждёт, пока
  служба остановится; службы нет или не работает — код ошибки, это не мешает }
function StopService(): Boolean;
var
  Code: Integer;
begin
  Result := Exec(ExpandConstant('{sys}\net.exe'), 'stop {#ServiceName}', '', SW_HIDE,
                 ewWaitUntilTerminated, Code) and (Code = 0);
end;

{ Не считать установку успешной, если процесс установки ядра завершился ошибкой. }
procedure InstallServiceChecked();
var
  Code: Integer;
begin
  if not Exec(ExpandConstant('{app}\{#ExeName}'), '--service-install',
              ExpandConstant('{app}'), SW_HIDE, ewWaitUntilTerminated, Code) then
    RaiseException('Не удалось запустить установку службы защиты. Повторите установку.');
  if Code <> 0 then
    RaiseException('Служба защиты не готова (код ' + IntToStr(Code) +
      '). Файлы сохранены. Проверьте журналы службы и повторите установку.');
end;

{ окно программы на закрытие сворачивается в трей, у сторожа (--watchdog) окна нет: Restart
  Manager их не закрывает, и обновление откатывалось («не удалось закрыть приложения»).
  Закрываются процессы StretchBIT.exe только из папки этой установки (по пути, не по имени —
  другая версия и чужие программы не трогаются); метка no_restart уже стоит }
procedure CloseFolder(const App: String);
var
  Code: Integer;
begin
  if not FileExists(App + '\{#ExeName}') then
    exit;
  Exec(ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe'),
       '-NoProfile -NonInteractive -Command "$d = ''' + App + '\''; ' +
       'Get-Process -Name StretchBIT -ErrorAction SilentlyContinue | ' +
       'Where-Object { $_.Path -and $_.Path.StartsWith($d, ''OrdinalIgnoreCase'') } | ' +
       'Stop-Process -Force -ErrorAction SilentlyContinue"',
       '', SW_HIDE, ewWaitUntilTerminated, Code);
end;

procedure PauseFolder(const Dir: String);
var
  Cache: String;
begin
  if (Dir = '') or not DataExists(Dir, True) or not DataExists(Dir + '\app', True) then
    exit;
  Cache := Dir + '\app\cache';
  if not DataExists(Cache, True) then
    ForceDirectories(Cache);
  DataExists(Cache + '\no_restart', False);
  SaveStringToFile(Cache + '\no_restart', 'setup', False);
  CloseFolder(Dir);
end;

{ ---------- другая версия (релизная/тестовая) ---------- }
function OtherDir(): String;
begin
  Result := '';
  if RegQueryStringValue(HKLM64, '{#OtherUninstallKey}', 'InstallLocation', Result) then
    Result := RemoveBackslashUnlessRoot(Result);
end;

procedure InitializeWizard();
begin
#ifdef ReportsHost
  WizardForm.LicenseMemo.Height := WizardForm.LicenseMemo.Height - ScaleY(26);
  WizardForm.LicenseAcceptedRadio.Top := WizardForm.LicenseAcceptedRadio.Top - ScaleY(26);
  WizardForm.LicenseNotAcceptedRadio.Top := WizardForm.LicenseNotAcceptedRadio.Top - ScaleY(26);
  SendReports := TNewCheckBox.Create(WizardForm);
  SendReports.Parent := WizardForm.LicensePage;
  SendReports.Left := WizardForm.LicenseAcceptedRadio.Left;
  SendReports.Top := WizardForm.LicenseNotAcceptedRadio.Top + WizardForm.LicenseNotAcceptedRadio.Height + ScaleY(3);
  SendReports.Width := WizardForm.LicenseMemo.Width;
  SendReports.Height := ScaleY(20);
  SendReports.Caption := 'Отправлять доп. сведения и диагностические сведения';
  SendReports.Checked := True;
#endif
  WizardForm.TasksList.Height := WizardForm.TasksList.Height - ScaleY(95);
  LauncherHint := TNewStaticText.Create(WizardForm);
  LauncherHint.Parent := WizardForm.SelectTasksPage;
  LauncherHint.Left := WizardForm.TasksList.Left;
  LauncherHint.Top := WizardForm.TasksList.Top + WizardForm.TasksList.Height + ScaleY(8);
  LauncherHint.Width := WizardForm.TasksList.Width;
  LauncherHint.Height := ScaleY(85);
  LauncherHint.AutoSize := False;
  LauncherHint.WordWrap := True;
  LauncherHint.Caption := 'Фоновое ядро даёт пользователям фиксированные операции диагностики, ' +
    'исправления, автозапуска, драйверов и карантина. Они могут менять состояние компьютера; ' +
    'опасные действия подтверждает администратор отдельно. ' +
    'Окна и личные настройки остаются у пользователя, без выдачи токена SYSTEM.';
  OtherFound := RegKeyExists(HKLM64, '{#OtherUninstallKey}');
  OtherPage := CreateInputOptionPage(wpWelcome, 'Другая версия StretchBIT',
    'На компьютере уже установлена {#OtherName}',
    'Две версии сразу мешают друг другу (общие сеансы слежения Windows, проверка скриптов, ' +
    'kill switch VPN, меню Проводника), поэтому защиту ведёт только одна. Что сделать с ' +
    'установленной?', True, False);
  OtherPage.Add('Удалить её (рекомендуется): её настройки, журналы, белый список и карантин ' +
    'перейдут в эту версию');
  OtherPage.Add('Оставить: её служба защиты будет остановлена и переведена в ручной запуск. ' +
    'Сделать её снова основной можно из её окна (кнопка «Включить защиту»)');
  OtherPage.SelectedValueIndex := 0;
end;

function ShouldSkipPage(PageID: Integer): Boolean;
begin
  Result := (PageID = OtherPage.ID) and not OtherFound;
end;

{ её же деинсталлятор, тихо (без --wipe: настройки остаются). Деинсталлятор Inno запускает
  свою копию из временной папки и сразу выходит, поэтому ждём, пока исчезнет его запись
  «Приложения» (он удаляет её последней), — до 3 минут }
procedure RemoveOther();
var
  Uninstaller: String;
  Code, I: Integer;
begin
  if not RegQueryStringValue(HKLM64, '{#OtherUninstallKey}', 'UninstallString', Uninstaller) then
    exit;
  Uninstaller := RemoveQuotes(Uninstaller);
  if not FileExists(Uninstaller) then
    exit;
  Exec(Uninstaller, '/VERYSILENT /SUPPRESSMSGBOXES /NORESTART', '', SW_HIDE,
       ewWaitUntilTerminated, Code);
  for I := 1 to 360 do
  begin
    if not RegKeyExists(HKLM64, '{#OtherUninstallKey}') then
      break;
    Sleep(500);
  end;
end;

{ AppData и ProgramData переносит service/transfer.py при первом запуске. }
procedure RequestTransfer();
var
  Marker: String;
begin
  Marker := ExpandConstant('{app}\app\transfer_from.txt');
  DataExists(Marker, False);
  if not SaveStringToFile(Marker, GetDateTimeString('yyyymmddhhnnss', #0, #0), False) then
    RaiseException('Не удалось записать запрос переноса ' + Marker);
end;

{ Удаление разрешено только после проверки ВСЕХ источников. У старой x86-копии
  не запускаем деинсталлятор, чтобы сохранить общие правила брандмауэра. }
procedure RemoveLegacy(const Dir: String; X86: Boolean);
var
  Code: Integer;
begin
  if not X86 and FileExists(Dir + '\{#ExeName}') then
    Exec(Dir + '\{#ExeName}', '--uninstall --silent', Dir, SW_HIDE, ewWaitUntilTerminated, Code);
  if not DelTree(Dir, True, True, True) then
  begin
    Log('Не удалось удалить прежний каталог ' + Dir);
    exit;
  end;
  if X86 then
    RegDeleteKeyIncludingSubkeys(HKLM32,
      'Software\Microsoft\Windows\CurrentVersion\Uninstall\{#AppKey}_is1')
  else
    RemoveDir(ExtractFileDir(Dir));  { C:\Utils — только если пустая }
end;

procedure ResumeService(const Name: String);
var
  Code: Integer;
begin
  if not Exec(ExpandConstant('{sys}\net.exe'), 'start ' + Name, '', SW_HIDE,
              ewWaitUntilTerminated, Code) or (Code <> 0) then
    Log('Не удалось возобновить службу ' + Name);
end;

function ArchiveAt(Path: String): Boolean;
begin
  Result := FileExists(Path + '\archive-ready.json') or
            FileExists(Path + '\archive-pending.json') or
            FileExists(Path + '\archive-host.pid') or
            (FileExists(Path + '\StretchBIT.exe') and FileExists(Path + '\app\archive-files.json'));
end;

function ArchiveInstalled(Edition, Suffix: String): Boolean;
var
  Base: String;
begin
  Base := ExpandConstant('{commonpf64}\StretchBIT-archive') + Suffix;
  Result := RegKeyExists(HKLM64, 'SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\StretchBIT-Archive-' + Edition)
            or ArchiveAt(Base) or ArchiveAt(Base + '-retry') or ArchiveAt(Base + '-protected');
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  Old, X86, Other: String;
  MoveOld, MoveX86, TransferOther, Stopped, OtherStopped: Boolean;
  Code: Integer;
begin
  Result := '';
  if ArchiveInstalled('test', '-test') or ArchiveInstalled('release', '') then begin
    Result := 'Обнаружена ZIP-версия StretchBIT. Удалите её через «Установленные приложения» Windows, ' +
              'затем повторите установку. Для обновления ZIP используйте StretchBIT-Setup.exe из архива.';
    Exit;
  end;
  Old := '{#OldDir}';
  X86 := ExpandConstant('{commonpf32}\{#AppKey}');
  Other := OtherDir();
  TransferOther := OtherFound and (OtherPage.SelectedValueIndex = 0) and not WizardSilent;
  Stopped := StopService();
  OtherStopped := False;
  try
    PauseFolder(ExpandConstant('{app}'));
    PauseFolder(Old);
    PauseFolder(X86);
    MoveOld := StageData(Old, False);
    MoveX86 := StageData(X86, False);
    OtherStopped := Exec(ExpandConstant('{sys}\net.exe'), 'stop {#OtherService}', '', SW_HIDE,
                         ewWaitUntilTerminated, Code) and (Code = 0);
    PauseFolder(Other);
    if TransferOther then
    begin
      StageData(Other, True);
      RequestTransfer();
    end;
  except
    Result := 'Перенос прерван. Прежние установки не удалены. ' + GetExceptionMessage;
    Log(Result);
    if Stopped then
      ResumeService('{#ServiceName}');
    if OtherStopped then
      ResumeService('{#OtherService}');
    exit;
  end;
  { Тихая установка оставляет другую версию в ручном режиме. }
  Exec(ExpandConstant('{sys}\sc.exe'), 'config {#OtherService} start= demand', '', SW_HIDE,
       ewWaitUntilTerminated, Code);
  if MoveOld then
    RemoveLegacy(Old, False);
  if MoveX86 then
    RemoveLegacy(X86, True);
  if TransferOther then
    RemoveOther();
end;

{ окно перед удалением: флажок «Удалить все настройки пользователя» }
function InitializeUninstall(): Boolean;
var
  Form: TSetupForm;
  Text: TNewStaticText;
  Box: TNewCheckBox;
  OkButton, CancelButton: TNewButton;
begin
  WipeSettings := False;
  if UninstallSilent then
  begin
    Result := True;
    exit;
  end;
  Form := CreateCustomForm(ScaleX(460), ScaleY(190), False, True);
  try
    Form.Caption := 'Удаление {#DisplayName}';
    Text := TNewStaticText.Create(Form);
    Text.Parent := Form;
    Text.Left := ScaleX(16);
    Text.Top := ScaleY(16);
    Text.Width := Form.ClientWidth - ScaleX(32);
    Text.AutoSize := False;
    Text.WordWrap := True;
    Text.Height := ScaleY(64);
    Text.Caption := 'Программа будет закрыта, её автозапуск и пункт меню Проводника убраны, ' +
      'настройки сети после VPN возвращены. Папка ' + ExpandConstant('{app}') +
      ' будет удалена целиком — ' +
      'вместе с карантином, журналами и отчётами.';
    Box := TNewCheckBox.Create(Form);
    Box.Parent := Form;
    Box.Left := ScaleX(16);
    Box.Top := ScaleY(88);
    Box.Width := Form.ClientWidth - ScaleX(32);
    Box.Height := ScaleY(36);
    Box.Caption := 'Удалить все настройки пользователя (настройки, журнал действий, ' +
      'белый список, исключения, профили VPN, правила брандмауэра)';
    Box.Checked := False;
    OkButton := TNewButton.Create(Form);
    OkButton.Parent := Form;
    OkButton.Caption := 'Удалить';
    OkButton.Width := ScaleX(96);
    OkButton.Height := ScaleY(26);
    OkButton.Left := Form.ClientWidth - ScaleX(16 + 96 + 8 + 96);
    OkButton.Top := Form.ClientHeight - ScaleY(16 + 26);
    OkButton.ModalResult := mrOk;
    OkButton.Default := True;
    CancelButton := TNewButton.Create(Form);
    CancelButton.Parent := Form;
    CancelButton.Caption := 'Отмена';
    CancelButton.Width := ScaleX(96);
    CancelButton.Height := ScaleY(26);
    CancelButton.Left := Form.ClientWidth - ScaleX(16 + 96);
    CancelButton.Top := OkButton.Top;
    CancelButton.ModalResult := mrCancel;
    CancelButton.Cancel := True;
    Result := Form.ShowModal() = mrOk;
    WipeSettings := Box.Checked;
  finally
    Form.Free();
  end;
end;

{ шаги удаления самой программы — с правами администратора (брандмауэр, ETW);
  отказ в UAC — без прав: то, что можно, всё равно уберётся }
procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  Params: String;
  Code: Integer;
begin
  if CurUninstallStep <> usUninstall then
    exit;
  Params := '--uninstall --silent';
  if WipeSettings then
    Params := Params + ' --wipe';
  if FileExists(ExpandConstant('{app}\{#ExeName}')) then
    if not ShellExec('runas', ExpandConstant('{app}\{#ExeName}'), Params,
                     ExpandConstant('{app}'), SW_HIDE, ewWaitUntilTerminated, Code) then
      Exec(ExpandConstant('{app}\{#ExeName}'), Params, ExpandConstant('{app}'), SW_HIDE,
           ewWaitUntilTerminated, Code);
  { на случай, если программа не смогла (нет файла, ошибка): служба не должна остаться
    указывать на удалённую папку }
  StopService();
  Exec(ExpandConstant('{sys}\sc.exe'), 'delete {#ServiceName}', '', SW_HIDE,
       ewWaitUntilTerminated, Code);
  if WipeSettings then
    DelTree(ExpandConstant('{userappdata}\{#ConfigName}'), True, True, True);
end;

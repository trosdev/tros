; tros — Windows x64 Installer
; Inno Setup 6.4+ (StringSplit)
; Save this file as UTF-8.

#ifndef MyAppVersion
  #define MyAppVersion "0.2.1-beta"
#endif

#ifndef MyFileVersion
  #define MyFileVersion "0.2.1.3"
#endif

#define MyAppName "tros"
#define MyAppPublisher "tros"
#define MyAppURL "https://tros.run/"
#define MyAppExeName "tros.exe"
#define MyReleaseDir "..\..\build\windows\x64\runner\Release"
#define MyAppIcon "..\runner\resources\app_icon.ico"

[Setup]
; Keep this AppId unchanged across future releases.
AppId={{D431B570-98EB-4C55-AC8E-6D72708C5309}

AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppVerName={#MyAppName} {#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppPublisherURL={#MyAppURL}
AppSupportURL={#MyAppURL}
AppUpdatesURL={#MyAppURL}

; Windows executable metadata
VersionInfoCompany={#MyAppPublisher}
VersionInfoDescription=tros Windows Installer
VersionInfoProductName={#MyAppName}
VersionInfoVersion={#MyFileVersion}
VersionInfoProductVersion={#MyFileVersion}
VersionInfoTextVersion={#MyAppVersion}
VersionInfoProductTextVersion={#MyAppVersion}

; Installation directory
DefaultDirName={autopf}\{#MyAppName}
DefaultGroupName={#MyAppName}
DisableDirPage=auto
DisableProgramGroupPage=yes
AllowNoIcons=yes
UsePreviousAppDir=yes
UsePreviousGroup=yes
UsePreviousTasks=yes

; Windows x64
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
PrivilegesRequired=admin
MinVersion=10.0

; Installer appearance
WizardStyle=modern
SetupIconFile={#MyAppIcon}
ShowLanguageDialog=yes
LanguageDetectionMethod=uilanguage
DisableWelcomePage=no
DisableFinishedPage=no

; Output
OutputDir=..\..\dist
OutputBaseFilename=tros-v{#MyAppVersion}-windows-x64-setup
Compression=lzma2
SolidCompression=yes

; Updates and application management
; Never let Restart Manager force-close a client with active tunnel state.
SetupMutex=Global\TrosSetupRunning
CloseApplications=no
RestartApplications=no
AllowCancelDuringInstall=yes

; Uninstaller
Uninstallable=yes
UninstallDisplayName={#MyAppName}
UninstallDisplayIcon={app}\{#MyAppExeName}
UninstallFilesDir={app}\uninstall
CreateUninstallRegKey=yes

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"
Name: "russian"; MessagesFile: "compiler:Languages\Russian.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"

[Files]
; Complete Flutter release bundle, including DLLs, data and cores.
Source: "{#MyReleaseDir}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

; Original application icon.
Source: "{#MyAppIcon}"; DestDir: "{app}"; DestName: "app_icon.ico"; Flags: ignoreversion

; Update only an existing, registered and protected service installation.
Source: "{#MyReleaseDir}\cores\tros-service.exe"; DestDir: "{commonappdata}\tros\service"; Flags: ignoreversion uninsneveruninstall; Check: UpdateRegisteredService

[Icons]
; Start menu
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; WorkingDir: "{app}"; IconFilename: "{app}\app_icon.ico"

; Desktop
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; WorkingDir: "{app}"; IconFilename: "{app}\app_icon.ico"; Tasks: desktopicon

[Run]
; Repair HKCU in the original user's context even if the GUI launch is skipped.
Filename: "{app}\{#MyAppExeName}"; Parameters: "--repair-autostart"; WorkingDir: "{app}"; Flags: waituntilterminated runasoriginaluser; Check: not IsAppUpdate; BeforeInstall: PrepareToLaunch
; Launch the client under the original user's account.
Filename: "{app}\{#MyAppExeName}"; WorkingDir: "{app}"; Parameters: "{code:ResumeParameters}"; Description: "{cm:LaunchProgram,{#MyAppName}}"; Flags: nowait postinstall skipifsilent runasoriginaluser; Check: not IsAppUpdate
Filename: "{app}\{#MyAppExeName}"; WorkingDir: "{app}"; Parameters: "{code:ResumeParameters}"; Flags: nowait runasoriginaluser; Check: IsAppUpdate; BeforeInstall: PrepareToLaunch

[CustomMessages]
english.TrosVersion=Could not verify the installed version or folder. Check the existing tros installation before continuing.
russian.TrosVersion=Не удалось проверить версию или папку установленного клиента. Проверьте текущую установку tros.
english.TrosDowngrade=Installed version %1 is newer than %2. Setup will leave the current installation unchanged.
russian.TrosDowngrade=Установленная версия %1 новее %2. Установщик оставит текущую версию без изменений.
english.TrosFolder=To update tros, use the existing installation folder %1.
russian.TrosFolder=Для обновления выберите текущую папку установки tros %1.
english.TrosClose=Quit tros from the system tray and try again.
russian.TrosClose=Завершите работу tros через значок в трее и повторите попытку.
english.TrosServiceStop=Could not safely stop the tros service. Installation was cancelled.
russian.TrosServiceStop=Не удалось безопасно остановить службу tros. Установка отменена.
english.TrosServiceStart=Could not restart TrosVpnService. Start it in Windows Services before reconnecting.
russian.TrosServiceStart=Не удалось запустить TrosVpnService. Запустите её в «Службах» Windows перед подключением.

[Code]
const
  ClientMutex = 'Local\TrosVpnClientSingleInstanceMutex';
  UninstallKey = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{D431B570-98EB-4C55-AC8E-6D72708C5309}_is1';
  ServiceKey = 'SYSTEM\CurrentControlSet\Services\TrosVpnService';
  ServiceStopped = 1;
  ServiceRunning = 4;

type
  TServiceState = record
    Kind: LongWord;
    State: LongWord;
    Accepted: LongWord;
    ErrorCode: LongWord;
    SpecificError: LongWord;
    Checkpoint: LongWord;
    WaitHint: LongWord;
  end;

var
  ExistingInstall, ClientExited, InstallComplete, RestartService: Boolean;
  ServiceHandle, ClientGuard: THandle;

function AcquireClientMutex(Attributes: THandle; Owner: LongWord; Name: String): THandle;
  external 'CreateMutexW@kernel32.dll stdcall';
function OpenUpdateEvent(Access, Inherit: LongWord; Name: String): THandle;
  external 'OpenEventW@kernel32.dll stdcall';
function SignalEvent(Handle: THandle): Integer;
  external 'SetEvent@kernel32.dll stdcall';
function WaitForEvent(Handle: THandle; Milliseconds: LongWord): LongWord;
  external 'WaitForSingleObject@kernel32.dll stdcall';
function CloseUpdateHandle(Handle: THandle): Integer;
  external 'CloseHandle@kernel32.dll stdcall';
function OpenManager(Machine, Database: THandle; Access: LongWord): THandle;
  external 'OpenSCManagerW@advapi32.dll stdcall';
function OpenTrosService(Manager: THandle; Name: String; Access: LongWord): THandle;
  external 'OpenServiceW@advapi32.dll stdcall';
function QueryState(Handle: THandle; var Info: TServiceState): Integer;
  external 'QueryServiceStatus@advapi32.dll stdcall';
function SendControl(Handle: THandle; Code: LongWord; var Info: TServiceState): Integer;
  external 'ControlService@advapi32.dll stdcall';
function StartTrosService(Handle: THandle; Count: LongWord; Args: THandle): Integer;
  external 'StartServiceW@advapi32.dll stdcall';
function CloseService(Handle: THandle): Integer;
  external 'CloseServiceHandle@advapi32.dll stdcall';

function IsAppUpdate: Boolean;
begin
  Result := ExpandConstant('{param:TROSUPDATE|}') <> '';
end;

function NumericPart(const S: String): Boolean;
var
  I: Integer;
begin
  Result := False;
  for I := 1 to Length(S) do
    if Pos(Copy(S, I, 1), '0123456789') = 0 then Exit;
  Result := S <> '';
end;

function ValidParts(Parts: TArrayOfString; Core, Metadata: Boolean): Boolean;
var
  I, J: Integer;
  S: String;
begin
  Result := False;
  if GetArrayLength(Parts) = 0 then Exit;
  if Core and (GetArrayLength(Parts) <> 3) then Exit;
  for I := 0 to GetArrayLength(Parts) - 1 do begin
    S := Parts[I];
    if S = '' then Exit;
    if NumericPart(S) then begin
      if (not Metadata) and (Length(S) > 1) and (S[1] = '0') then Exit;
    end else begin
      if Core then Exit;
      for J := 1 to Length(S) do
        if Pos(Copy(S, J, 1), '0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ-') = 0 then Exit;
    end;
  end;
  Result := True;
end;

{ Compare SemVer, not the four numeric Windows resource fields. A stable
  version follows its prereleases. Build metadata never authorizes an update. }
function ParseRelease(S: String; var Core, Pre: TArrayOfString): Boolean;
var
  P: Integer;
begin
  Result := False;
  S := Trim(S);
  if Copy(S, 1, 1) = 'v' then Delete(S, 1, 1);
  if Length(S) > 100 then Exit;
  P := Pos('+', S);
  if P > 0 then begin
    if not ValidParts(StringSplit(Copy(S, P + 1, Length(S)), ['.'], stAll), False, True) then Exit;
    S := Copy(S, 1, P - 1);
  end;
  SetArrayLength(Pre, 0);
  P := Pos('-', S);
  if P > 0 then begin
    Pre := StringSplit(Copy(S, P + 1, Length(S)), ['.'], stAll);
    if not ValidParts(Pre, False, False) then Exit;
    S := Copy(S, 1, P - 1);
  end;
  Core := StringSplit(S, ['.'], stAll);
  Result := ValidParts(Core, True, False);
end;

function CompareParts(A, B: TArrayOfString): Integer;
var
  I: Integer;
  X, Y: String;
begin
  for I := 0 to GetArrayLength(A) - 1 do begin
    if I >= GetArrayLength(B) then Break;
    X := A[I];
    Y := B[I];
    if NumericPart(X) <> NumericPart(Y) then begin
      if NumericPart(X) then Result := -1 else Result := 1;
      Exit;
    end;
    if NumericPart(X) and (Length(X) <> Length(Y)) then begin
      Result := Length(X) - Length(Y);
      Exit;
    end;
    Result := CompareStr(X, Y);
    if Result <> 0 then Exit;
  end;
  Result := GetArrayLength(A) - GetArrayLength(B);
end;

function CheckUpgrade: String;
var
  Previous, Location: String;
  OldCore, OldPre, NewCore, NewPre: TArrayOfString;
  Order: Integer;
begin
  Result := CustomMessage('TrosVersion');
  if not ParseRelease('{#MyAppVersion}', NewCore, NewPre) then Exit;
  ExistingInstall := RegKeyExists(HKLM64, UninstallKey);
  if not ExistingInstall then begin
    if not IsAppUpdate then Result := '';
    Exit;
  end;
  if not RegQueryStringValue(HKLM64, UninstallKey, 'InstallLocation', Location) then Exit;
  if Trim(Location) = '' then Exit;
  if CompareText(AddBackslash(Location), AddBackslash(ExpandConstant('{app}'))) <> 0 then begin
    Result := FmtMessage(CustomMessage('TrosFolder'), [Location]);
    Exit;
  end;
  if not RegQueryStringValue(HKLM64, UninstallKey, 'DisplayVersion', Previous) then Exit;
  if not ParseRelease(Previous, OldCore, OldPre) then Exit;
  Order := CompareParts(NewCore, OldCore);
  if Order = 0 then begin
    if GetArrayLength(NewPre) = 0 then Order := GetArrayLength(OldPre)
    else if GetArrayLength(OldPre) = 0 then Order := -1
    else Order := CompareParts(NewPre, OldPre);
  end;
  if Order < 0 then
    Result := FmtMessage(CustomMessage('TrosDowngrade'), [Previous, '{#MyAppVersion}'])
  else if (Order > 0) or (not IsAppUpdate) then
    Result := ''; { Allow manual repair of the same version only. }
end;

function ResumeParameters(Param: String): String;
begin
  Result := '';
  if not ExistingInstall then Exit;
  Result := '--after-update';
  if RestartService then
    Result := Result + ' --service-start-failed'
  else if IsAppUpdate and (ExpandConstant('{param:TROSRESUME|}') = '1') then
    Result := Result + ' --resume-session';
end;

function UpdateRegisteredService: Boolean;
var
  Image, Target: String;
begin
  Target := ExpandConstant('{commonappdata}\tros\service\tros-service.exe');
  Result := RegQueryStringValue(HKLM64, ServiceKey, 'ImagePath', Image) and
    ((CompareText(Image, Target) = 0) or (CompareText(Image, '"' + Target + '"') = 0)) and
    FileExists(Target);
end;

function WaitForService(Desired: LongWord): Boolean;
var
  I: Integer;
  Info: TServiceState;
begin
  Result := False;
  for I := 1 to 100 do begin
    if QueryState(ServiceHandle, Info) = 0 then Exit;
    if Info.State = Desired then begin
      Result := True;
      Exit;
    end;
    Sleep(150);
  end;
end;

function StopForInstall: Boolean;
var
  Manager: THandle;
  Info: TServiceState;
begin
  Result := False;
  if ServiceHandle = 0 then begin
    Manager := OpenManager(0, 0, 1);
    if Manager = 0 then Exit;
    try
      { SERVICE_QUERY_STATUS | SERVICE_START | SERVICE_STOP }
      ServiceHandle := OpenTrosService(Manager, 'TrosVpnService', $34);
      if ServiceHandle = 0 then begin
        Result := DLLGetLastError = 1060; { service not installed }
        Exit;
      end;
    finally
      CloseService(Manager);
    end;
  end;
  if QueryState(ServiceHandle, Info) = 0 then Exit;
  if Info.State = ServiceStopped then begin
    Result := True;
    Exit;
  end;
  if Info.State <> ServiceRunning then Exit;
  if SendControl(ServiceHandle, 1, Info) = 0 then Exit;
  RestartService := True;
  Result := WaitForService(ServiceStopped);
end;

procedure RestoreService;
var
  Info: TServiceState;
begin
  if not RestartService then Exit;
  if QueryState(ServiceHandle, Info) = 0 then Exit;
  if Info.State = 3 then WaitForService(ServiceStopped);
  if QueryState(ServiceHandle, Info) = 0 then Exit;
  if Info.State = ServiceStopped then StartTrosService(ServiceHandle, 0, 0);
  RestartService := not WaitForService(ServiceRunning);
end;

function RequestClientExit: Boolean;
var
  Token, Prefix, Location, Version: String;
  Ready, Stopped: THandle;
  I: Integer;
begin
  Result := False;
  Token := ExpandConstant('{param:TROSUPDATE|}');
  if (Length(Token) <> 36) or (not CheckForMutexes(ClientMutex)) then Exit;
  if not RegQueryStringValue(HKLM64, UninstallKey, 'InstallLocation', Location) then Exit;
  if CompareText(AddBackslash(Location), AddBackslash(ExpandConstant('{app}'))) <> 0 then Exit;
  if not RegQueryStringValue(HKLM64, UninstallKey, 'DisplayVersion', Version) then Exit;
  if Version <> ExpandConstant('{param:TROSFROM|}') then Exit;
  Prefix := 'Local\TrosUpdate-' + Token;
  Ready := OpenUpdateEvent($100002, 0, Prefix + '-ready');
  if Ready = 0 then Exit;
  try
    Stopped := OpenUpdateEvent($100000, 0, Prefix + '-stopped');
    if Stopped = 0 then Exit;
    try
      if SignalEvent(Ready) = 0 then Exit;
      for I := 1 to 300 do begin
        if WaitForEvent(Stopped, 200) = 0 then Break;
        if WaitForEvent(Ready, 0) <> 0 then Exit;
      end;
      if WaitForEvent(Stopped, 0) <> 0 then Exit;
    finally
      CloseUpdateHandle(Stopped);
    end;
  finally
    CloseUpdateHandle(Ready);
  end;
  for I := 1 to 100 do begin
    if not CheckForMutexes(ClientMutex) then begin
      Result := True;
      Exit;
    end;
    Sleep(100);
  end;
end;

procedure UnlockClient;
begin
  if ClientGuard <> 0 then begin
    CloseUpdateHandle(ClientGuard);
    ClientGuard := 0;
  end;
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  { Refuse a downgrade before asking the running client or service to stop. }
  Result := CheckUpgrade;
  if Result <> '' then Exit;
  Result := CustomMessage('TrosClose');
  if IsAppUpdate and (not ClientExited) then begin
    ClientExited := RequestClientExit;
    if not ClientExited then Exit;
  end;
  { Reserve the client's single-instance mutex while replacing its files.
    A shortcut must not start another copy midway through installation. }
  if ClientGuard = 0 then begin
    ClientGuard := AcquireClientMutex(0, 0, ClientMutex);
    if ClientGuard = 0 then Exit;
    if DLLGetLastError = 183 then begin
      UnlockClient;
      Exit;
    end;
  end;
  if not StopForInstall then begin
    RestoreService;
    UnlockClient;
    Result := CustomMessage('TrosServiceStop');
    Exit;
  end;
  Result := '';
end;

procedure PrepareToLaunch;
begin
  { A non-postinstall [Run] entry runs BEFORE ssPostInstall. }
  RestoreService;
  UnlockClient;
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if CurStep = ssPostInstall then begin
    InstallComplete := True;
    PrepareToLaunch;
  end;
end;

procedure DeinitializeSetup;
var
  Code: Integer;
begin
  { Also called after a failed installation or rollback. }
  PrepareToLaunch;
  if ServiceHandle <> 0 then CloseService(ServiceHandle);
  if RestartService then MsgBox(CustomMessage('TrosServiceStart'), mbError, MB_OK);
  if ClientExited and (not InstallComplete) and (not CheckForMutexes(ClientMutex)) then
    if FileExists(ExpandConstant('{app}\{#MyAppExeName}')) then
      ExecAsOriginalUser(ExpandConstant('{app}\{#MyAppExeName}'),
        ResumeParameters('') + ' --update-failed', ExpandConstant('{app}'),
        SW_SHOWNORMAL, ewNoWait, Code);
end;

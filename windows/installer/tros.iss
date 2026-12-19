; tros — Windows x64 Installer
; Inno Setup 6.3+
; Save this file as UTF-8.

#ifndef MyAppVersion
  #define MyAppVersion "0.1.0-beta"
#endif

#ifndef MyFileVersion
  #define MyFileVersion "0.1.0.1"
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
CloseApplications=yes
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

[Icons]
; Start menu
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; WorkingDir: "{app}"; IconFilename: "{app}\app_icon.ico"

; Desktop
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; WorkingDir: "{app}"; IconFilename: "{app}\app_icon.ico"; Tasks: desktopicon

[Run]
; Launch the client under the original user's account.
Filename: "{app}\{#MyAppExeName}"; WorkingDir: "{app}"; Description: "{cm:LaunchProgram,{#MyAppName}}"; Flags: nowait postinstall skipifsilent runasoriginaluser

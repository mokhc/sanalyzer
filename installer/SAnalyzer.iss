; SAnalyzer — Inno Setup 6 installer script
;
; Build from the project root:
;   py -3 installer\build_installer.py
; or directly:
;   ISCC.exe installer\SAnalyzer.iss
;
; Per-user install (no admin required) into %LOCALAPPDATA%\Programs\SAnalyzer.
; The installer requires Python 3.7+ on the target machine (it is not bundled).

#ifndef MyAppVersion
  #define MyAppVersion "1.0.0"
#endif

#define MyAppName "SAnalyzer"
#define MyAppPublisher "mokhc"
#define MyAppURL "https://github.com/mokhc"
#define MyAppId "{{8F3C2B1A-6D4E-4C7B-A9F2-5E1D3C7B9A24}"
#define MyAppExeName "run.bat"
#define MyIconName "sanalyzer.ico"

[Setup]
AppId={#MyAppId}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppVerName={#MyAppName} {#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppPublisherURL={#MyAppURL}
AppSupportURL={#MyAppURL}
AppUpdatesURL={#MyAppURL}
VersionInfoVersion={#MyAppVersion}.0
VersionInfoCompany={#MyAppPublisher}
VersionInfoDescription=SAnalyzer - Harnessed Multi-Agent Security Analysis System - Setup
VersionInfoProductName={#MyAppName}
VersionInfoCopyright=Copyright (c) 2026 mokhc
DefaultDirName={autopf}\{#MyAppName}
DefaultGroupName={#MyAppName}
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
AllowNoIcons=yes
OutputDir=..\dist
OutputBaseFilename=SAnalyzer-Setup-{#MyAppVersion}
SetupIconFile={#MyIconName}
UninstallDisplayIcon={app}\{#MyIconName}
UninstallDisplayName={#MyAppName}
LicenseFile=..\LICENSE
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
MinVersion=10.0
UsePreviousAppDir=yes
DisableDirPage=no

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"

[Files]
; dist\stage is assembled by build_installer.py from the project tree.
Source: "..\dist\stage\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "{#MyIconName}"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; WorkingDir: "{app}"; IconFilename: "{app}\{#MyIconName}"; Comment: "Launch SAnalyzer (local web app)"
Name: "{group}\SAnalyzer README"; Filename: "{app}\README.md"; Comment: "Install, run, stop, uninstall and design notes"
Name: "{group}\Uninstall {#MyAppName}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; WorkingDir: "{app}"; IconFilename: "{app}\{#MyIconName}"; Tasks: desktopicon

[Run]
Filename: "{app}\{#MyAppExeName}"; Description: "{cm:LaunchProgram,{#MyAppName}}"; Flags: nowait postinstall skipifsilent shellexec

[UninstallDelete]
Type: filesandordirs; Name: "{app}\data"
Type: filesandordirs; Name: "{app}\.venv"
Type: filesandordirs; Name: "{app}\__pycache__"
Type: filesandordirs; Name: "{app}\harness\__pycache__"
Type: filesandordirs; Name: "{app}\harness\agents\__pycache__"
Type: filesandordirs; Name: "{app}\harness\fallback\__pycache__"
Type: filesandordirs; Name: "{app}\mcp\__pycache__"
Type: filesandordirs; Name: "{app}\providers\__pycache__"
Type: filesandordirs; Name: "{app}\security\__pycache__"
Type: filesandordirs; Name: "{app}\export\__pycache__"
Type: filesandordirs; Name: "{app}\tests\__pycache__"

[Code]
function HasPython(): Boolean;
var
  ResultCode: Integer;
begin
  Result := Exec(ExpandConstant('{cmd}'), '/C py -3 -c "import sys; sys.exit(0 if sys.version_info >= (3, 7) else 1)"', '', SW_HIDE, ewWaitUntilTerminated, ResultCode) and (ResultCode = 0);
  if not Result then
    Result := Exec(ExpandConstant('{cmd}'), '/C python -c "import sys; sys.exit(0 if sys.version_info >= (3, 7) else 1)"', '', SW_HIDE, ewWaitUntilTerminated, ResultCode) and (ResultCode = 0);
end;

function InitializeSetup(): Boolean;
begin
  if not HasPython() then
    MsgBox('Python 3.7 or newer was not detected on this computer.' + #13#10#13#10 +
           'SAnalyzer is a thin launcher over your existing Python 3 interpreter and does not bundle one. ' +
           'You can still install now. Install Python 3 from https://www.python.org/ (tick "Add python.exe to PATH") before first launch.',
           mbInformation, MB_OK);
  Result := True;
end;

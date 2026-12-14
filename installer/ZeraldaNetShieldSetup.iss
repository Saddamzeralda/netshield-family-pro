; Inno Setup 6 Script for ZERALDA - netshield-family
#define MyAppName "ZERALDA - netshield-family"
#define MyAppVersion "1.0.0"
#define MyAppPublisher "ZERALDA"
#define MyAppURL "https://github.com/Saddamzeralda/netshield-family-pro"
#define MyAppExeName "RouterGuard.vbs"

[Setup]
AppId={{8F9C3A21-7D44-4E12-9B11-ZERALDANETSHIELD}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppPublisherURL={#MyAppURL}
DefaultDirName={autopf}\{#MyAppName}
DefaultGroupName={#MyAppName}
OutputDir=..\dist
OutputBaseFilename=ZERALDA_NetShield_Family_Setup_v{#MyAppVersion}
SetupIconFile=..\favicon.ico
UninstallDisplayIcon={app}\favicon.ico
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"
Name: "installadguard"; Description: "Install and start AdGuard Home local DNS service (Recommended)"; GroupDescription: "Prerequisites:"

[Files]
Source: "..\server.py"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\launcher.pyw"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\RouterGuard.vbs"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\start_guard.bat"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\favicon.ico"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\README.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\static\*"; DestDir: "{app}\static"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: ".\setup_wizard.ps1"; DestDir: "{app}\installer"; Flags: ignoreversion

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "wscript.exe"; Parameters: """{app}\{#MyAppExeName}"""; IconFilename: "{app}\favicon.ico"
Name: "{commondesktop}\{#MyAppName}"; Filename: "wscript.exe"; Parameters: """{app}\{#MyAppExeName}"""; IconFilename: "{app}\favicon.ico"; Tasks: desktopicon

[Run]
Filename: "powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -File ""{app}\installer\setup_wizard.ps1"" -InstallDir ""{app}"" -SkipFileCopy"; Flags: runhidden waituntilterminated; Tasks: installadguard
Filename: "wscript.exe"; Parameters: """{app}\{#MyAppExeName}"""; Description: "{cm:LaunchProgram,{#StringChange(MyAppName, '&', '&&')}}"; Flags: nowait postinstall skipifsilent

[UninstallRun]
Filename: "powershell.exe"; Parameters: "-NoProfile -Command ""Stop-Service AdGuardHome -ErrorAction SilentlyContinue"""; Flags: runhidden

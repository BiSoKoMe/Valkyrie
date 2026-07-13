; Inno Setup script for Valkyrie — builds dist\ValkyrieSetup.exe
; ---------------------------------------------------------------------------
; Packages the PyInstaller onedir output (dist\Valkyrie\) into a professional
; installer: installs to Program Files, creates the writable ProgramData tree,
; Start Menu / optional Desktop shortcuts, registers the Windows service, adds a
; firewall rule, and provides a clean uninstaller + Add/Remove Programs entry.
;
; Build with:  build_installer.ps1   (runs PyInstaller then ISCC)
; Requires Inno Setup 6 (iscc.exe on PATH).

#define AppName        "Valkyrie"
#define AppVersion     "0.2.0"
#define AppPublisher   "Valkyrie Project"
#define AppURL         "https://github.com/BiSoKoMe/Valkyrie"
#define AppExe         "Valkyrie.exe"
#define ServiceExe     "ValkyrieService.exe"

[Setup]
; A STABLE AppId is what lets future versions upgrade in place — do not change it.
AppId={{7F3B2E9A-1C4D-4E6F-9A2B-5D8C1E0F7A21}
AppName={#AppName}
AppVersion={#AppVersion}
AppVerName={#AppName} {#AppVersion}
AppPublisher={#AppPublisher}
AppPublisherURL={#AppURL}
AppSupportURL={#AppURL}
AppUpdatesURL={#AppURL}
DefaultDirName={autopf}\{#AppName}
DefaultGroupName={#AppName}
DisableProgramGroupPage=yes
UninstallDisplayIcon={app}\{#AppExe}
UninstallDisplayName={#AppName}
OutputDir=dist
OutputBaseFilename=ValkyrieSetup
SetupIconFile=packaging\valkyrie.ico
WizardStyle=modern
Compression=lzma2/ultra64
SolidCompression=yes
; Program Files + service registration require elevation.
PrivilegesRequired=admin
ArchitecturesInstallIn64BitMode=x64compatible
ArchitecturesAllowed=x64compatible
; Cleanly close a running instance during upgrade/uninstall.
CloseApplications=yes
RestartApplications=no
; Prepared for Authenticode signing (see build_installer.ps1 -SignTool).
; SignTool=signtool

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "Create a &desktop shortcut"; GroupDescription: "Additional shortcuts:"
Name: "startservice"; Description: "Start Valkyrie protection now and at every startup (recommended)"; GroupDescription: "Protection:"

[Files]
; The entire PyInstaller onedir output.
Source: "dist\{#AppName}\*"; DestDir: "{app}"; Flags: recursesubdirs createallsubdirs ignoreversion
Source: "packaging\valkyrie.ico"; DestDir: "{app}"; DestName: "valkyrie.ico"; Flags: ignoreversion

[Dirs]
; App-side folders from the target layout.
Name: "{app}\drivers"
Name: "{app}\updater"
; Writable state in ProgramData (matches valkyrie/paths.py). users-modify so the
; per-user app and the LocalSystem service can share it.
Name: "{commonappdata}\{#AppName}";          Permissions: users-modify
Name: "{commonappdata}\{#AppName}\data";     Permissions: users-modify
Name: "{commonappdata}\{#AppName}\logs";     Permissions: users-modify
Name: "{commonappdata}\{#AppName}\config";   Permissions: users-modify

[Icons]
Name: "{group}\{#AppName}"; Filename: "{app}\{#AppExe}"; IconFilename: "{app}\valkyrie.ico"
Name: "{group}\Uninstall {#AppName}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#AppName}"; Filename: "{app}\{#AppExe}"; IconFilename: "{app}\valkyrie.ico"; Tasks: desktopicon

[Run]
; Register the Windows service (auto-start) and start it now.
Filename: "{app}\{#ServiceExe}"; Parameters: "--startup auto install"; Flags: runhidden waituntilterminated; StatusMsg: "Registering the Valkyrie service..."; Tasks: startservice
Filename: "{app}\{#ServiceExe}"; Parameters: "start"; Flags: runhidden waituntilterminated; StatusMsg: "Starting Valkyrie protection..."; Tasks: startservice
; Allow the service through the firewall (its DNS listener binds locally).
Filename: "{sys}\netsh.exe"; Parameters: "advfirewall firewall add rule name=""Valkyrie Service"" dir=in action=allow program=""{app}\{#ServiceExe}"" enable=yes"; Flags: runhidden
; Offer to launch the app when finished.
Filename: "{app}\{#AppExe}"; Description: "Launch {#AppName} now"; Flags: nowait postinstall skipifsilent

[UninstallRun]
; Stop + deregister the service and remove the firewall rule before files go.
Filename: "{app}\{#ServiceExe}"; Parameters: "stop"; Flags: runhidden; RunOnceId: "ValkyrieSvcStop"
Filename: "{app}\{#ServiceExe}"; Parameters: "remove"; Flags: runhidden; RunOnceId: "ValkyrieSvcRemove"
Filename: "{sys}\netsh.exe"; Parameters: "advfirewall firewall delete rule name=""Valkyrie Service"""; Flags: runhidden; RunOnceId: "ValkyrieFwDel"

[UninstallDelete]
; Remove app-created folders (but NOT ProgramData user data — left intact so an
; uninstall/reinstall or upgrade keeps the user's history and rules).
Type: filesandordirs; Name: "{app}\updater"
Type: filesandordirs; Name: "{app}\drivers"

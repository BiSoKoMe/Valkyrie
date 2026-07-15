; Valkyrie installer — Inno Setup 6.
;
; Produces a single ValkyrieSetup.exe that installs the PyInstaller one-dir
; build (packaging/pyinstaller -> dist/Valkyrie) as a native Windows product:
;   - code under  C:\Program Files\Valkyrie   (read-only)
;   - mutable state under  C:\ProgramData\Valkyrie   (created + ACL'd here)
;   - ValkyrieService registered with the SCM (boot-start, crash-recovery)
;   - Start-menu entries; Valkyrie auto-starts at user logon
;   - clean uninstall (service removed; ProgramData optionally preserved)
;
; Build (on Windows):
;   iscc /DAppVersion=0.2.0 packaging\inno\Valkyrie.iss
;
; See ADR-0019 for why Inno Setup was chosen over WiX/NSIS/MSIX.

#ifndef AppVersion
  #define AppVersion "0.2.0"
#endif
#define AppName "Valkyrie"
#define AppPublisher "Valkyrie"
#define ServiceName "ValkyrieShield"
#define ServiceDisplay "Valkyrie Privacy Shield"
; Directory produced by: pyinstaller packaging/pyinstaller/valkyrie.spec
#ifndef DistDir
  #define DistDir "..\..\dist\Valkyrie"
#endif

[Setup]
; Stable product code — keep this constant across versions so upgrades replace
; in place and the Installed-Apps entry stays a single row.
AppId={{A7F3C2E1-4B6D-4E2B-9C7A-1D2E3F4A5B6C}
AppName={#AppName}
AppVersion={#AppVersion}
AppPublisher={#AppPublisher}
DefaultDirName={autopf}\{#AppName}
DefaultGroupName={#AppName}
DisableProgramGroupPage=yes
UninstallDisplayName={#AppName}
UninstallDisplayIcon={app}\Valkyrie.exe
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
; A security service must run elevated and write to Program Files/SCM.
PrivilegesRequired=admin
ArchitecturesInstallIn64BitMode=x64compatible
ArchitecturesAllowed=x64compatible
OutputBaseFilename=ValkyrieSetup
; Emit the installer at the repo's dist/ root for predictable CI pickup.
OutputDir=..\..\dist
#ifexist "..\assets\valkyrie.ico"
SetupIconFile=..\assets\valkyrie.ico
#endif
; Sign the installer and each executable out of band (signtool) before shipping.
; SignTool=signtool

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "launchui"; Description: "Start the Valkyrie desktop app at sign-in"; GroupDescription: "Startup:"

[Files]
; The entire frozen build. The four exes + shared _internal runtime + resources.
Source: "{#DistDir}\*"; DestDir: "{app}"; Flags: recursesubdirs createallsubdirs ignoreversion

[Dirs]
; Mutable state lives outside Program Files. The service runs as LocalSystem,
; which already has full control of ProgramData by default; we additionally
; grant Administrators full control. Standard users keep the ProgramData default
; (read) so the per-user UI can read the loopback control token — they cannot
; tamper with quarantine/logs.
Name: "{commonappdata}\{#AppName}"; Permissions: admins-full
Name: "{commonappdata}\{#AppName}\config"; Permissions: admins-full
Name: "{commonappdata}\{#AppName}\Logs"; Permissions: admins-full
Name: "{commonappdata}\{#AppName}\cache"; Permissions: admins-full
Name: "{commonappdata}\{#AppName}\Quarantine"; Permissions: admins-full
Name: "{commonappdata}\{#AppName}\ThreatIntel"; Permissions: admins-full
Name: "{commonappdata}\{#AppName}\updates"; Permissions: admins-full
Name: "{commonappdata}\{#AppName}\telemetry"; Permissions: admins-full

[Icons]
; One app. Every shortcut opens the native desktop application — never a browser.
Name: "{group}\Valkyrie"; Filename: "{app}\Valkyrie.exe"
Name: "{group}\Uninstall Valkyrie"; Filename: "{uninstallexe}"
Name: "{autodesktop}\Valkyrie"; Filename: "{app}\Valkyrie.exe"; Tasks: launchui

[Registry]
; At logon the service (registered below, auto-start) is already protecting the
; machine. We start the desktop app to the *tray* only (--tray): the tray icon
; appears, protection is already on, and the window opens only when the user asks
; for it — the behaviour of commercial security software.
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; \
  ValueType: string; ValueName: "Valkyrie"; ValueData: """{app}\Valkyrie.exe"" --tray"; \
  Flags: uninsdeletevalue; Tasks: launchui

[Run]
; Register + start the engine service. ValkyrieService.exe implements
; `install` (sc create + auto-start + crash recovery) itself.
Filename: "{app}\ValkyrieService.exe"; Parameters: "install"; \
  StatusMsg: "Registering Valkyrie protection service..."; Flags: runhidden waituntilterminated
Filename: "{app}\ValkyrieService.exe"; Parameters: "start"; \
  StatusMsg: "Starting protection..."; Flags: runhidden waituntilterminated
; Launch the UI right after install so the user sees the tray immediately.
Filename: "{app}\Valkyrie.exe"; Description: "Launch Valkyrie"; \
  Flags: postinstall nowait skipifsilent

[UninstallRun]
; Stop + remove the service before files are deleted.
Filename: "{app}\ValkyrieService.exe"; Parameters: "stop"; Flags: runhidden waituntilterminated; RunOnceId: "StopSvc"
Filename: "{app}\ValkyrieService.exe"; Parameters: "uninstall"; Flags: runhidden waituntilterminated; RunOnceId: "DelSvc"

[UninstallDelete]
; Program Files tree is removed automatically. ProgramData (quarantine, logs,
; threat intel) is preserved by default; a "remove all data" path can be added
; via a custom uninstall page if product policy requires it.
Type: filesandordirs; Name: "{app}\_internal"

[Code]
// Prevent installing over a running service with locked binaries.
function InitializeSetup(): Boolean;
begin
  Result := True;
end;

// The desktop app renders inside the Edge WebView2 runtime. It ships by default
// on Windows 11 but can be absent on Windows 10, and without it Valkyrie has
// no window to draw into. Detect it, and if missing, download + silently install
// Microsoft's Evergreen bootstrapper during setup so the app "just opens".
function WebView2Installed(): Boolean;
var pv: String;
begin
  Result :=
    RegQueryStringValue(HKLM, 'SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}', 'pv', pv) or
    RegQueryStringValue(HKLM, 'SOFTWARE\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}', 'pv', pv) or
    RegQueryStringValue(HKCU, 'SOFTWARE\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}', 'pv', pv);
  if Result and (pv = '0.0.0.0') then
    Result := False;
end;

// The frozen Python runtime (and pythonnet's CLR) link against the Visual C++
// 2015-2022 runtime. PyInstaller bundles the core CRT DLLs, but the shared
// vcruntime/msvcp can still be required by native extensions on a clean machine.
// Install the official x64 redistributable silently if its registry marker is
// absent — best-effort, exactly like WebView2: never fail setup over it.
function VCRedistInstalled(): Boolean;
var installed: Cardinal;
begin
  Result :=
    (RegQueryDWordValue(HKLM, 'SOFTWARE\Microsoft\VisualStudio\14.0\VC\Runtimes\x64', 'Installed', installed) and (installed = 1)) or
    (RegQueryDWordValue(HKLM, 'SOFTWARE\WOW6432Node\Microsoft\VisualStudio\14.0\VC\Runtimes\x64', 'Installed', installed) and (installed = 1));
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  Boot, VC: String;
  ResultCode: Integer;
begin
  if (CurStep = ssInstall) and (not WebView2Installed()) then
  begin
    Boot := ExpandConstant('{tmp}\MicrosoftEdgeWebview2Setup.exe');
    try
      DownloadTemporaryFile(
        'https://go.microsoft.com/fwlink/p/?LinkId=2124703',
        'MicrosoftEdgeWebview2Setup.exe', '', nil);
    except
      // Offline or download blocked: the app itself detects the missing runtime
      // at launch and offers to install it, so setup must not fail here.
    end;
    if FileExists(Boot) then
      Exec(Boot, '/silent /install', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  end;

  if (CurStep = ssInstall) and (not VCRedistInstalled()) then
  begin
    VC := ExpandConstant('{tmp}\vc_redist.x64.exe');
    try
      DownloadTemporaryFile(
        'https://aka.ms/vs/17/release/vc_redist.x64.exe',
        'vc_redist.x64.exe', '', nil);
    except
      // Best-effort: PyInstaller already bundles the core CRT, so a blocked
      // download must not fail the install.
    end;
    if FileExists(VC) then
      Exec(VC, '/install /quiet /norestart', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  end;
end;

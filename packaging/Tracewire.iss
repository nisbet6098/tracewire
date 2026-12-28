; Inno Setup 6 script for the Tracewire installer. Run it through build.ps1 (in the project folder), which passes
; the version from tracewire\__init__.py. The result is dist\installer\Tracewire-Setup-<version>.exe.
;
; Installs to Program Files, so only administrators can change Tracewire's files. That matters because Tracewire
; runs as administrator for live capture: a copy in a folder you can write to without admin rights could be swapped
; by any program you run, and would then be started with full rights.

#ifndef MyAppVersion
  #define MyAppVersion "1.0.0"
#endif
#define MyAppName "Tracewire"
#define MyAppPublisher "NTcyber"
#define MyAppURL "https://ntcyber.com"
#define MyAppExeName "Tracewire.exe"
#define MyAppId "NTcyber.Tracewire"

[Setup]
; Never change AppId: it is how Windows knows a new version is an update of this app.
AppId={{D19D8F65-7A92-42B0-8B72-D0DDF6324397}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppVerName={#MyAppName} {#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppPublisherURL={#MyAppURL}
VersionInfoVersion={#MyAppVersion}
VersionInfoCompany={#MyAppPublisher}
VersionInfoDescription={#MyAppName} installer
DefaultDirName={autopf}\{#MyAppName}
DisableProgramGroupPage=yes
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0
OutputDir=..\dist\installer
OutputBaseFilename=Tracewire-Setup-{#MyAppVersion}
SetupIconFile=..\tracewire\assets\tracewire.ico
UninstallDisplayIcon={app}\{#MyAppExeName}
UninstallDisplayName={#MyAppName}
WizardStyle=modern
Compression=lzma2
SolidCompression=yes
; Tracewire holds this mutex while it runs, so setup and uninstall ask you to quit it from the tray first.
AppMutex=NTcyber.Tracewire.Running
CloseApplications=no
; Your data lives in %APPDATA%\Tracewire (yours, not the administrator's); only the uninstaller touches it, and only if you say so.
UsedUserAreasWarning=no

[Tasks]
Name: "autostart"; Description: "Start Tracewire in the tray when I sign in (live capture on, no prompt)"; GroupDescription: "Start-up:"
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked

[InstallDelete]
; An update replaces the old program libraries completely, so nothing stale is left behind.
Type: filesandordirs; Name: "{app}\_internal"

[Files]
Source: "..\dist\Tracewire\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "..\LICENSE"; DestDir: "{app}"; DestName: "LICENSE.txt"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; AppUserModelID: "{#MyAppId}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; AppUserModelID: "{#MyAppId}"; Tasks: desktopicon

[Run]
Filename: "{app}\{#MyAppExeName}"; Parameters: "--set-autostart on"; StatusMsg: "Setting Tracewire to start with Windows..."; Flags: runhidden waituntilterminated; Tasks: autostart
Filename: "https://npcap.com/#download"; Description: "Get Npcap from npcap.com (needed for live Traffic capture)"; Flags: shellexec postinstall skipifsilent nowait runasoriginaluser; Check: not NpcapInstalled
Filename: "{app}\{#MyAppExeName}"; Description: "{cm:LaunchProgram,{#MyAppName}}"; Flags: nowait postinstall skipifsilent

[UninstallRun]
Filename: "{sys}\schtasks.exe"; Parameters: "/Delete /TN Tracewire /F"; Flags: runhidden; RunOnceId: "RemoveStartupTask"

[Code]
function NpcapInstalled: Boolean;
begin
  Result := FileExists(ExpandConstant('{sys}\Npcap\wpcap.dll')) or FileExists(ExpandConstant('{sys}\wpcap.dll'));
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  Folder: String;
begin
  if CurUninstallStep = usPostUninstall then
  begin
    Folder := ExpandConstant('{userappdata}\Tracewire');
    if DirExists(Folder) and not UninstallSilent then
      if MsgBox('Tracewire has been removed.' + #13#10#13#10 +
                'Also delete your Tracewire data? That is your history, detections, cases, settings and saved ' +
                'abuse.ch key, in:' + #13#10 + Folder + #13#10#13#10 +
                'Choose No to keep it for a future install.', mbConfirmation, MB_YESNO or MB_DEFBUTTON2) = IDYES then
        DelTree(Folder, True, True, True);
  end;
end;

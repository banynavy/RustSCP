; RustSCP Inno Setup 6 Installer Script
; Build release binaries first: cargo build --release --workspace

#define MyAppName "RustSCP"
#define MyAppVersion "0.1.3"
#define MyAppPublisher "RustSCP Contributors"
#define MyAppURL "https://winscp.net/"
#define MyAppExeName "rscp-gui.exe"
#define MyCliExeName "rscp.exe"

[Setup]
AppId={{B4E7F2C1-9D3A-4F6E-A182-7C4E91B5D803}}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppVerName={#MyAppName} {#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppPublisherURL={#MyAppURL}
AppSupportURL={#MyAppURL}
AppUpdatesURL={#MyAppURL}
DefaultDirName={autopf}\{#MyAppName}
DefaultGroupName={#MyAppName}
AllowNoIcons=yes
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir=..\dist
OutputBaseFilename=RustSCP-{#MyAppVersion}-Setup
SetupIconFile=..\..\source\resource\Application.ico
UninstallDisplayIcon={app}\{#MyAppExeName}
UninstallDisplayName={#MyAppName}
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
ChangesEnvironment=yes

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked
Name: "addtopath"; Description: "Add RustSCP CLI ({#MyCliExeName}) to PATH"; GroupDescription: "Additional tasks:"

[Files]
Source: "..\target\release\rscp-gui.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\target\release\rscp.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\README.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\tests\docker-compose.yml"; DestDir: "{app}\tests"; Flags: ignoreversion

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"
Name: "{group}\{cm:UninstallProgram,{#MyAppName}}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Tasks: desktopicon

[Run]
Filename: "{app}\{#MyAppExeName}"; Description: "{cm:LaunchProgram,{#StringChange(MyAppName, '&', '&&')}}"; Flags: nowait postinstall skipifsilent

[Code]
function GetEnvRootKey: Integer;
begin
  if IsAdminInstallMode then
    Result := HKEY_LOCAL_MACHINE
  else
    Result := HKEY_CURRENT_USER;
end;

function GetEnvSubKey: string;
begin
  if IsAdminInstallMode then
    Result := 'SYSTEM\CurrentControlSet\Control\Session Manager\Environment'
  else
    Result := 'Environment';
end;

function NormalizePathEntry(const S: string): string;
begin
  Result := Lowercase(Trim(RemoveBackslashUnlessRoot(S)));
end;

function PathContainsDir(const PathValue, Dir: string): Boolean;
var
  Remaining, Entry, Target: string;
  SepPos: Integer;
begin
  Result := False;
  Target := NormalizePathEntry(Dir);
  Remaining := PathValue;
  while Remaining <> '' do
  begin
    SepPos := Pos(';', Remaining);
    if SepPos > 0 then
    begin
      Entry := Copy(Remaining, 1, SepPos - 1);
      Delete(Remaining, 1, SepPos);
    end
    else
    begin
      Entry := Remaining;
      Remaining := '';
    end;
    if (Entry <> '') and (NormalizePathEntry(Entry) = Target) then
    begin
      Result := True;
      Exit;
    end;
  end;
end;

procedure AddDirToPath(const Dir: string);
var
  RootKey: Integer;
  SubKey, CurrentPath, NewPath: string;
begin
  RootKey := GetEnvRootKey;
  SubKey := GetEnvSubKey;

  if not RegQueryStringValue(RootKey, SubKey, 'Path', CurrentPath) then
    CurrentPath := '';

  if PathContainsDir(CurrentPath, Dir) then
    Exit;

  if CurrentPath = '' then
    NewPath := Dir
  else if CurrentPath[Length(CurrentPath)] = ';' then
    NewPath := CurrentPath + Dir
  else
    NewPath := CurrentPath + ';' + Dir;

  RegWriteExpandStringValue(RootKey, SubKey, 'Path', NewPath);
end;

procedure RemoveDirFromPath(const Dir: string);
var
  RootKey: Integer;
  SubKey, CurrentPath, Remaining, Entry, NewPath, Target: string;
  SepPos: Integer;
begin
  RootKey := GetEnvRootKey;
  SubKey := GetEnvSubKey;

  if not RegQueryStringValue(RootKey, SubKey, 'Path', CurrentPath) then
    Exit;

  Target := NormalizePathEntry(Dir);
  Remaining := CurrentPath;
  NewPath := '';

  while Remaining <> '' do
  begin
    SepPos := Pos(';', Remaining);
    if SepPos > 0 then
    begin
      Entry := Copy(Remaining, 1, SepPos - 1);
      Delete(Remaining, 1, SepPos);
    end
    else
    begin
      Entry := Remaining;
      Remaining := '';
    end;

    if (Entry <> '') and (NormalizePathEntry(Entry) <> Target) then
    begin
      if NewPath <> '' then
        NewPath := NewPath + ';';
      NewPath := NewPath + Entry;
    end;
  end;

  if NewPath <> CurrentPath then
    RegWriteExpandStringValue(RootKey, SubKey, 'Path', NewPath);
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if (CurStep = ssPostInstall) and WizardIsTaskSelected('addtopath') then
    AddDirToPath(ExpandConstant('{app}'));
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usPostUninstall then
    RemoveDirFromPath(ExpandConstant('{app}'));
end;

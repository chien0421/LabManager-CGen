#define MyAppName "LabManager-CGen"
#define MyAppVersion "1.3.0"
#define MyAppPublisher "LabManager-CGen"
#define MyAppURL "https://github.com/chien0421/LabManager-CGen"

[Setup]
AppId={{8D4E2A91-3C7B-4F12-9A6E-1B5D8C0E7F34}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppPublisherURL={#MyAppURL}
DefaultDirName={commonpf}\LabManager-CGen
DisableDirPage=yes
DisableProgramGroupPage=yes
OutputDir=Output
OutputBaseFilename=LabManager_Setup
Compression=lzma2/ultra64
SolidCompression=yes
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
PrivilegesRequired=admin
WizardStyle=modern

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Types]
Name: "student"; Description: "May Hoc Sinh (Client Service + Agent)"
Name: "teacher"; Description: "May Giao Vien (Server Dieu Khien + Giao Dien Web)"

[Components]
Name: "student"; Description: "Cai dat cho May Hoc Sinh (chay ngam SYSTEM, tu dong ket noi)"; Types: student; Flags: exclusive
Name: "teacher"; Description: "Cai dat cho May Giao Vien (mo cong 8000/8888, quan ly toi da 64 may)"; Types: teacher; Flags: exclusive

[Tasks]
Name: "setup_hs_user"; Description: "Tu dong tao tai khoan Standard User 'HocSinh' & tu dong dang nhap"; Components: student
Name: "reset_admin_profile"; Description: "Xoa sach du lieu cu (reset profile) cua user 'admin' khi khoi dong lai"; Components: student; Flags: unchecked
Name: "teacher_autostart"; Description: "Tu dong chay LabManager Server khi khoi dong Windows"; Components: teacher

[Dirs]
Name: "{commonappdata}\LabManager-CGen"; Components: teacher
Name: "{commonappdata}\LabManager-CGen\updates"; Components: teacher
Name: "{commonappdata}\LabManager-CGen\packages"; Components: teacher

[Files]
Source: "..\build\Release\lab_service.exe"; DestDir: "{app}"; Components: student; Flags: ignoreversion
Source: "..\build\Release\lab_agent.exe"; DestDir: "{app}"; Components: student; Flags: ignoreversion
Source: "setup_student_account.ps1"; DestDir: "{app}"; Components: student; Flags: ignoreversion

Source: "..\build\Release\lab_server.exe"; DestDir: "{app}"; Components: teacher; Flags: ignoreversion
Source: "..\server\web\*"; DestDir: "{app}\web"; Components: teacher; Flags: ignoreversion recursesubdirs createallsubdirs

[Registry]
Root: HKLM; Subkey: "SOFTWARE\LabManager"; ValueType: dword; ValueName: "StationId"; ValueData: "{code:GetStationId}"; Components: student; Flags: uninsdeletekey
Root: HKLM; Subkey: "SOFTWARE\LabManager"; ValueType: string; ValueName: "ServerIp"; ValueData: "{code:GetServerIp}"; Components: student
Root: HKLM; Subkey: "SOFTWARE\LabManager"; ValueType: string; ValueName: "AuthToken"; ValueData: "{code:GetLabCode}"; Components: student
Root: HKLM; Subkey: "SOFTWARE\LabManager"; ValueType: dword; ValueName: "ServerPort"; ValueData: 8000; Components: student
Root: HKLM; Subkey: "SOFTWARE\LabManager"; ValueType: string; ValueName: "Version"; ValueData: "{#MyAppVersion}"; Components: student
Root: HKLM; Subkey: "SOFTWARE\LabManager"; ValueType: dword; ValueName: "NetLocked"; ValueData: 1; Components: student
Root: HKLM; Subkey: "SOFTWARE\LabManager"; ValueType: dword; ValueName: "WifiLockEnabled"; ValueData: 1; Components: student
Root: HKLM; Subkey: "SOFTWARE\LabManager"; ValueType: string; ValueName: "WifiSsid"; ValueData: "{code:GetWifiSsid}"; Components: student
Root: HKLM; Subkey: "SYSTEM\CurrentControlSet\Control\Session Manager\Power"; ValueType: dword; ValueName: "HiberbootEnabled"; ValueData: 0; Components: student
Root: HKLM; Subkey: "SOFTWARE\Policies\Google\Chrome"; ValueType: string; ValueName: "DnsOverHttpsMode"; ValueData: "off"; Components: student
Root: HKLM; Subkey: "SOFTWARE\Policies\Microsoft\Edge"; ValueType: string; ValueName: "DnsOverHttpsMode"; ValueData: "off"; Components: student

Root: HKLM; Subkey: "SOFTWARE\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "LabManagerServer"; ValueData: """{app}\lab_server.exe"""; Components: teacher; Tasks: teacher_autostart; Flags: uninsdeletevalue

[Icons]
Name: "{commondesktop}\LabManager Server"; Filename: "{app}\lab_server.exe"; WorkingDir: "{app}"; Components: teacher
Name: "{commondesktop}\Mo Bang Dieu Khien Lop Hoc"; Filename: "http://localhost:8000"; Components: teacher

[Run]
Filename: "powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -File ""{app}\setup_student_account.ps1"" {code:GetSetupPsArgs}"; Components: student; Tasks: setup_hs_user; Flags: runhidden waituntilterminated
Filename: "icacls.exe"; Parameters: """{app}"" /inheritance:r /grant:r Administrators:(OI)(CI)F SYSTEM:(OI)(CI)F Users:(OI)(CI)RX"; Components: student; Flags: runhidden waituntilterminated
Filename: "sc.exe"; Parameters: "stop LabManagerService"; Components: student; Flags: runhidden waituntilterminated
Filename: "sc.exe"; Parameters: "delete LabManagerService"; Components: student; Flags: runhidden waituntilterminated
Filename: "sc.exe"; Parameters: "create LabManagerService binPath= ""\""{app}\lab_service.exe\"""" start= delayed-auto depend= NlaSvc DisplayName= ""LabManager CGen Service"""; Components: student; Flags: runhidden waituntilterminated
Filename: "sc.exe"; Parameters: "failure LabManagerService reset= 86400 actions= restart/5000/restart/5000/restart/5000"; Components: student; Flags: runhidden waituntilterminated
Filename: "sc.exe"; Parameters: "failureflag LabManagerService 1"; Components: student; Flags: runhidden waituntilterminated
Filename: "sc.exe"; Parameters: "start LabManagerService"; Components: student; Flags: runhidden waituntilterminated

Filename: "icacls.exe"; Parameters: """{commonappdata}\LabManager-CGen"" /grant Users:(OI)(CI)M /T"; Components: teacher; Flags: runhidden waituntilterminated
Filename: "netsh.exe"; Parameters: "advfirewall firewall delete rule name=""LabManager HTTP"""; Components: teacher; Flags: runhidden waituntilterminated
Filename: "netsh.exe"; Parameters: "advfirewall firewall add rule name=""LabManager HTTP"" dir=in action=allow protocol=TCP localport=8000"; Components: teacher; Flags: runhidden waituntilterminated
Filename: "netsh.exe"; Parameters: "advfirewall firewall delete rule name=""LabManager Discovery"""; Components: teacher; Flags: runhidden waituntilterminated
Filename: "netsh.exe"; Parameters: "advfirewall firewall add rule name=""LabManager Discovery"" dir=in action=allow protocol=UDP localport=8888"; Components: teacher; Flags: runhidden waituntilterminated
Filename: "{app}\lab_server.exe"; Description: "Khoi chay LabManager Server ngay bay gio"; Components: teacher; Flags: nowait postinstall skipifsilent

[UninstallRun]
Filename: "sc.exe"; Parameters: "stop LabManagerService"; Components: student; RunOnceId: "StopLabService"; Flags: runhidden waituntilterminated
Filename: "sc.exe"; Parameters: "delete LabManagerService"; Components: student; RunOnceId: "DelLabService"; Flags: runhidden waituntilterminated
Filename: "netsh.exe"; Parameters: "advfirewall set allprofiles firewallpolicy blockinbound,allowoutbound"; Components: student; RunOnceId: "RestoreFwPolicy"; Flags: runhidden waituntilterminated
Filename: "netsh.exe"; Parameters: "wlan delete filter permission=denyall networktype=infrastructure"; Components: student; RunOnceId: "RestoreWifiFilter"; Flags: runhidden waituntilterminated

[Code]
var
  StudentPage: TInputQueryWizardPage;
  AdminPassPage: TInputQueryWizardPage;

function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  ResultCode: Integer;
begin
  Exec('sc.exe', 'stop LabManagerService', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Exec('taskkill.exe', '/F /IM lab_service.exe /T', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Exec('taskkill.exe', '/F /IM lab_agent.exe /T', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Exec('taskkill.exe', '/F /IM lab_server.exe /T', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Result := '';
end;

function DetectDefaultStationId(): String;
var
  CompName, Digits: String;
  I, Num: Integer;
begin
  CompName := GetComputerNameString();
  Digits := '';
  for I := Length(CompName) downto 1 do
  begin
    if (CompName[I] >= '0') and (CompName[I] <= '9') then
      Digits := CompName[I] + Digits
    else if Digits <> '' then
      Break;
  end;
  Num := StrToIntDef(Digits, 0);
  if (Num >= 1) and (Num <= 64) then
    Result := IntToStr(Num)
  else
    Result := '1';
end;

procedure InitializeWizard();
begin
  StudentPage := CreateInputQueryPage(wpSelectTasks,
    'Cau hinh May Hoc Sinh',
    'Nhap so thu tu may (1 - 64), dia chi du phong va ma phong (neu co)',
    'He thong tu dong tim may Giao vien qua mang LAN/Wi-Fi. Chi can dien dung So thu tu may:');
  StudentPage.Add('So thu tu may (1 - 64):', False);
  StudentPage.Add('IP hoac ten may Giao vien du phong:', False);
  StudentPage.Add('Ma phong / Token (de trong neu chi co 1 phong):', False);
  StudentPage.Add('SSID Wi-Fi khoa cung (de trong neu dung cap LAN):', False);
  StudentPage.Values[0] := DetectDefaultStationId();
  StudentPage.Values[1] := 's420.local';
  StudentPage.Values[2] := '';
  StudentPage.Values[3] := 'NSHM-STAFF';

  AdminPassPage := CreateInputQueryPage(StudentPage.ID,
    'Mat khau tai khoan Admin',
    'Thiet lap mat khau bao ve tai khoan admin tren may hoc sinh',
    'Mat khau nay dung de dang nhap quyen quan tri khi can cai them phan mem:');
  AdminPassPage.Add('Mat khau moi cho user admin:', False);
  AdminPassPage.Values[0] := 'Admin@Lab2026';
end;

function ShouldSkipPage(PageID: Integer): Boolean;
begin
  Result := False;
  if PageID = StudentPage.ID then
    Result := not WizardIsComponentSelected('student');
  if PageID = AdminPassPage.ID then
    Result := not (WizardIsComponentSelected('student') and WizardIsTaskSelected('setup_hs_user'));
end;

function NextButtonClick(CurPageID: Integer): Boolean;
var
  StNum: Integer;
begin
  Result := True;
  if CurPageID = StudentPage.ID then
  begin
    StNum := StrToIntDef(Trim(StudentPage.Values[0]), 0);
    if (StNum < 1) or (StNum > 64) then
    begin
      MsgBox('Vui long nhap So thu tu may hop le trong khoang tu 1 den 64!', mbError, MB_OK);
      Result := False;
    end;
  end;
end;

function GetStationId(Param: String): String;
begin
  Result := IntToStr(StrToIntDef(Trim(StudentPage.Values[0]), 1));
end;

function GetServerIp(Param: String): String;
begin
  Result := Trim(StudentPage.Values[1]);
  if Result = '' then Result := 's420.local';
end;

function GetLabCode(Param: String): String;
begin
  Result := Trim(StudentPage.Values[2]);
end;

function GetWifiSsid(Param: String): String;
begin
  Result := Trim(StudentPage.Values[3]);
end;

function GetAdminPass(Param: String): String;
begin
  Result := Trim(AdminPassPage.Values[0]);
  if Result = '' then Result := 'Admin@Lab2026';
end;

function GetSetupPsArgs(Param: String): String;
begin
  Result := '-AdminPassword "' + GetAdminPass('') + '" -WifiSsid "' + GetWifiSsid('') + '"';
  if WizardIsTaskSelected('reset_admin_profile') then
    Result := Result + ' -ResetAdminProfile';
end;

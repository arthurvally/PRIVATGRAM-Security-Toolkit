[Setup]
AppId={{D23A2483-577D-4F2A-9BDC-0B15240E786B}
AppName=PRIVATGRAM Visual Toolkit Preview
AppVersion=0.10.0-dev
VersionInfoVersion=0.10.0.0
VersionInfoDescription=PRIVATGRAM Visual Toolkit development preview
AppPublisher=PRIVATGRAM
DefaultDirName={localappdata}\Programs\PRIVATGRAM Preview
DefaultGroupName=PRIVATGRAM Preview
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir=..\packages
OutputBaseFilename=PRIVATGRAM-v0.10.0-dev-windows-x64-setup
SetupIconFile=..\build\preview-assets\privatgram.ico
UninstallDisplayIcon={app}\PRIVATGRAM.exe
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
LicenseFile=..\LICENSE
CloseApplications=no
RestartApplications=no
Uninstallable=yes

[Files]
Source: "..\dist\PRIVATGRAM\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "PREVIEW-NOTICE.txt"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\PRIVATGRAM Preview"; Filename: "{app}\PRIVATGRAM.exe"; WorkingDir: "{app}"
Name: "{group}\Uninstall PRIVATGRAM Preview"; Filename: "{uninstallexe}"

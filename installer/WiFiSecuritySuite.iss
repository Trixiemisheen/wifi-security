#ifndef AppVersion
#define AppVersion "4.3.1"
#endif

[Setup]
AppId={{D0B13596-6779-4C5A-B23D-E13911B46EF2}
AppName=WiFi Security Suite
AppVersion={#AppVersion}
AppPublisher=Trixie Misheen
SetupIconFile=..\packaging\icons\wifisec-suite.ico
DefaultDirName={localappdata}\Programs\WiFi Security Suite
DefaultGroupName=WiFi Security Suite
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
ArchitecturesInstallIn64BitMode=x64
OutputDir=..\dist\installer
OutputBaseFilename=WiFiSecuritySuite-v{#AppVersion}-Setup
UninstallDisplayIcon={app}\WiFiSecuritySuite.exe
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
CloseApplications=yes
RestartApplications=no

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"; \
    GroupDescription: "Additional shortcuts:"; Flags: unchecked

[Files]
Source: "..\dist\wifisec-suite\*"; DestDir: "{app}"; \
    Flags: ignoreversion recursesubdirs createallsubdirs
Source: "..\packaging\windows\README.txt"; DestDir: "{app}"; \
    Flags: ignoreversion

[Icons]
Name: "{group}\WiFi Security Suite"; Filename: "{app}\WiFiSecuritySuite.exe"
Name: "{autodesktop}\WiFi Security Suite"; Filename: "{app}\WiFiSecuritySuite.exe"; \
    Tasks: desktopicon

[Run]
Filename: "{app}\WiFiSecuritySuite.exe"; \
    Description: "Launch WiFi Security Suite"; \
    Flags: postinstall nowait skipifsilent

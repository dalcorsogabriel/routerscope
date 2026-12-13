; Inno Setup script: per-user install (no administrator), Start Menu shortcut, uninstaller.
; Built by packaging/build.py --installer, which passes AppVersion, SourceDir, OutputDir and
; OutputName. The installer is not code-signed.
#ifndef AppVersion
  #define AppVersion "0.0.0"
#endif
#ifndef SourceDir
  #error SourceDir is required
#endif
#ifndef OutputDir
  #define OutputDir "."
#endif
#ifndef OutputName
  #define OutputName "routerscope-setup"
#endif

[Setup]
AppId={{B3E3C1A8-6D0F-4C0B-9F1E-5A7E0D2B6C41}
AppName=routerscope
AppVersion={#AppVersion}
AppPublisher=routerscope contributors
AppPublisherURL=https://github.com/dalcorsogabriel/routerscope
DefaultDirName={autopf}\routerscope
DefaultGroupName=routerscope
PrivilegesRequired=lowest
DisableProgramGroupPage=yes
OutputDir={#OutputDir}
OutputBaseFilename={#OutputName}
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
UninstallDisplayName=routerscope
LicenseFile={#SourceDir}\LICENSE.txt
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible

[Files]
Source: "{#SourceDir}\*"; DestDir: "{app}"; Flags: recursesubdirs createallsubdirs ignoreversion

[Icons]
Name: "{autoprograms}\routerscope"; Filename: "{app}\routerscope-app.exe"; WorkingDir: "{userdocs}"

[Run]
Filename: "{app}\routerscope-app.exe"; Description: "Start routerscope"; Flags: nowait postinstall skipifsilent

; User data (the database in %LOCALAPPDATA%\routerscope) is deliberately kept on uninstall.

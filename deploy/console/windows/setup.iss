; Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
; SPDX-License-Identifier: AGPL-3.0-or-later
;
; The console's installer for Windows: one file for x64 and Arm, for the person who opens it, without an administrator.
; make-windows-app.ps1 runs it: ISCC /DVersion=v0.16.0 /DNumber=0.16.0 /DFrom=DIR /O"OUT" setup.iss

[Setup]
AppId=com.vaultgenome.console
AppName=Vault Genome
AppVersion={#Version}
AppPublisher=Vault Genome
AppPublisherURL=https://github.com/vault-genome/vaultgenome-core
VersionInfoVersion={#Number}
OutputBaseFilename=Vault-Genome-{#Version}-setup
SetupIconFile={#From}\icon.ico
UninstallDisplayIcon={app}\Vault Genome.exe
WizardStyle=modern
PrivilegesRequired=lowest
DefaultDirName={autopf}\Vault Genome
DisableDirPage=yes
DisableProgramGroupPage=yes
DisableReadyPage=yes
ArchitecturesAllowed=x64compatible or arm64
ArchitecturesInstallIn64BitMode=x64compatible or arm64
MinVersion=10.0.17763
ChangesAssociations=yes
CloseApplications=yes
Compression=lzma2/max
SolidCompression=yes

[Files]
Source: "{#From}\arm64\*"; DestDir: "{app}"; Check: IsArm64; Flags: ignoreversion
Source: "{#From}\amd64\*"; DestDir: "{app}"; Check: not IsArm64; Flags: ignoreversion solidbreak
Source: "{#From}\LICENSE"; DestDir: "{app}\licenses"; DestName: "Vault Genome.txt"
Source: "{#From}\NOTICE"; DestDir: "{app}\licenses"; DestName: "Vault Genome notice.txt"
Source: "{#From}\webview2\LICENSE.txt"; DestDir: "{app}\licenses"; DestName: "WebView2 loader.txt"

[Icons]
Name: "{autoprograms}\Vault Genome"; Filename: "{app}\Vault Genome.exe"; AppUserModelID: "com.vaultgenome.console"

[Registry]
Root: HKA; Subkey: "Software\Classes\.vgpass"; ValueType: string; ValueData: "VaultGenome.Pass"; Flags: uninsdeletekeyifempty uninsdeletevalue
Root: HKA; Subkey: "Software\Classes\VaultGenome.Pass"; ValueType: string; ValueData: "Vault Genome pass"; Flags: uninsdeletekey
Root: HKA; Subkey: "Software\Classes\VaultGenome.Pass\DefaultIcon"; ValueType: string; ValueData: "{app}\Vault Genome.exe,0"
Root: HKA; Subkey: "Software\Classes\VaultGenome.Pass\shell\open\command"; ValueType: string; ValueData: """{app}\Vault Genome.exe"" ""%1"""
; Where its window was.
Root: HKCU; Subkey: "Software\VaultGenome"; Flags: dontcreatekey uninsdeletekey

[Run]
Filename: "{app}\Vault Genome.exe"; Description: "Open Vault Genome"; Flags: nowait postinstall skipifsilent

; What stays when it is taken off is the person's: their key and their servers, in %AppData%\VaultGenome.
[UninstallDelete]
Type: filesandordirs; Name: "{localappdata}\VaultGenome\WebView2"

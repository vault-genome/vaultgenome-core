# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Makes the console's installer for Windows, Vault-Genome-VERSION-setup.exe: the window (deploy/console/windows) with
# the vgconsole program beside it, for x64 and Arm in one. Runs on Windows with Visual Studio's C++ tools for both, Go
# and Inno Setup 6.
#
# The programs are taken as they were built (make bin/vgconsole-windows-amd64.exe bin/vgconsole-windows-arm64.exe).
# WebView2's SDK is Microsoft's own package, held to the hash below; the window has its loader inside, and needs no DLL.
#
# CHECKED=1 makes an installer to be tried, and given to nobody: the window for x64 has the compiler's checker of memory
# in it, whose DLL lies beside it, and ends where it reads or writes what is not its own.
#
# Usage: make-windows-app.ps1 VERSION PROGRAMS-DIR OUTPUT-DIR
param([Parameter(Mandatory)] [string] $Version, [Parameter(Mandatory)] [string] $Programs, [Parameter(Mandatory)] [string] $Out)
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true

$sdk = '1.0.4443.33'
$sdkHash = '88D0CE91B8921CD79F29564649972CEA032EC8220077CEF84CBFCE2239105740' +
  '61E345590DED3C78117F0CD0350C05A7BE742AA55C876E3D8B19D3F834AA7039'

$here = $PSScriptRoot
$Programs = (Resolve-Path $Programs).Path
$Out = (New-Item -ItemType Directory -Force $Out).FullName
$work = (New-Item -ItemType Directory (Join-Path ([IO.Path]::GetTempPath()) ([IO.Path]::GetRandomFileName()))).FullName
try {
  $package = Join-Path $work 'webview2.zip'
  Invoke-WebRequest "https://api.nuget.org/v3-flatcontainer/microsoft.web.webview2/$sdk/microsoft.web.webview2.$sdk.nupkg" -OutFile $package
  if ((Get-FileHash $package -Algorithm SHA512).Hash -ne $sdkHash) { throw "WebView2's package $sdk is not the one this script was written for" }
  Expand-Archive $package (Join-Path $work 'webview2')

  Push-Location (Join-Path $here '..\..')
  go run ./deploy/console/icon (Join-Path $work 'icon')
  Pop-Location
  Copy-Item (Join-Path $work 'icon\icon.ico'), (Join-Path $here 'windows\app.rc'), (Join-Path $here 'windows\app.manifest') $work
  Copy-Item (Join-Path $here '..\..\LICENSE'), (Join-Path $here '..\..\NOTICE') $work

  # Numbers alone are what Windows takes for a version: v0.16.0-rc1 is 0.16.0.
  $number = ($Version -replace '^v', '') -replace '-.*$', ''
  $vs = & "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe" -latest -products * -property installationPath
  foreach ($cpu in @{ go = 'amd64'; vc = 'x64'; sdk = 'x64' }, @{ go = 'arm64'; vc = 'x64_arm64'; sdk = 'arm64' }) {
    $to = New-Item -ItemType Directory (Join-Path $work $cpu.go)
    $made, $guards, $linked, $beside = '/O1', '/guard:cf /sdl', '/guard:cf /Brepro', ''
    if ($env:CHECKED -and $cpu.go -eq 'amd64') {
      $made, $guards, $linked = '/Od /Zi', '/fsanitize=address', '/INCREMENTAL:NO'
      $beside = 'for %%i in (clang_rt.asan_dynamic-x86_64.dll) do copy /y "%%~$PATH:i" amd64 >nul || exit /b 1'
    }
    $build = @"
@echo off
call "$vs\VC\Auxiliary\Build\vcvarsall.bat" $($cpu.vc) >nul || exit /b 1
cd /d "$work" || exit /b 1
rc /nologo /DNUMBER=$($number -replace '\.', ','),0 /DVERSION=\"$Version\" /fo app.res app.rc || exit /b 1
cl /nologo /std:c++20 /utf-8 $made /MT /W4 /WX /external:anglebrackets /external:W0 /EHsc $guards /DUNICODE /D_UNICODE /DNOMINMAX /Iwebview2\build\native\include /Fowindow.obj /Fe"$($cpu.go)\Vault Genome.exe" "$here\windows\main.cpp" ^
  /link /nologo /SUBSYSTEM:WINDOWS /MANIFEST:NO $linked app.res webview2\build\native\$($cpu.sdk)\WebView2LoaderStatic.lib advapi32.lib dwmapi.lib gdi32.lib ole32.lib runtimeobject.lib shell32.lib shlwapi.lib user32.lib version.lib || exit /b 1
$beside
"@
    Set-Content (Join-Path $work 'build.cmd') $build -Encoding ascii
    cmd /c (Join-Path $work 'build.cmd')
    Copy-Item (Join-Path $Programs "vgconsole-windows-$($cpu.go).exe") (Join-Path $to 'vgconsole.exe')
  }
  & "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe" /Q "/DVersion=$Version" "/DNumber=$number" "/DFrom=$work" "/O$Out" (Join-Path $here 'windows\setup.iss')
  Join-Path $Out "Vault-Genome-$Version-setup.exe"
} finally {
  Remove-Item -Recurse -Force $work
}

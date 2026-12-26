#!/bin/bash
# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Makes the console's application for macOS, "Vault Genome.app", and the disk
# image people get it in, Vault-Genome-VERSION.dmg: the window
# (deploy/console/macos) with the vgconsole program beside it, for Apple
# silicon and Intel in one. Runs on a Mac with Xcode's command line tools.
#
# The program is taken as it was built (make bin/vgconsole-darwin-arm64
# bin/vgconsole-darwin-amd64). The application is signed for this machine
# only: on another Mac, Gatekeeper asks until it is signed with a Developer ID
# and notarized.
#
# Usage: make-macos-app.sh VERSION PROGRAMS-DIR OUTPUT-DIR
set -euo pipefail
usage="usage: make-macos-app.sh VERSION PROGRAMS-DIR OUTPUT-DIR"
version="${1:?$usage}" programs="${2:?$usage}" out="${3:?$usage}"
here="$(cd "$(dirname "$0")" && pwd)"
oldest=13.0 # the first macOS whose WebKit has all the page uses

app="$out/Vault Genome.app"
rm -rf "$app"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

for cpu in arm64 x86_64; do
  xcrun swiftc -O -swift-version 6 -warnings-as-errors -target "$cpu-apple-macos$oldest" "$here/macos/main.swift" -o "$work/window-$cpu"
done
lipo -create "$work/window-arm64" "$work/window-x86_64" -output "$app/Contents/MacOS/Vault Genome"
lipo -create "$programs/vgconsole-darwin-arm64" "$programs/vgconsole-darwin-amd64" -output "$app/Contents/MacOS/vgconsole"
(cd "$here/../.." && go run ./deploy/console/icon "$work/icon")
cp "$work/icon/icon.icns" "$here/../../LICENSE" "$here/../../NOTICE" "$app/Contents/Resources/"

# Numbers alone are what macOS takes for a version: v0.16.0-rc1 is 0.16.0.
number="${version#v}"
number="${number%%-*}"
cat > "$app/Contents/Info.plist" <<EOP
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleName</key><string>Vault Genome</string>
  <key>CFBundleDisplayName</key><string>Vault Genome</string>
  <key>CFBundleIdentifier</key><string>com.vaultgenome.console</string>
  <key>CFBundleExecutable</key><string>Vault Genome</string>
  <key>CFBundleIconFile</key><string>icon</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleInfoDictionaryVersion</key><string>6.0</string>
  <key>CFBundleDevelopmentRegion</key><string>en</string>
  <key>CFBundleShortVersionString</key><string>$number</string>
  <key>CFBundleVersion</key><string>$number</string>
  <key>LSMinimumSystemVersion</key><string>$oldest</string>
  <key>LSApplicationCategoryType</key><string>public.app-category.utilities</string>
  <key>NSHighResolutionCapable</key><true/>
  <key>NSHumanReadableCopyright</key><string>© 2026 Serhii Nikolaichuk, Rodion Sorokin. AGPL-3.0-or-later.</string>
  <key>NSAppTransportSecurity</key>
  <dict><key>NSAllowsLocalNetworking</key><true/></dict>
  <key>CFBundleDocumentTypes</key>
  <array><dict>
    <key>CFBundleTypeName</key><string>Vault Genome pass</string>
    <key>CFBundleTypeRole</key><string>Viewer</string>
    <key>LSHandlerRank</key><string>Owner</string>
    <key>LSItemContentTypes</key><array><string>com.vaultgenome.pass</string></array>
  </dict></array>
  <key>UTExportedTypeDeclarations</key>
  <array><dict>
    <key>UTTypeIdentifier</key><string>com.vaultgenome.pass</string>
    <key>UTTypeDescription</key><string>Vault Genome pass</string>
    <key>UTTypeConformsTo</key><array><string>public.json</string></array>
    <key>UTTypeTagSpecification</key>
    <dict><key>public.filename-extension</key><array><string>vgpass</string></array></dict>
  </dict></array>
</dict>
</plist>
EOP
plutil -lint -s "$app/Contents/Info.plist"

# What is inside is signed before what holds it.
codesign --force --options runtime --sign - "$app/Contents/MacOS/vgconsole"
codesign --force --options runtime --sign - "$app"
codesign --verify --deep --strict "$app"

# The image holds the application beside the folder a person drags it into.
image="$out/Vault-Genome-$version.dmg"
mkdir "$work/image"
ditto "$app" "$work/image/Vault Genome.app"
ln -s /Applications "$work/image/Applications"
rm -f "$image"
# For a moment the image is a volume of this Mac, and the system may be looking
# through it just when it is to be put away: "Resource busy". It is made anew.
for left in 4 3 2 1 0; do
  hdiutil create -volname "Vault Genome" -srcfolder "$work/image" -format ULMO "$image" > "$work/said" 2>&1 && break
  cat "$work/said" >&2
  [ "$left" -gt 0 ] || exit 1
  sleep 5
done
echo "$image"

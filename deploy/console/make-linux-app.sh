#!/bin/bash
# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Makes the console's package for Debian and Ubuntu, vault-genome_VERSION_ARCH.deb
# (VERSION without its v): the window (deploy/console/linux) with the vgconsole
# program beside it, its entry in the menu, and .vgpass as a file that it opens.
# Runs on Linux, for the architecture it runs on, with cc, pkg-config, dpkg-dev,
# Go and libwebkit2gtk-4.1-dev.
#
# The program is taken as it was built (make bin/vgconsole-linux-ARCH). Two
# runs on one system with the same compiler give the same package.
#
# CHECKED=1 makes a package to be tried, and given to nobody: the window has the
# compiler's checkers of memory and of undefined behaviour in it, and ends where
# it does what C does not allow.
#
# Usage: make-linux-app.sh VERSION PROGRAMS-DIR OUTPUT-DIR
set -euo pipefail
usage="usage: make-linux-app.sh VERSION PROGRAMS-DIR OUTPUT-DIR"
version="${1:?$usage}" programs="${2:?$usage}" out="${3:?$usage}"
here="$(cd "$(dirname "$0")" && pwd)"
arch="$(dpkg --print-architecture)"
id=com.vaultgenome.console
SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(git -C "$here" log -1 --format=%ct)}"
export SOURCE_DATE_EPOCH

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
root="$work/root" share="$work/root/usr/share"

# v0.16.0-rc1 comes before v0.16.0: Debian writes that 0.16.0~rc1.
number="${version#v}" before="~"
number="${number/-/$before}"

read -ra flags < <(pkg-config --cflags --libs gtk+-3.0 webkit2gtk-4.1)
mkdir -p "$root/usr/lib/vault-genome" "$root/usr/bin"
made=(-O2 -D_FORTIFY_SOURCE=2 -fstack-protector-strong -fPIE -pie "-Wl,-z,relro,-z,now")
[ -z "${CHECKED:-}" ] || made=(-O1 -g -fno-omit-frame-pointer "-fsanitize=address,undefined" -fsanitize-undefined-trap-on-error)
cc -std=c17 -Wall -Wextra -Werror "${made[@]}" \
  -ffile-prefix-map="$here=." "$here/linux/main.c" -o "$root/usr/lib/vault-genome/vault-genome" "${flags[@]}"
[ -n "${CHECKED:-}" ] || strip "$root/usr/lib/vault-genome/vault-genome"
install -m 755 "$programs/vgconsole-linux-$arch" "$root/usr/lib/vault-genome/vgconsole"
ln -s ../lib/vault-genome/vault-genome ../lib/vault-genome/vgconsole "$root/usr/bin/"

install -Dm 644 "$here/linux/$id.desktop" -t "$share/applications"
install -Dm 644 "$here/linux/$id.xml" -t "$share/mime/packages"
(cd "$here/../.." && go run ./deploy/console/icon "$work/icon")
for picture in "$work"/icon/icon-*.png; do
  n="${picture##*-}"
  n="${n%.png}"
  install -Dm 644 "$picture" "$share/icons/hicolor/${n}x$n/apps/$id.png"
done
mkdir -p "$share/doc/vault-genome"
cat "$here/../../NOTICE" "$here/../../LICENSE" > "$share/doc/vault-genome/copyright"

# What the window needs of the system is what it was linked with; and a file is
# opened by the list of whose it is, which desktop-file-utils keeps.
mkdir "$root/DEBIAN" "$work/debian"
echo "Source: vault-genome" > "$work/debian/control"
needs="$(cd "$work" && dpkg-shlibdeps -O "$root/usr/lib/vault-genome/vault-genome" | sed 's/^shlibs:Depends=//')"
cat > "$root/DEBIAN/control" <<EOC
Package: vault-genome
Version: $number
Architecture: $arch
Maintainer: Vault Genome <https://github.com/vault-genome/vaultgenome-core>
Homepage: https://github.com/vault-genome/vaultgenome-core
Section: admin
Priority: optional
Depends: $needs
Recommends: desktop-file-utils
Description: Console of a Vault Genome fleet
 Shows the fleet as its custodians prove it on this computer, and stops
 everything with one button.
EOC
mkdir -p "$out"
package="$out/vault-genome_${version#v}_$arch.deb"
dpkg-deb --root-owner-group -Zxz --build "$root" "$package" >/dev/null
echo "$package"

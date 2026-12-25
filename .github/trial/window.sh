# shellcheck shell=bash disable=SC2034
# What the scripts of the branch trial/console-applications share: where the window's source is, how it is made and
# installed, and how what a test left behind is ended. They stand in the repository's own directory.
case "$RUNNER_OS" in
  Linux) source=deploy/console/linux/main.c; export VG_APP=/usr/bin/vault-genome ;;
  macOS) source=deploy/console/macos/main.swift; export VG_APP="/Applications/Vault Genome.app" ;;
  Windows) source=deploy/console/windows/main.cpp; export VG_APP="$LOCALAPPDATA\\Programs\\Vault Genome\\Vault Genome.exe" ;;
esac

# shellcheck disable=SC2016 # the names in the last one are PowerShell's
makes() {
  if [ "$RUNNER_OS-$RUNNER_ARCH" = Windows-ARM64 ]; then # the package is made elsewhere, and is there
    pwsh -NoProfile -Command 'exit (Start-Process (Get-Item "dist\*-setup.exe").FullName "/VERYSILENT", "/SUPPRESSMSGBOXES" -Wait -PassThru).ExitCode'
    return
  fi
  rm -rf dist
  case "$RUNNER_OS" in
    Linux) deploy/console/make-linux-app.sh "$VERSION" bin dist && sudo apt-get install -qy --reinstall ./dist/vault-genome_*.deb ;;
    macOS) deploy/console/make-macos-app.sh "$VERSION" bin dist && rm -rf "$VG_APP" && ditto "dist/Vault Genome.app" "$VG_APP" ;;
    Windows) pwsh -NoProfile -Command '
      $ErrorActionPreference = "Stop"
      deploy/console/make-windows-app.ps1 $env:VERSION bin dist
      $ran = Start-Process "dist\Vault-Genome-$env:VERSION-setup.exe" "/VERYSILENT", "/SUPPRESSMSGBOXES" -Wait -PassThru
      exit $ran.ExitCode' ;;
  esac
}

# What a test that failed left behind.
ends() {
  case "$RUNNER_OS" in
    Windows) taskkill //F //IM "Vault Genome.exe" //IM vgconsole.exe //IM msedgewebview2.exe ;;
    *) pkill -KILL -x 'vault-genome|Vault Genome|vgconsole' ;;
  esac > /dev/null 2>&1
  sleep 2
}

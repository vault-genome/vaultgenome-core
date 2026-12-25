#!/bin/bash
# Breaks the window in one way after another, and has the window's own tests catch each (deploy/console/window_test.go,
# window_page_test.go). Without a break they pass first. Of the branch trial/console-applications alone: it is not merged.
#
#   breaks.sh PART OF    each OF-th break, beginning with the PART-th
cd "$(dirname "$0")/../.." || exit 2
part=$1 of=$2 n=0 tried=0 bad=0
case "$RUNNER_OS" in
  Linux) source=deploy/console/linux/main.c; export VG_APP=/usr/bin/vault-genome ;;
  macOS) source=deploy/console/macos/main.swift; export VG_APP="/Applications/Vault Genome.app" ;;
  Windows) source=deploy/console/windows/main.cpp; export VG_APP="$LOCALAPPDATA\\Programs\\Vault Genome\\Vault Genome.exe" ;;
esac

# shellcheck disable=SC2016 # the names in the last one are PowerShell's
makes() {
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

# watched [TEST]: the application passes that test, or all of them.
watched() {
  local with=(env)
  [ "$RUNNER_OS" != Linux ] || with=(xvfb-run -a dbus-run-session --)
  "${with[@]}" go test -count=1 -timeout 8m -tags window -run "${1:+^$1\$}" ./deploy/console
}

# What a test that failed left behind.
ends() {
  case "$RUNNER_OS" in
    Windows) taskkill //F //IM "Vault Genome.exe" //IM vgconsole.exe //IM msedgewebview2.exe ;;
    *) pkill -KILL -x 'vault-genome|Vault Genome|vgconsole' ;;
  esac > /dev/null 2>&1
  sleep 2
}

# try NAME OLD NEW: the source with NEW in the place of OLD, which is there once. The test is TEST, or TestWindow. TRIES
# is for a break that shows only when two things meet.
try() {
  n=$((n + 1))
  [ $((n % of)) = $((part % of)) ] || return 0
  tried=$((tried + 1))
  cp "$source" "$RUNNER_TEMP/window.source"
  OLD="$2" NEW="$3" perl -0pi -e '
    my $times = () = /\Q$ENV{OLD}\E/g;
    die "$times times: $ENV{OLD}\n" if $times != 1;
    s/\Q$ENV{OLD}\E/$ENV{NEW}/' "$source" || exit 2
  if ! makes > "$RUNNER_TEMP/makes.log" 2>&1; then
    tail -20 "$RUNNER_TEMP/makes.log"
    echo "NOT BUILT: $1"
    bad=$((bad + 1))
  else
    local i caught=""
    for i in $(seq "${TRIES:-1}"); do
      if ! watched "${TEST:-TestWindow}" > "$RUNNER_TEMP/watched.log" 2>&1; then caught=yes; fi
      ends
      [ -z "$caught" ] || break
    done
    if [ -n "$caught" ]; then
      echo "caught: $1 (try $i): $(grep -E 'Messages:|Error Trace:|panic:' "$RUNNER_TEMP/watched.log" | sed -E 's/.*(window_[a-z_]*test\.go:[0-9]+|Messages:|panic:)/\1/' | tr -s ' \t' ' ' | tr '\n' ' ')"
    else
      echo "NOT CAUGHT: $1"
      bad=$((bad + 1))
    fi
  fi
  cp "$RUNNER_TEMP/window.source" "$source"
}

makes > "$RUNNER_TEMP/makes.log" 2>&1 || { tail -40 "$RUNNER_TEMP/makes.log"; exit 2; }
watched || { echo "the window without a break does not pass"; exit 2; }
ends

case "$RUNNER_OS" in
  Linux)
    try "a page that could not be loaded is left" "    console.failed = TRUE;
    again(NULL);
    return TRUE;" "    return TRUE;"
    try "a page whose process died is left" "    console.failed = TRUE;
    again(NULL);
}" "}"
    try "a page that says it is closed is left" 'return console.failed || (title && g_str_has_prefix(title, "Closed"));' "(void)title;
    return console.failed;"
    try "a program is run again at once" "else if (since < 10000)" "else if (since < 0)"
    try "a program that died within the pause is left" "g_timeout_add(10000 - since, again, NULL);" "return G_SOURCE_REMOVE;"
    try "a pass is given whether its page is there or not" "if (!console.page || !console.ready || lost() || console.giving ||" "if (console.giving ||"
    try "a pass opened while the window stands is not given" "    activate(app);
    give();" "    activate(app);"
    try "a second start has a window of its own" "G_APPLICATION_HANDLES_OPEN);" "G_APPLICATION_HANDLES_OPEN | G_APPLICATION_NON_UNIQUE);"
    TEST=TestWindowSaves try "a file is not put where the person said" "webkit_download_set_destination(file, to);" "(void)to;"
    TEST=TestWindowSaves try "the dialog does not have the file's name" "gtk_file_chooser_set_current_name(GTK_FILE_CHOOSER(dialog), named);" "(void)named;"
    TEST=TestWindowShowsNothingElse try "another address is shown" "console.origin && g_str_has_prefix(to, console.origin))" "console.origin)"
    TEST=TestWindowShowsNothingElse try "a page that was to give way is taken for lost" "why->domain == WEBKIT_POLICY_ERROR || " ""
    ;;
  macOS)
    try "a page that could not be loaded is left" "        failed = true
        again()
    }

    func webView(_ webView: WKWebView, didFailProvisionalNavigation" "    }

    func webView(_ webView: WKWebView, didFailProvisionalNavigation"
    try "a page whose process died is left" "    func webViewWebContentProcessDidTerminate(_ webView: WKWebView) {
        failed = true
        again()" "    func webViewWebContentProcessDidTerminate(_ webView: WKWebView) {"
    try "a page that says it is closed is left" 'failed || web.title?.hasPrefix("Closed") == true' "failed"
    try "a program is run again at once" "if left <= .zero { return start() }" "if left <= .seconds(10) { return start() }"
    try "a program that died within the pause is left" "            try? await Task.sleep(for: left)
            again()" "            try? await Task.sleep(for: left)"
    try "a pass is given whether its page is there or not" "guard page != nil, !web.isLoading, !lost, !giving, !passes.isEmpty else" "guard !giving, !passes.isEmpty else"
    try "a pass opened while the window stands is not given" "        passes += urls.filter(\\.isFileURL)
        give()" "        passes += urls.filter(\\.isFileURL)"
    TEST=TestWindowSaves try "a file is not put where the person said" "            completionHandler(url)" "            completionHandler(url.path.isEmpty ? url : nil)"
    TEST=TestWindowSaves try "the dialog does not have the file's name" "panel.nameFieldStringValue = suggestedFilename" "panel.nameFieldStringValue = suggestedFilename.isEmpty ? \"\" : \"file\""
    TEST=TestWindowShowsNothingElse try "another address is shown" 'to?.scheme == "http" && to?.host() == page?.host() && to?.port == page?.port ?' 'to?.scheme == "http" ?'
    TEST=TestWindowShowsNothingElse try "a page that was to give way is taken for lost" "guard let why = why as? URLError, why.code != .cancelled else" "guard !why.localizedDescription.isEmpty else"
    ;;
  Windows)
    try "a page that could not be loaded is left" "else if (why != COREWEBVIEW2_WEB_ERROR_STATUS_OPERATION_CANCELED) failed_ = true;" ""
    try "a page whose process died is left" "        failed_ = true;
        giving_ = false;
        again();" "        giving_ = false;"
    try "an engine that died is not made anew" "        giving_ = false;
        soon();" "        giving_ = false;"
    try "a page that says it is closed is left" "return failed_ || closed;" "(void)closed;
    return failed_;"
    try "a program is run again at once" "if (since < kPause) SetTimer(" "if (since < 1) SetTimer("
    try "a program that died within the pause is left" "SetTimer(window_, kAgain, static_cast<UINT>(kPause - since), nullptr);" "return;"
    try "a pass is given whether its page is there or not" "if (page_.empty() || !ready_ || giving_ || passes_.empty() || lost()) return;" "if (!web_ || giving_ || passes_.empty()) return;"
    try "a pass opened while the window stands is not given" "        give();
        return TRUE;" "        return TRUE;"
    try "a pass is looked for in the folder of the first start" "given.passes.push_back(whole(all[i]));" "given.passes.push_back(whole(all[i]).empty() ? L\"\" : all[i]);"
    TRIES=4 try "of two opened at once neither waits" "WaitForSingleObject(making, 10'000);" "WaitForSingleObject(making, 0);"
    TEST=TestWindowSaves try "a file is not put where the person said" "if (there) saving_->put_ResultFilePath(path);" "if (there) saving_->put_Cancel(TRUE);"
    TEST=TestWindowSaves try "the dialog does not have the file's name" "dialog->SetFileName(PathFindFileNameW(named))" "dialog->SetFileName(L\"\")"
    TEST=TestWindowShowsNothingElse try "another address is shown" "if (origin_.empty() || std::wstring_view(uri).substr(0, origin_.size()) != origin_) to->put_Cancel(TRUE);" "if (origin_.empty()) to->put_Cancel(TRUE);"
    TEST=TestWindowShowsNothingElse try "a page that was to give way is taken for lost" "else if (why != COREWEBVIEW2_WEB_ERROR_STATUS_OPERATION_CANCELED) failed_ = true;" "else failed_ = true;"
    TEST=TestWindowShowsNothingElse try "another address has a window beside it" "      return to->put_Handled(TRUE);" "      (void)to;
      return S_OK;"
    ;;
esac
echo "$((tried - bad)) of $tried breaks caught (of $n in all; part $part of $of)"
[ "$tried" -gt 0 ] && [ "$bad" = 0 ]

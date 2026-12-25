#!/bin/bash
# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
# Breaks the window in one way after another, and has the window's own tests catch each (deploy/console/window_test.go,
# window_page_test.go). Without a break they pass first. Of the branch trial/console-applications alone: it is not merged.
#
#   breaks.sh PART OF    each OF-th break, beginning with the PART-th
cd "$(dirname "$0")/../.." || exit 2
part=$1 of=$2 n=0 tried=0 bad=0 source=""
# shellcheck source=/dev/null
. .github/trial/window.sh

# watched [TEST]: the application passes that test, or all of them.
watched() {
  local with=(env) looks="" how
  [ "$RUNNER_OS" != Linux ] || with=(xvfb-run -a dbus-run-session --)
  # What a save panel of the Mac's shows is seen in pictures alone.
  if [ "$RUNNER_OS $1" = "macOS TestWindowSaves" ]; then
    mkdir -p look
    while :; do screencapture -x -t jpg "look/$n-$(date +%H%M%S).jpg"; sleep 3; done &
    looks=$!
  fi
  "${with[@]}" go test -count=1 -timeout 8m -tags window -run "${1:+^$1\$}" ./deploy/console
  how=$?
  [ -z "$looks" ] || kill "$looks"
  return "$how"
}

# try NAME OLD NEW: the source with NEW in the place of OLD, which is there once. The test is TEST, or TestWindow. TRIES
# is for a break that shows only when two things meet. A test of saving that fails for want of the system's dialog has
# caught nothing: it is to say that the file is not there, or that the dialog, which is, does not have its name.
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
    local i caught="" says=. how
    [ "${TEST:-}" != TestWindowSaves ] || says="the file is where the person said|the dialog has the file's name"
    for i in $(seq "${TRIES:-1}"); do
      if ! watched "${TEST:-TestWindow}" > "$RUNNER_TEMP/watched.log" 2>&1 &&
        grep -qE "$says" "$RUNNER_TEMP/watched.log"; then caught=yes; fi
      ends
      [ -z "$caught" ] || break
    done
    how="$(grep -E 'Messages:|Error Trace:|panic:' "$RUNNER_TEMP/watched.log" | sed -E 's/.*(window_[a-z_]*test\.go:[0-9]+|Messages:|panic:)/\1/' | tr -s ' \t' ' ' | tr '\n' ' ')"
    if [ -n "$caught" ]; then
      echo "caught: $1 (try $i): $how"
    else
      echo "NOT CAUGHT: $1: $how"
      bad=$((bad + 1))
    fi
  fi
  cp "$RUNNER_TEMP/window.source" "$source"
}

# A Mac that shows the kinds of files ("Show all filename extensions" in the Finder's settings). Where that is off, as it
# is at first, a save panel shows none, and keeps a file's kind itself.
if [ "$RUNNER_OS" = macOS ]; then
  echo "the kinds of files are shown: $(defaults read -g AppleShowAllExtensions 2>&1 | tail -1)"
  defaults write -g AppleShowAllExtensions -bool true
fi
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
    TEST=TestWindowShowsNothingElse try "a load that gives way to another is taken for failed" "g_error_matches(why, WEBKIT_NETWORK_ERROR, WEBKIT_NETWORK_ERROR_CANCELLED)" "!why"
    TEST=TestWindowShowsNothingElse try "a load that is sent elsewhere is taken for failed" "g_error_matches(why, WEBKIT_POLICY_ERROR, WEBKIT_POLICY_ERROR_FRAME_LOAD_INTERRUPTED_BY_POLICY_CHANGE)" "!why"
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
    TEST=TestWindowSaves try "a file loses its kind with the name a person gives it" ".map { [\$0] } ?? []" ".map { _ in [] } ?? []"
    TEST=TestWindowShowsNothingElse try "another address is shown" 'to?.scheme == "http" && to?.host() == page?.host() && to?.port == page?.port ?' 'to?.scheme == "http" ?'
    TEST=TestWindowShowsNothingElse try "a load that gives way to another is taken for failed" "guard let why = why as? URLError, why.code != .cancelled else" "guard why is URLError else"
    TEST=TestWindowShowsNothingElse try "a load that is sent elsewhere is taken for failed" "guard let why = why as? URLError, why.code != .cancelled else" "guard (why as NSError).code != NSURLErrorCancelled else"
    ;;
  Windows)
    try "a page that could not be loaded is left" "(there ? ready_ : failed_) = true;" "if (there) ready_ = true;"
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
    TEST=TestWindowSaves try "the dialog does not have the file's name" "dialog->SetFileName(name.c_str())" "dialog->SetFileName(L\"\")"
    TEST=TestWindowSaves try "a file loses its kind with the name a person gives it" "SUCCEEDED(dialog->SetDefaultExtension(kind.empty() ? L\"\" : kind.c_str() + 1)) &&" ""
    TEST=TestWindowShowsNothingElse try "another address is asked, and shown" "asked->put_Response(nothing.Get());" "(void)nothing;"
    TEST=TestWindowShowsNothingElse try "an address that nobody has is shown" "      if (!ours(uri) && !elsewhere(uri)) to->put_Cancel(TRUE);  // nobody is asked for it" ""
    TEST=TestWindowShowsNothingElse try "a load that gives way to another is taken for failed" "if (which != going_) return S_OK;" "(void)which;"
    TEST=TestWindowShowsNothingElse try "a load that is sent elsewhere is taken for failed" "        going_ = 0;" ""
    TEST=TestWindowShowsNothingElse try "another address has a window beside it" "      return to->put_Handled(TRUE);" "      (void)to;
      return S_OK;"
    ;;
esac
echo "$((tried - bad)) of $tried breaks caught (of $n in all; part $part of $of)"
[ "$tried" -gt 0 ] && [ "$bad" = 0 ]

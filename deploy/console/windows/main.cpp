// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

// The console's window on Windows (ADR 0039, ADR 0046). It runs the vgconsole program beside it and shows that
// program's page in the system's WebView2. Nothing is verified or decided here: this is the window, and the dialog that
// saves a file.

#include <windows.h>

#include <dwmapi.h>
#include <roapi.h>
#include <shellapi.h>
#include <shlobj.h>
#include <shlwapi.h>
#include <shobjidl.h>
#include <windows.data.json.h>
#include <wrl.h>
#include <wrl/wrappers/corewrappers.h>

#include <WebView2.h>
#include <WebView2EnvironmentOptions.h>

#include <algorithm>
#include <deque>
#include <memory>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

using Microsoft::WRL::Callback;
using Microsoft::WRL::ComPtr;
using Microsoft::WRL::Make;
using Microsoft::WRL::Wrappers::HString;
using Microsoft::WRL::Wrappers::HStringReference;

namespace {

constexpr wchar_t kName[] = L"Vault Genome";
constexpr wchar_t kClass[] = L"VaultGenome";            // of the window: how a second start finds the first
constexpr wchar_t kKey[] = L"Software\\VaultGenome";    // where the window was, in the person's own registry
constexpr UINT kSaid = WM_APP;                          // the program said its first line
constexpr UINT kSave = WM_APP + 1;                      // the page gives a person a file
constexpr UINT kStands = WM_APP + 2;                    // asked by a second start: whether the window is not leaving
constexpr UINT_PTR kAgain = 1;                          // the timer: the pause is over
constexpr ULONGLONG kPause = 10'000;                    // from one run of the program to the next, at least
constexpr COLORREF kPaper[] = {RGB(0xfb, 0xfb, 0xfd), RGB(0x1c, 0x1c, 0x1e)};  // the page's, by day and by night

std::wstring wide(std::string_view s) {
  std::wstring w(MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0), L'\0');
  MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), w.data(), static_cast<int>(w.size()));
  return w;
}

/// What the engine is about to ask of somebody: its own number for that, in quotes, and the address.
struct Question {
  std::wstring nth, uri;
};

/// Reads it as the engine says it. There is nothing in it where that cannot be read.
Question question(const wchar_t* json) {
  ComPtr<ABI::Windows::Data::Json::IJsonObjectStatics> reads;
  ComPtr<ABI::Windows::Data::Json::IJsonObject> all, request;
  ComPtr<ABI::Windows::Data::Json::IJsonValue> number;
  HString nth, uri;
  if (FAILED(RoGetActivationFactory(HStringReference(RuntimeClass_Windows_Data_Json_JsonObject).Get(), IID_PPV_ARGS(&reads))) ||
      FAILED(reads->Parse(HStringReference(json, static_cast<UINT32>(lstrlenW(json))).Get(), &all)) ||
      FAILED(all->GetNamedValue(HStringReference(L"requestId").Get(), &number)) || FAILED(number->Stringify(nth.GetAddressOf())) ||
      FAILED(all->GetNamedObject(HStringReference(L"request").Get(), &request)) ||
      FAILED(request->GetNamedString(HStringReference(L"url").Get(), uri.GetAddressOf()))) return {};
  return {nth.GetRawBuffer(nullptr), uri.GetRawBuffer(nullptr)};
}

/// The file or folder of that name beside this program.
std::wstring beside(const wchar_t* name) {
  std::wstring path(32768, L'\0');
  path.resize(GetModuleFileNameW(nullptr, path.data(), static_cast<DWORD>(path.size())));
  return path.substr(0, path.rfind(L'\\') + 1) + name;
}

/// A file by its whole name: a second start of this program may stand in another folder than the first.
std::wstring whole(const wchar_t* name) {
  std::wstring path(32768, L'\0');
  path.resize(GetFullPathNameW(name, static_cast<DWORD>(path.size()), path.data(), nullptr));
  return path;
}

/// An argument of a command line, as CommandLineToArgvW takes it apart again.
std::wstring quoted(const std::wstring& s) {
  std::wstring out = L"\"";
  size_t slashes = 0;
  for (wchar_t c : s) {
    if (c == L'"') out.append(slashes + 1, L'\\');
    slashes = c == L'\\' ? slashes + 1 : 0;
    out += c;
  }
  return out.append(slashes, L'\\') + L"\"";
}

/// A string of JSON, which is one of JavaScript too.
std::wstring literal(std::wstring_view s) {
  std::wstring out = L"\"";
  for (wchar_t c : s) {
    if (c >= L' ' && c < 0x7f && c != L'"' && c != L'\\') {
      out += c;
      continue;
    }
    wchar_t code[7];
    swprintf_s(code, L"\\u%04x", static_cast<unsigned>(c));
    out += code;
  }
  return out + L"\"";
}

std::string contents(const std::wstring& path) {
  std::string raw;
  HANDLE f = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
  if (f == INVALID_HANDLE_VALUE) return raw;
  char part[4096];
  for (DWORD n = 0; raw.size() < (1u << 20) && ReadFile(f, part, sizeof part, &n, nullptr) && n > 0;) raw.append(part, n);
  CloseHandle(f);
  return raw;
}

bool night() {
  DWORD day = 1, size = sizeof day;
  RegGetValueW(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize", L"AppsUseLightTheme",
               RRF_RT_REG_DWORD, nullptr, &day, &size);
  return day == 0;
}

/// What the program was run with: --data-dir, which is the program's, and the passes a person opened.
struct Given {
  std::wstring home;
  std::vector<std::wstring> passes;
};

class Console {
 public:
  explicit Console(Given given) : home_(std::move(given.home)), passes_(given.passes.begin(), given.passes.end()) {}

  bool open(HINSTANCE app) {
    WNDCLASSEXW c{sizeof c};
    c.lpfnWndProc = [](HWND w, UINT m, WPARAM a, LPARAM b) -> LRESULT {
      if (m == WM_NCCREATE) SetWindowLongPtrW(w, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(reinterpret_cast<CREATESTRUCTW*>(b)->lpCreateParams));
      auto* self = reinterpret_cast<Console*>(GetWindowLongPtrW(w, GWLP_USERDATA));
      return self ? self->on(w, m, a, b) : DefWindowProcW(w, m, a, b);
    };
    c.hInstance = app;
    c.hIcon = LoadIconW(app, MAKEINTRESOURCEW(1));
    c.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    c.lpszClassName = kClass;
    if (!RegisterClassExW(&c)) return false;
    if (!CreateWindowExW(0, kClass, kName, WS_OVERLAPPEDWINDOW, CW_USEDEFAULT, CW_USEDEFAULT, CW_USEDEFAULT, CW_USEDEFAULT, nullptr, nullptr, app, this)) return false;
    place();
    look();
    engine();
    return true;
  }

 private:
  // The window.

  LRESULT on(HWND w, UINT m, WPARAM a, LPARAM b) {
    window_ = w;
    switch (m) {
      case WM_SIZE:
        fit();
        return 0;
      case WM_MOVE:
        if (control_) control_->NotifyParentWindowPositionChanged();
        return 0;
      case WM_SETFOCUS:
        if (control_) control_->MoveFocus(COREWEBVIEW2_MOVE_FOCUS_REASON_PROGRAMMATIC);
        return 0;
      case WM_GETMINMAXINFO: {
        const UINT dpi = GetDpiForWindow(w);
        reinterpret_cast<MINMAXINFO*>(b)->ptMinTrackSize = {MulDiv(820, dpi, 96), MulDiv(620, dpi, 96)};
        return 0;
      }
      case WM_DPICHANGED: {
        const RECT& r = *reinterpret_cast<RECT*>(b);
        SetWindowPos(w, nullptr, r.left, r.top, r.right - r.left, r.bottom - r.top, SWP_NOZORDER | SWP_NOACTIVATE);
        return 0;
      }
      case WM_SETTINGCHANGE:
        look();
        return 0;
      case WM_ERASEBKGND: {
        RECT r;
        GetClientRect(w, &r);
        HBRUSH paper = CreateSolidBrush(kPaper[night()]);
        FillRect(reinterpret_cast<HDC>(a), &r, paper);
        DeleteObject(paper);
        return 1;
      }
      case kStands:
        return !leaving_;
      case WM_COPYDATA: {  // a pass that a person opened while this window stands
        const auto& d = *reinterpret_cast<COPYDATASTRUCT*>(b);
        passes_.emplace_back(static_cast<const wchar_t*>(d.lpData), d.cbData / sizeof(wchar_t));
        give();
        return TRUE;
      }
      case WM_TIMER:
        KillTimer(w, kAgain);
        if (web_) again();
        else start();
        return 0;
      case kSaid:
        said(*std::unique_ptr<std::wstring>(reinterpret_cast<std::wstring*>(b)), a);
        return 0;
      case kSave:
        save();
        return 0;
      case WM_DESTROY: {
        leaving_ = true;
        WINDOWPLACEMENT p{sizeof p};
        GetWindowPlacement(w, &p);
        RegSetKeyValueW(HKEY_CURRENT_USER, kKey, L"Window", REG_BINARY, &p, sizeof p);
        if (control_) control_->Close();
        PostQuitMessage(0);
        return 0;
      }
    }
    return DefWindowProcW(w, m, a, b);
  }

  /// Where the window was when it was closed, or the middle of the screen.
  void place() {
    WINDOWPLACEMENT p{sizeof p};
    DWORD size = sizeof p;
    if (RegGetValueW(HKEY_CURRENT_USER, kKey, L"Window", RRF_RT_REG_BINARY, nullptr, &p, &size) == ERROR_SUCCESS && size == sizeof p) {
      if (p.showCmd != SW_SHOWMAXIMIZED) p.showCmd = SW_SHOWNORMAL;
      SetWindowPlacement(window_, &p);  // which brings one that is on no screen any more back
      return;
    }
    MONITORINFO m{sizeof m};
    GetMonitorInfoW(MonitorFromWindow(window_, MONITOR_DEFAULTTOPRIMARY), &m);
    const UINT dpi = GetDpiForWindow(window_);
    const int across = std::min<int>(MulDiv(1180, dpi, 96), m.rcWork.right - m.rcWork.left);
    const int down = std::min<int>(MulDiv(780, dpi, 96), m.rcWork.bottom - m.rcWork.top);
    SetWindowPos(window_, nullptr, (m.rcWork.left + m.rcWork.right - across) / 2, (m.rcWork.top + m.rcWork.bottom - down) / 2, across, down, SWP_NOZORDER);
    ShowWindow(window_, SW_SHOWNORMAL);
  }

  /// The title bar is of the page's paper. Windows 10 knows its night, and not its colour.
  void look() {
    const BOOL dark = night();
    DwmSetWindowAttribute(window_, DWMWA_USE_IMMERSIVE_DARK_MODE, &dark, sizeof dark);
    DwmSetWindowAttribute(window_, DWMWA_CAPTION_COLOR, &kPaper[dark], sizeof(COLORREF));
    const COLORREF paper = kPaper[dark];
    ComPtr<ICoreWebView2Controller2> c;
    if (control_ && SUCCEEDED(control_.As(&c))) c->put_DefaultBackgroundColor({255, GetRValue(paper), GetGValue(paper), GetBValue(paper)});
    InvalidateRect(window_, nullptr, TRUE);
  }

  void fit() {
    if (!control_) return;
    RECT r;
    GetClientRect(window_, &r);
    control_->put_Bounds(r);
    control_->put_IsVisible(!IsIconic(window_));
  }

  void fail(const std::wstring& why) {
    MessageBoxW(window_, why.c_str(), L"Vault Genome could not start", MB_OK | MB_ICONERROR);
    DestroyWindow(window_);
  }

  // The engine.

  void engine() {
    wchar_t* local = nullptr;
    std::wstring kept;  // the engine wants a folder of its own; nothing of the page stays in it
    if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_LocalAppData, 0, nullptr, &local))) kept = std::wstring(local) + L"\\VaultGenome\\WebView2";
    CoTaskMemFree(local);
    const auto with = Make<CoreWebView2EnvironmentOptions>();
    with->put_TargetCompatibleBrowserVersion(L"101.0.1210.39");  // the first that has what is asked of it here
    with->put_IsCustomCrashReportingEnabled(TRUE);               // what one that crashed had in its memory is sent to nobody
    const HRESULT hr = CreateCoreWebView2EnvironmentWithOptions(nullptr, kept.c_str(), with.Get(),
        Callback<ICoreWebView2CreateCoreWebView2EnvironmentCompletedHandler>([this](HRESULT made, ICoreWebView2Environment* env) -> HRESULT {
          ComPtr<ICoreWebView2Environment10> e;
          ComPtr<ICoreWebView2ControllerOptions> o;
          if (FAILED(made) || FAILED(env->QueryInterface(IID_PPV_ARGS(&e))) || FAILED(e->CreateCoreWebView2ControllerOptions(&o))) return inTheBrowser();
          o->put_IsInPrivateModeEnabled(TRUE);
          return e->CreateCoreWebView2ControllerWithOptions(window_, o.Get(),
              Callback<ICoreWebView2CreateCoreWebView2ControllerCompletedHandler>([this](HRESULT shown, ICoreWebView2Controller* control) -> HRESULT {
                if (FAILED(shown)) return inTheBrowser();
                control_ = control;
                control_->get_CoreWebView2(&web_);
                look();
                fit();
                return hold();
              }).Get());
        }).Get());
    if (FAILED(hr)) inTheBrowser();
  }

  /// A computer without the engine has a browser: the program shows its page there, and this window is not needed.
  HRESULT inTheBrowser() {
    std::wstring with;
    for (const auto& p : passes_) with += L" " + quoted(p);
    if (!run(with, nullptr, nullptr)) fail(L"vgconsole.exe is not there, or cannot be run.");
    else DestroyWindow(window_);
    return S_OK;
  }

  /// The page is the program's, and nothing else is shown here. The program is run once the engine is held to that.
  HRESULT hold() {
    EventRegistrationToken unused;  // nothing is taken back: it goes with the engine
    ComPtr<ICoreWebView2Settings> s;
    web_->get_Settings(&s);
    s->put_IsBuiltInErrorPageEnabled(FALSE);
    s->put_IsStatusBarEnabled(FALSE);
    s->put_AreDevToolsEnabled(FALSE);
    s->put_AreHostObjectsAllowed(FALSE);
    s->put_IsWebMessageEnabled(FALSE);
    s->put_AreDefaultContextMenusEnabled(FALSE);
    if (ComPtr<ICoreWebView2Settings4> s4; SUCCEEDED(s.As(&s4))) {
      s4->put_AreBrowserAcceleratorKeysEnabled(FALSE);
      s4->put_IsGeneralAutofillEnabled(FALSE);
      s4->put_IsPasswordAutosaveEnabled(FALSE);
    }
    // The addresses that are opened and the files that are saved would be looked up at Microsoft. These are the program's.
    if (ComPtr<ICoreWebView2Settings8> s8; SUCCEEDED(s.As(&s8))) s8->put_IsReputationCheckingRequired(FALSE);
    // Where a page goes is asked for while this window still hears that it goes there. So the engine holds back whatever it
    // would ask of anybody, until this window has said what becomes of that. The program is asked. For any other address the
    // window answers that there is nothing, which leaves the page as it is, and nobody else hears of it. What this window
    // cannot read is held for good. (WebResourceRequested, the engine's own event for this, holds no page back: it is not
    // raised while the window is busy, and the address is asked.)
    ComPtr<ICoreWebView2DevToolsProtocolEventReceiver> asked;
    web_->GetDevToolsProtocolEventReceiver(L"Fetch.requestPaused", &asked);
    asked->add_DevToolsProtocolEventReceived(Callback<ICoreWebView2DevToolsProtocolEventReceivedEventHandler>([this](ICoreWebView2* web, ICoreWebView2DevToolsProtocolEventReceivedEventArgs* what) -> HRESULT {
      wchar_t* json = nullptr;
      what->get_ParameterObjectAsJson(&json);
      const auto [nth, uri] = question(json);
      CoTaskMemFree(json);
      if (nth.empty()) return S_OK;
      if (ours(uri)) return web->CallDevToolsProtocolMethod(L"Fetch.continueRequest", (L"{\"requestId\": " + nth + L"}").c_str(), nullptr);
      return web->CallDevToolsProtocolMethod(L"Fetch.fulfillRequest", (L"{\"requestId\": " + nth + L", \"responseCode\": 204}").c_str(), nullptr);
    }).Get(), &unused);
    web_->add_NavigationStarting(Callback<ICoreWebView2NavigationStartingEventHandler>([this](ICoreWebView2*, ICoreWebView2NavigationStartingEventArgs* to) -> HRESULT {
      wchar_t* uri = nullptr;
      UINT64 which = 0;
      to->get_Uri(&uri);
      to->get_NavigationId(&which);
      if (ours(uri)) {
        ready_ = false;
        going_ = which;
      }
      if (!asks(uri)) to->put_Cancel(TRUE);
      CoTaskMemFree(uri);
      return S_OK;
    }).Get(), &unused);
    // A frame of the page, though the program's has none, goes where the page may go.
    web_->add_FrameNavigationStarting(Callback<ICoreWebView2NavigationStartingEventHandler>([this](ICoreWebView2*, ICoreWebView2NavigationStartingEventArgs* to) -> HRESULT {
      wchar_t* uri = nullptr;
      to->get_Uri(&uri);
      if (!asks(uri)) to->put_Cancel(TRUE);
      CoTaskMemFree(uri);
      return S_OK;
    }).Get(), &unused);
    // Another page is in the place of the one that was, which answers for no pass any more. Where nobody answers it is one of
    // the engine's own.
    web_->add_ContentLoading(Callback<ICoreWebView2ContentLoadingEventHandler>([this](ICoreWebView2*, ICoreWebView2ContentLoadingEventArgs* what) -> HRESULT {
      giving_ = 0;
      return what->get_NavigationId(&came_);
    }).Get(), &unused);
    web_->add_NavigationCompleted(Callback<ICoreWebView2NavigationCompletedEventHandler>([this](ICoreWebView2*, ICoreWebView2NavigationCompletedEventArgs* how) -> HRESULT {
      BOOL there = FALSE;
      UINT64 which = 0;
      how->get_NavigationId(&which);
      if (which != going_) return S_OK;  // it gave way to another, or there was nothing
      how->get_IsSuccess(&there);
      // A way that brought no page leaves the one that is there: it was given up, or led elsewhere.
      (there || (came_ && came_ != which) ? ready_ : failed_) = true;
      again();
      return S_OK;
    }).Get(), &unused);
    web_->add_NewWindowRequested(Callback<ICoreWebView2NewWindowRequestedEventHandler>([](ICoreWebView2*, ICoreWebView2NewWindowRequestedEventArgs* to) -> HRESULT {
      return to->put_Handled(TRUE);
    }).Get(), &unused);
    web_->add_PermissionRequested(Callback<ICoreWebView2PermissionRequestedEventHandler>([](ICoreWebView2*, ICoreWebView2PermissionRequestedEventArgs* asked) -> HRESULT {
      return asked->put_State(COREWEBVIEW2_PERMISSION_STATE_DENY);
    }).Get(), &unused);
    web_->add_DocumentTitleChanged(Callback<ICoreWebView2DocumentTitleChangedEventHandler>([this](ICoreWebView2*, IUnknown*) -> HRESULT {
      again();
      return S_OK;
    }).Get(), &unused);
    web_->add_ProcessFailed(Callback<ICoreWebView2ProcessFailedEventHandler>([this](ICoreWebView2*, ICoreWebView2ProcessFailedEventArgs* what) -> HRESULT {
      COREWEBVIEW2_PROCESS_FAILED_KIND kind;
      what->get_ProcessFailedKind(&kind);
      if (kind == COREWEBVIEW2_PROCESS_FAILED_KIND_RENDER_PROCESS_EXITED) {
        failed_ = true;
        again();
      }
      if (kind == COREWEBVIEW2_PROCESS_FAILED_KIND_BROWSER_PROCESS_EXITED) {
        web_.Reset();
        control_.Reset();
        page_.clear();
        soon();
      }
      return S_OK;
    }).Get(), &unused);
    // A file the page gives a person, such as the pass of somebody they invited. No dialog may stand while the engine
    // waits for an answer: it is asked for once this has returned.
    if (ComPtr<ICoreWebView2_4> w4; SUCCEEDED(web_.As(&w4))) {
      w4->add_DownloadStarting(Callback<ICoreWebView2DownloadStartingEventHandler>([this](ICoreWebView2*, ICoreWebView2DownloadStartingEventArgs* file) -> HRESULT {
        file->put_Handled(TRUE);
        if (saving_) return file->put_Cancel(TRUE);
        saving_ = file;
        file->GetDeferral(&later_);
        PostMessageW(window_, kSave, 0, 0);
        return S_OK;
      }).Get(), &unused);
    }
    const HRESULT hr = web_->CallDevToolsProtocolMethod(L"Fetch.enable", LR"({"patterns": [{"urlPattern": "http://*"}, {"urlPattern": "https://*"}]})",
        Callback<ICoreWebView2CallDevToolsProtocolMethodCompletedHandler>([this, web = web_](HRESULT holds, const wchar_t*) -> HRESULT {
          if (leaving_ || web != web_) return S_OK;  // nobody waits for that engine any more
          if (FAILED(holds)) return inTheBrowser();
          start();
          return S_OK;
        }).Get());
    return FAILED(hr) ? inTheBrowser() : S_OK;
  }

  /// Whether an address is of the program's page.
  bool ours(std::wstring_view uri) const { return !origin_.empty() && uri.starts_with(origin_); }

  /// Whether the engine asks somebody for that address, and so this window first. Elsewhere, as to about:blank, or to another
  /// program by an address of its own kind, the page does not go at all.
  static bool asks(std::wstring_view uri) { return uri.starts_with(L"http://") || uri.starts_with(L"https://"); }

  /// Asks where the file goes. It stays of its kind: Windows hides the kinds it knows, a name without one gets the file's
  /// own, and a pass that has lost its own opens on no double click.
  void save() {
    wchar_t* path = nullptr;
    std::wstring name;  // none if the engine is gone already
    if (SUCCEEDED(saving_->get_ResultFilePath(&path))) name = PathFindFileNameW(path);
    CoTaskMemFree(std::exchange(path, nullptr));
    const std::wstring kind = PathFindExtensionW(name.c_str()), all = L"*" + kind;
    SHFILEINFOW known{};
    SHGetFileInfoW(name.c_str(), FILE_ATTRIBUTE_NORMAL, &known, sizeof known, SHGFI_TYPENAME | SHGFI_USEFILEATTRIBUTES);
    const COMDLG_FILTERSPEC type{known.szTypeName, all.c_str()};
    ComPtr<IFileSaveDialog> dialog;
    ComPtr<IShellItem> chosen;
    const bool there = SUCCEEDED(CoCreateInstance(CLSID_FileSaveDialog, nullptr, CLSCTX_ALL, IID_PPV_ARGS(&dialog))) &&
                       SUCCEEDED(dialog->SetFileTypes(1, &type)) &&
                       SUCCEEDED(dialog->SetDefaultExtension(kind.empty() ? L"" : kind.c_str() + 1)) &&
                       SUCCEEDED(dialog->SetFileName(name.c_str())) && SUCCEEDED(dialog->Show(window_)) &&
                       SUCCEEDED(dialog->GetResult(&chosen)) && SUCCEEDED(chosen->GetDisplayName(SIGDN_FILESYSPATH, &path));
    if (there) saving_->put_ResultFilePath(path);
    else saving_->put_Cancel(TRUE);
    CoTaskMemFree(path);
    later_->Complete();
    later_.Reset();
    saving_.Reset();
  }

  // The program.

  /// Whether the page is lost: it is titled Closed when its program is gone, or it could not be loaded, or not be kept.
  bool lost() {
    wchar_t* title = nullptr;
    const bool closed = SUCCEEDED(web_->get_DocumentTitle(&title)) && std::wstring_view(title).starts_with(L"Closed");
    CoTaskMemFree(title);
    return failed_ || closed;
  }

  /// The program of a page that is lost is run again.
  void again() {
    if (page_.empty()) return;  // it is being run
    if (lost()) soon();
    else give();
  }

  /// At once, or as soon as the pause is over.
  void soon() {
    const ULONGLONG since = GetTickCount64() - began_;
    if (since < kPause) SetTimer(window_, kAgain, static_cast<UINT>(kPause - since), nullptr);
    else start();
  }

  /// Runs the program, and shows its page: the first line it says is where that is, or why there is none. One that runs
  /// already is asked by the new one, which says where that one's page is, and leaves. An engine that is gone is made
  /// anew first, and runs it then.
  void start() {
    KillTimer(window_, kAgain);
    if (!web_) return engine();
    began_ = GetTickCount64();
    page_.clear();
    HANDLE itsInput = nullptr, input = nullptr, output = nullptr, itsOutput = nullptr;
    const bool ran = CreatePipe(&itsInput, &input, nullptr, 0) && CreatePipe(&output, &itsOutput, nullptr, 0) &&
                     run(L" --window", itsInput, itsOutput);
    CloseHandle(itsInput);
    CloseHandle(itsOutput);
    if (held_) CloseHandle(held_);
    held_ = input;
    if (!ran) {
      CloseHandle(output);
      return fail(L"vgconsole.exe is not there, or cannot be run.");
    }
    std::thread([w = window_, output, nth = ++run_] {
      std::string line;
      char c;
      for (DWORD n = 0; line.size() < 4096 && ReadFile(output, &c, 1, &n, nullptr) && n == 1 && c != '\n';) line += c;
      CloseHandle(output);
      auto* first = new std::wstring(wide(line));
      if (!PostMessageW(w, kSaid, nth, reinterpret_cast<LPARAM>(first))) delete first;
    }).detach();
  }

  /// Runs the vgconsole beside this program. It gets these two handles, and no other of ours.
  bool run(const std::wstring& with, HANDLE input, HANDLE output) {
    const std::wstring program = beside(L"vgconsole.exe");
    std::wstring line = quoted(program) + (home_.empty() ? L"" : L" --data-dir " + quoted(home_)) + with;
    STARTUPINFOEXW si{};
    si.StartupInfo.cb = static_cast<DWORD>(input ? sizeof si : sizeof si.StartupInfo);
    PROCESS_INFORMATION pi{};
    std::vector<char> list;
    HANDLE handles[] = {input, output};
    if (input) {
      SIZE_T size = 0;
      InitializeProcThreadAttributeList(nullptr, 1, 0, &size);
      list.resize(size);
      si.lpAttributeList = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(list.data());
      InitializeProcThreadAttributeList(si.lpAttributeList, 1, 0, &size);
      UpdateProcThreadAttribute(si.lpAttributeList, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, handles, sizeof handles, nullptr, nullptr);
      for (HANDLE h : handles) SetHandleInformation(h, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT);
      si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
      si.StartupInfo.hStdInput = input;
      si.StartupInfo.hStdOutput = output;
    }
    const bool ran = CreateProcessW(program.c_str(), line.data(), nullptr, nullptr, input != nullptr,
                                    CREATE_NO_WINDOW | (input ? EXTENDED_STARTUPINFO_PRESENT : 0), nullptr, nullptr, &si.StartupInfo, &pi);
    if (si.lpAttributeList) DeleteProcThreadAttributeList(si.lpAttributeList);
    if (!ran) return false;
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return true;
  }

  void said(const std::wstring& line, WPARAM nth) {
    if (nth != run_ || !web_) return;  // without an engine it is run again
    constexpr std::wstring_view here = L"http://127.0.0.1:";
    const size_t path = line.find(L'/', here.size());
    if (!line.starts_with(here) || path == std::wstring::npos) return fail(line);
    page_ = line;
    origin_ = line.substr(0, path + 1);
    ready_ = failed_ = false;
    came_ = 0;
    web_->Navigate(page_.c_str());
  }

  // Passes.

  /// Gives the page one pass after another. It opens them as it does a file chosen or dropped there, and says itself what
  /// is wrong with one. Where it goes to another page with a pass, that page is given the next. Where it goes, or dies,
  /// before it has answered for one, the page that comes is given that one again: a pass opened twice is open. While the
  /// page is lost the passes wait.
  void give() {
    if (page_.empty() || !ready_ || giving_ || passes_.empty() || lost()) return;
    giving_ = ++given_;
    const std::wstring raw = wide(contents(passes_.front()));
    const std::wstring ask = L"openPass(new Blob([" + literal(raw) + L"])).then(went => went === true)";
    const std::wstring with = L"{\"expression\":" + literal(ask) + L",\"awaitPromise\":true,\"returnByValue\":true}";
    web_->CallDevToolsProtocolMethod(L"Runtime.evaluate", with.c_str(),
        Callback<ICoreWebView2CallDevToolsProtocolMethodCompletedHandler>([this, nth = giving_](HRESULT, LPCWSTR answer) -> HRESULT {
          if (nth != giving_) return S_OK;  // another page has the pass by now
          giving_ = 0;
          const std::wstring_view said = answer ? answer : L"";
          const bool goes = said.find(L"\"value\":true") != said.npos, stays = said.find(L"\"value\":false") != said.npos;
          if (!goes && !(stays && ready_)) return S_OK;  // the next page is given it
          passes_.pop_front();
          ready_ = !goes;
          give();
          return S_OK;
        }).Get());
  }

  HWND window_ = nullptr;
  ComPtr<ICoreWebView2Controller> control_;
  ComPtr<ICoreWebView2> web_;
  ComPtr<ICoreWebView2DownloadStartingEventArgs> saving_;
  ComPtr<ICoreWebView2Deferral> later_;

  std::wstring home_;
  /// Our end of the program's standard input. While it is open the program knows that this window stands; it ends by
  /// itself some time after, once nothing that was signed here is on its way. This window never ends it.
  HANDLE held_ = nullptr;
  WPARAM run_ = 0;
  ULONGLONG began_ = 0;
  std::wstring page_, origin_;

  std::deque<std::wstring> passes_;      // that a person opened, and no page has answered for yet
  UINT64 going_ = 0, came_ = 0;          // the engine's numbers: of the last way to a page, and of the one that brought what is there
  bool ready_ = false, failed_ = false;  // the page is there; it could not be loaded, or not be kept
  UINT64 giving_ = 0, given_ = 0;        // the number of the giving that is not over yet, or 0, and of the last one
  bool leaving_ = false;  // the window is being closed
};

Given arguments() {
  Given given;
  int n = 0;
  wchar_t** all = CommandLineToArgvW(GetCommandLineW(), &n);
  for (int i = 1; i < n; i++) {
    if (std::wstring_view(all[i]) == L"--data-dir" && i + 1 < n) given.home = all[++i];
    else given.passes.push_back(whole(all[i]));
  }
  LocalFree(all);
  return given;
}

}  // namespace

int WINAPI wWinMain(HINSTANCE app, HINSTANCE, wchar_t*, int) {
  if (FAILED(CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED))) return 1;
  Given given = arguments();
  // Opened again, it gives the passes to the window that stands, and shows it. One that is leaving has not taken them:
  // then this one is the window, once the other is gone. Of two opened at once one makes the window, and the other waits
  // for it.
  const HANDLE making = CreateMutexW(nullptr, FALSE, kClass);
  WaitForSingleObject(making, 10'000);
  const ULONGLONG since = GetTickCount64();
  while (HWND first = FindWindowW(kClass, nullptr)) {
    for (const auto& pass : given.passes) {
      COPYDATASTRUCT d{0, static_cast<DWORD>(pass.size() * sizeof(wchar_t)), const_cast<wchar_t*>(pass.data())};
      SendMessageW(first, WM_COPYDATA, 0, reinterpret_cast<LPARAM>(&d));
    }
    DWORD_PTR stands = 0;
    SetLastError(ERROR_SUCCESS);
    const DWORD why = SendMessageTimeoutW(first, kStands, 0, 0, SMTO_NORMAL, 5'000, &stands) ? ERROR_SUCCESS : GetLastError();
    if (stands || why == ERROR_TIMEOUT || why == ERROR_ACCESS_DENIED) {  // it hangs, or was run as an administrator
      if (IsIconic(first)) ShowWindow(first, SW_RESTORE);
      SetForegroundWindow(first);
      return 0;
    }
    if (GetTickCount64() - since > kPause) break;  // it does not go
    Sleep(50);
  }
  Console console(std::move(given));
  if (!console.open(app)) return 1;
  ReleaseMutex(making);
  MSG m;
  while (GetMessageW(&m, nullptr, 0, 0) > 0) {
    TranslateMessage(&m);
    DispatchMessageW(&m);
  }
  return static_cast<int>(m.wParam);
}

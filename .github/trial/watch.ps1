# watch.ps1 FOLDER: every two seconds a picture of the screen, and in said.txt the dialogs that stand there with what is
# written in them. Of the branch trial/console-applications alone.
param([Parameter(Mandatory)] [string] $To)
Add-Type -AssemblyName System.Drawing, System.Windows.Forms
Add-Type -Namespace Trial -Name Windows -MemberDefinition @'
public delegate bool Each(IntPtr w, IntPtr l);
[DllImport("user32.dll")] public static extern bool EnumWindows(Each f, IntPtr l);
[DllImport("user32.dll")] public static extern bool EnumChildWindows(IntPtr w, Each f, IntPtr l);
[DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern int GetClassNameW(IntPtr w, System.Text.StringBuilder s, int n);
[DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern IntPtr SendMessageTimeoutW(IntPtr w, uint m, IntPtr a, System.Text.StringBuilder s, uint flags, uint ms, out IntPtr r);
[DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr w);
[DllImport("user32.dll")] public static extern int GetDlgCtrlID(IntPtr w);
[DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr w, int how);
public static void Aside() { // the terminal of the machine's own agent, which covers the rest
  EnumWindows((w, l) => {
    var c = new System.Text.StringBuilder(64); GetClassNameW(w, c, 64);
    if (c.ToString() == "CASCADIA_HOSTING_WINDOW_CLASS" || c.ToString() == "ConsoleWindowClass") ShowWindow(w, 6);
    return true;
  }, IntPtr.Zero);
}
public static string Said(IntPtr w) {
  var c = new System.Text.StringBuilder(64); GetClassNameW(w, c, 64);
  var t = new System.Text.StringBuilder(300); IntPtr r;
  SendMessageTimeoutW(w, 0x0D, (IntPtr)300, t, 2, 500, out r);
  return c + "#" + GetDlgCtrlID(w) + "=" + t;
}
public static string Dialogs() {
  var all = new System.Text.StringBuilder();
  EnumWindows((w, l) => {
    var c = new System.Text.StringBuilder(64); GetClassNameW(w, c, 64);
    if (IsWindowVisible(w) && (c.ToString() == "#32770" || c.ToString() == "VaultGenome")) {
      all.Append("[" + Said(w));
      if (c.ToString() == "#32770") EnumChildWindows(w, (k, m) => { var s = Said(k); if (IsWindowVisible(k) && !s.EndsWith("=")) all.Append(" | " + s); return true; }, IntPtr.Zero);
      all.Append("] ");
    }
    return true;
  }, IntPtr.Zero);
  return all.ToString();
}
'@
[Trial.Windows]::Aside()
$b = [System.Windows.Forms.Screen]::PrimaryScreen.Bounds
while ($true) {
  $at = Get-Date -Format HHmmss
  $picture = New-Object System.Drawing.Bitmap $b.Width, $b.Height
  try {
    [System.Drawing.Graphics]::FromImage($picture).CopyFromScreen($b.Location, [System.Drawing.Point]::Empty, $b.Size)
    $picture.Save("$To\$at.jpg", [System.Drawing.Imaging.ImageFormat]::Jpeg)
  } catch { "$at $_" }
  $picture.Dispose()
  "$at $([Trial.Windows]::Dialogs())" | Out-File -Append -Encoding utf8 "$To\said.txt"
  Start-Sleep 2
}

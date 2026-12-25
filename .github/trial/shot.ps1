# shot.ps1 FILE: a picture of the screen, with the application's window in front of whatever else stands there.
param([Parameter(Mandatory)] [string] $To)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Drawing, System.Windows.Forms
Add-Type -Namespace Trial -Name Screen -MemberDefinition @'
[DllImport("user32.dll")] public static extern bool SetProcessDPIAware();
[DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern IntPtr FindWindowW(string name, string title);
[DllImport("user32.dll")] public static extern bool SetWindowPos(IntPtr w, IntPtr after, int x, int y, int cx, int cy, uint flags);
'@
[void][Trial.Screen]::SetProcessDPIAware()
$window = [Trial.Screen]::FindWindowW('VaultGenome', [NullString]::Value)  # $null would be a window without a title
if ($window -eq [IntPtr]::Zero) { throw "no window of the application" }
"window $window, screen $([System.Windows.Forms.Screen]::PrimaryScreen.Bounds)"
[void][Trial.Screen]::SetWindowPos($window, [IntPtr](-1), 0, 0, 0, 0, 3)  # in front, where it is, as large as it is
Start-Sleep 1
$b = [System.Windows.Forms.Screen]::PrimaryScreen.Bounds
$picture = New-Object System.Drawing.Bitmap $b.Width, $b.Height
[System.Drawing.Graphics]::FromImage($picture).CopyFromScreen($b.Location, [System.Drawing.Point]::Empty, $b.Size)
$picture.Save($To, [System.Drawing.Imaging.ImageFormat]::Png)

# night.ps1: applications are dark from now on, and are told so, as the system's settings do it.
$ErrorActionPreference = 'Stop'
Set-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize' AppsUseLightTheme 0 -Type DWord
Add-Type -Namespace Trial -Name Night -MemberDefinition @'
[DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern IntPtr SendMessageTimeoutW(IntPtr w, uint m, IntPtr a, string b, uint flags, uint wait, out IntPtr said);
'@
$said = [IntPtr]::Zero
[void][Trial.Night]::SendMessageTimeoutW([IntPtr]0xffff, 0x1a, [IntPtr]::Zero, 'ImmersiveColorSet', 2, 5000, [ref]$said)

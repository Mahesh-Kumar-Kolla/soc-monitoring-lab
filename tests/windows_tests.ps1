# Harmless commands that trigger the Windows rules. Run only on your own machine.

# Rule 100104: encoded command
$enc = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes("Write-Output 'homelab encoded test'"))
powershell.exe -NoProfile -EncodedCommand $enc

# Rule 100107: download command
powershell.exe -NoProfile -Command "Invoke-WebRequest https://example.com -UseBasicParsing | Out-Null"

# Rule 100106: 6 failed logons with fake users
Add-Type -Name L -Namespace W -MemberDefinition '[DllImport("advapi32.dll",SetLastError=true,CharSet=CharSet.Unicode)] public static extern bool LogonUserW(string u,string d,string p,int t,int pr,out System.IntPtr h);'
1..6 | ForEach-Object { $h = [IntPtr]::Zero; [W.L]::LogonUserW("labtest_fake$_", '.', 'wrongpass', 3, 0, [ref]$h); Start-Sleep 1 }

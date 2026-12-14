$WshShell = New-Object -ComObject WScript.Shell
$Desktop = [Environment]::GetFolderPath("Desktop")
$ShortcutPath = Join-Path $Desktop "NetShield Family Pro.lnk"
$Shortcut = $WshShell.CreateShortcut($ShortcutPath)
$Shortcut.TargetPath = "wscript.exe"
$Shortcut.Arguments = "`"$PSScriptRoot\RouterGuard.vbs`""
$Shortcut.WorkingDirectory = $PSScriptRoot
$Shortcut.Description = "NetShield Family Pro - حارس الشبكة العائلي"
$Shortcut.Save()
Write-Host "Shortcut created at: $ShortcutPath"

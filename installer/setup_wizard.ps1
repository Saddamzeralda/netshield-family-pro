param(
    [string]$InstallDir = "C:\Program Files\ZERALDA - netshield-family",
    [switch]$SkipFileCopy
)

$ErrorActionPreference = "Stop"

# Ensure Administrator privileges
$isAdmin = ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Host "Requesting Administrator privileges..." -ForegroundColor Yellow
    $argList = "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`" -InstallDir `"$InstallDir`""
    if ($SkipFileCopy) { $argList += " -SkipFileCopy" }
    Start-Process powershell.exe -ArgumentList $argList -Verb RunAs -Wait
    exit 0
}

Write-Host "====================================================" -ForegroundColor Cyan
Write-Host "  ZERALDA - netshield-family Professional Installer" -ForegroundColor Cyan
Write-Host "====================================================" -ForegroundColor Cyan

# 1. Verify Python 3 is installed
$pythonCmd = Get-Command pythonw -ErrorAction SilentlyContinue
if (-not $pythonCmd) {
    $pythonCmd = Get-Command python -ErrorAction SilentlyContinue
}
if (-not $pythonCmd) {
    Write-Host "[!] Python 3 is required. Opening official download page..." -ForegroundColor Red
    Start-Process "https://www.python.org/downloads/windows/"
    Read-Host "Install Python 3 (check 'Add Python to PATH') then press Enter to exit"
    exit 1
}
Write-Host "[OK] Python found: $($pythonCmd.Source)" -ForegroundColor Green

# 2. Copy application files if running standalone installer
$SourceDir = Split-Path -Parent $PSScriptRoot
if (-not $SkipFileCopy -and ($SourceDir -ne $InstallDir)) {
    Write-Host "[*] Installing application files to $InstallDir ..."
    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
    foreach ($item in @("server.py", "launcher.pyw", "RouterGuard.vbs", "start_guard.bat", "favicon.ico", "README.md")) {
        $src = Join-Path $SourceDir $item
        if (Test-Path $src) { Copy-Item $src $InstallDir -Force }
    }
    Copy-Item (Join-Path $SourceDir "static") (Join-Path $InstallDir "static") -Recurse -Force
    Write-Host "[OK] Application files installed." -ForegroundColor Green
}

# 3. Download & install AdGuard Home Windows Service if not present
$AdGuardBase = "C:\Program Files\AdGuardHome"
$AdGuardExe = Join-Path $AdGuardBase "AdGuardHome\AdGuardHome.exe"
if (-not (Test-Path $AdGuardExe)) {
    $AltExe = "D:\AdGuardHome\AdGuardHome\AdGuardHome.exe"
    if (Test-Path $AltExe) {
        $AdGuardExe = $AltExe
    } else {
        Write-Host "[*] Downloading AdGuardHome_windows_amd64.zip ..."
        New-Item -ItemType Directory -Path $AdGuardBase -Force | Out-Null
        $ZipPath = Join-Path $AdGuardBase "AdGuardHome_windows_amd64.zip"
        Invoke-WebRequest -Uri "https://github.com/AdguardTeam/AdGuardHome/releases/latest/download/AdGuardHome_windows_amd64.zip" -OutFile $ZipPath -UseBasicParsing
        Expand-Archive -Path $ZipPath -DestinationPath $AdGuardBase -Force
        Remove-Item $ZipPath -Force -ErrorAction SilentlyContinue
    }
}

if (Test-Path $AdGuardExe) {
    $svc = Get-Service -Name "AdGuardHome" -ErrorAction SilentlyContinue
    if (-not $svc) {
        Write-Host "[*] Installing AdGuardHome Windows Service..."
        & $AdGuardExe -s install
    }
    $svc = Get-Service -Name "AdGuardHome" -ErrorAction SilentlyContinue
    if ($svc -and $svc.Status -ne "Running") {
        Write-Host "[*] Starting AdGuardHome Service..."
        Start-Service -Name "AdGuardHome" -ErrorAction SilentlyContinue
    }
    Write-Host "[OK] AdGuardHome service is configured." -ForegroundColor Green
}

# 4. Pre-configure local AdGuard Home URL in data/adguard_config.json
$DataDir = Join-Path $InstallDir "data"
New-Item -ItemType Directory -Path $DataDir -Force | Out-Null
$AdGuardCfg = Join-Path $DataDir "adguard_config.json"
if (-not (Test-Path $AdGuardCfg)) {
    @{ url = "http://127.0.0.1"; username = ""; password = "" } | ConvertTo-Json | Set-Content -Path $AdGuardCfg -Encoding UTF8
}

# 5. Create Desktop & Start Menu Shortcuts
$WshShell = New-Object -ComObject WScript.Shell
$DesktopLnk = Join-Path ([Environment]::GetFolderPath("Desktop")) "ZERALDA - netshield-family.lnk"
$StartMenuLnk = Join-Path ([Environment]::GetFolderPath("Programs")) "ZERALDA - netshield-family.lnk"
foreach ($lnkPath in @($DesktopLnk, $StartMenuLnk)) {
    $sc = $WshShell.CreateShortcut($lnkPath)
    $sc.TargetPath = "wscript.exe"
    $sc.Arguments = "`"$InstallDir\RouterGuard.vbs`""
    $sc.WorkingDirectory = $InstallDir
    $sc.IconLocation = "$InstallDir\favicon.ico,0"
    $sc.Description = "ZERALDA - netshield-family"
    $sc.Save()
}
Write-Host "[OK] Desktop and Start Menu shortcuts created." -ForegroundColor Green

# 6. Launch app and AdGuard setup if needed
if (-not $SkipFileCopy) {
    Write-Host "[*] Launching ZERALDA - netshield-family..." -ForegroundColor Cyan
    Start-Process "wscript.exe" -ArgumentList "`"$InstallDir\RouterGuard.vbs`""
    Write-Host "Installation complete!" -ForegroundColor Green
}

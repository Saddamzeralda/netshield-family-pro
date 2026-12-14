@echo off
cd /d "%~dp0"
where pyinstaller >nul 2>nul
if errorlevel 1 (
    echo PyInstaller is not installed. Run: pip install pyinstaller
    pause
    exit /b 1
)
pyinstaller --noconsole --onefile --icon=favicon.ico --name "ZERALDA-netshield-family" --add-data "static;static" launcher.pyw
echo Build complete! Check the dist\ folder.
pause

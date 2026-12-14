"""
Silent Desktop Launcher for Router & Parental Control Guard.

Starts the local diagnostics server without any console window (pythonw.exe),
waits for /api/health, and opens the UI in native app-window mode (Edge/Chrome)
or falls back to the default browser.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import time
import urllib.request
import webbrowser
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
SERVER_SCRIPT = BASE_DIR / "server.py"
PORT = int(os.environ.get("RPG_PORT", "5055"))
APP_URL = f"http://127.0.0.1:{PORT}"
HEALTH_URL = f"{APP_URL}/api/health"


def is_server_running() -> bool:
    """Return True if the local server is already responding."""
    try:
        with urllib.request.urlopen(HEALTH_URL, timeout=0.6) as resp:
            return resp.status == 200
    except Exception:
        return False


def start_background_server() -> None:
    """Launch server.py using pythonw.exe with zero console windows."""
    python_exe = Path(sys.executable)
    pythonw = python_exe.with_name("pythonw.exe")
    exe = str(pythonw if pythonw.exists() else python_exe)

    creation_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0) | getattr(
        subprocess, "DETACHED_PROCESS", 0
    )
    subprocess.Popen(
        [exe, str(SERVER_SCRIPT)],
        cwd=str(BASE_DIR),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        creationflags=creation_flags,
        close_fds=True,
    )


def find_app_browser() -> str | None:
    """Locate Microsoft Edge or Google Chrome for native --app window mode."""
    candidates = [
        shutil.which("msedge"),
        shutil.which("chrome"),
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
    ]
    for path in candidates:
        if path and Path(path).exists():
            return path
    return None


def open_app_window() -> None:
    """Open the UI in a clean app window, or fallback to default browser."""
    browser = find_app_browser()
    if browser:
        creation_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        subprocess.Popen(
            [browser, f"--app={APP_URL}"],
            creationflags=creation_flags,
            close_fds=True,
        )
    else:
        webbrowser.open(APP_URL)


def main() -> None:
    if not is_server_running():
        start_background_server()
        for _ in range(30):
            if is_server_running():
                break
            time.sleep(0.15)
    open_app_window()


if __name__ == "__main__":
    main()

@echo off
setlocal
cd /d "%~dp0"

echo Starting DDoS Detection System...
echo.

python --version >nul 2>&1
if errorlevel 1 (
    echo Error: Python 3.10+ is not installed or not in PATH
    pause
    exit /b 1
)

if not exist .venv (
    echo Creating virtual environment...
    python -m venv .venv || (echo Failed to create venv & pause & exit /b 1)
)

call .venv\Scripts\activate.bat
pip install -q -e . || (echo Failed to install dependencies & pause & exit /b 1)

echo.
echo Web interface will be available at: http://localhost:5000
echo Press Ctrl+C to stop the application.
echo For live packet capture, run this script as Administrator.
echo.

python -m ddos_detection %*
pause

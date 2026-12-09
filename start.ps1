# PowerShell script to start DDoS Detection System

Set-Location -Path $PSScriptRoot

Write-Host "Starting DDoS Detection System..." -ForegroundColor Green

try {
    $pythonVersion = python --version 2>&1
    Write-Host "Found $pythonVersion" -ForegroundColor Green
} catch {
    Write-Host "Error: Python 3.10+ is not installed or not in PATH" -ForegroundColor Red
    Read-Host "Press Enter to exit"
    exit 1
}

if (-not (Test-Path ".venv")) {
    Write-Host "Creating virtual environment..." -ForegroundColor Yellow
    python -m venv .venv
    if ($LASTEXITCODE -ne 0) {
        Write-Host "Failed to create virtual environment" -ForegroundColor Red
        Read-Host "Press Enter to exit"
        exit 1
    }
}

. .\.venv\Scripts\Activate.ps1
pip install -q -e .
if ($LASTEXITCODE -ne 0) {
    Write-Host "Failed to install dependencies" -ForegroundColor Red
    Read-Host "Press Enter to exit"
    exit 1
}

Write-Host ""
Write-Host "Web interface will be available at: http://localhost:5000" -ForegroundColor Cyan
Write-Host "Press Ctrl+C to stop the application." -ForegroundColor Yellow
Write-Host "For live packet capture, run this script as Administrator." -ForegroundColor Yellow
Write-Host ""

python -m ddos_detection @args

Read-Host "Press Enter to exit"

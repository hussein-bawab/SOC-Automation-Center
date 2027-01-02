@echo off
cd /d "%~dp0"

echo Starting SOC Automation Center...

if not exist ".venv\Scripts\python.exe" (
    echo Creating virtual environment...
    py -m venv .venv
    if errorlevel 1 (
        echo ERROR: Could not create virtual environment.
        pause
        exit /b 1
    )
)

echo Installing required packages...
".venv\Scripts\python.exe" -m pip install -r requirements.txt

if errorlevel 1 (
    echo ERROR: Package installation failed.
    pause
    exit /b 1
)

echo Starting Flask application...
".venv\Scripts\python.exe" app.py

pause

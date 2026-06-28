@echo off
setlocal

echo ================================================
echo  Session Management and Hijacking Prevention
echo ================================================
echo.

:: Check Python
python --version >nul 2>&1
if errorlevel 1 (
    echo [ERROR] Python not found. Download from https://python.org
    pause
    exit /b 1
)

:: Create virtual environment if missing
if not exist ".venv\Scripts\python.exe" (
    echo Creating virtual environment...
    python -m venv .venv
)

:: Activate virtual environment
echo Activating virtual environment...
call .venv\Scripts\activate.bat

:: Create logs directory
if not exist logs mkdir logs

:: Install deps
echo Installing dependencies...
python -m pip install --upgrade pip --quiet --disable-pip-version-check
python -m pip install -r requirements.txt --quiet

:: Run
echo.
echo Starting server at http://127.0.0.1:5000
echo Press Ctrl+C to stop.
echo.

python app.py

:: Deactivate virtual environment
call deactivate

pause
endlocal
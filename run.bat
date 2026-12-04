@echo off
setlocal enabledelayedexpansion

set "DIR=%~dp0"
set "PYTHON=%DIR%.venv\Scripts\python.exe"
set "PYTEST=%DIR%.venv\Scripts\pytest.exe"

if not exist "%PYTHON%" (
    echo ERROR: Virtual environment not found at "%DIR%.venv"
    echo.
    echo Set it up once in Command Prompt or PowerShell:
    echo   py -3 -m venv .venv
    echo   .venv\Scripts\pip install -r requirements.txt
    exit /b 1
)

set "CMD=%~1"
if "%CMD%"=="" set "CMD=dashboard"
set "PORT=%~2"
if "%PORT%"=="" set "PORT=8000"

if /i "%CMD%"=="dashboard" goto :run_dash
if /i "%CMD%"=="dash" goto :run_dash
if /i "%CMD%"=="web" goto :run_dash
if /i "%CMD%"=="live" goto :run_live
if /i "%CMD%"=="verify" goto :run_verify
if /i "%CMD%"=="check" goto :run_verify
if /i "%CMD%"=="demo" goto :run_demo
if /i "%CMD%"=="replay" goto :run_demo
if /i "%CMD%"=="test" goto :run_test
if /i "%CMD%"=="help" goto :usage
if /i "%CMD%"=="-h" goto :usage
if /i "%CMD%"=="--help" goto :usage

:usage
echo Usage: run.bat [dashboard^|live^|verify^|demo^|test] [port]
exit /b 0

:run_dash
net session >nul 2>&1
if errorlevel 1 (
    echo [NOTE] Running without Administrator privileges.
    echo        For REAL live NIC packet capture on Windows, right-click Command Prompt
    echo        and choose "Run as Administrator", then run: run.bat dashboard %PORT%
)
echo Starting XRL-IDARS Dashboard (Unified Cross-Dataset Model) at http://127.0.0.1:%PORT% ...
"%PYTHON%" "%DIR%dashboard\server.py" %PORT% --benchmark unified
exit /b %errorlevel%

:run_live
net session >nul 2>&1
if errorlevel 1 (
    echo [ERROR] Live capture on Windows requires an Administrator Command Prompt.
    echo         Right-click Command Prompt -> "Run as Administrator" and re-run.
    exit /b 1
)
echo Starting XRL-IDARS Live Capture Dashboard (Unified Cross-Dataset Model) at http://127.0.0.1:%PORT% ...
"%PYTHON%" "%DIR%dashboard\server.py" %PORT% --live --benchmark unified
exit /b %errorlevel%

:run_verify
echo Running fresh-clone exhibition verification...
"%PYTHON%" "%DIR%scripts\verify_fresh_clone_exhibition.py"
exit /b %errorlevel%

:run_demo
echo Running PCAP replay demo...
"%PYTHON%" "%DIR%scripts\demo\run_replay_demo.py"
exit /b %errorlevel%

:run_test
echo Running test suite...
"%PYTEST%" -q
exit /b %errorlevel%

@echo off
setlocal EnableExtensions EnableDelayedExpansion
title SAnalyzer
cd /d "%~dp0"

rem ---- Locate a supported Python 3 interpreter -------------------------
set "PY="
where py >nul 2>nul
if %errorlevel%==0 (
  py -3 -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 7) else 1)" >nul 2>nul
  if !errorlevel!==0 set "PY=py -3"
)
if not defined PY (
  where python >nul 2>nul
  if %errorlevel%==0 (
    python -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 7) else 1)" >nul 2>nul
    if !errorlevel!==0 set "PY=python"
  )
)
if not defined PY (
  echo [SAnalyzer] No supported Python 3.7+ interpreter was found.
  echo [SAnalyzer] Install Python 3 from https://www.python.org/ and re-run run.bat.
  pause
  exit /b 1
)

rem ---- Optional local virtual environment (no network access needed) ----
if exist "%~dp0.venv\Scripts\python.exe" (
  set "PY=%~dp0.venv\Scripts\python.exe"
) else (
  if not exist "%~dp0.venv" (
    %PY% -m venv "%~dp0.venv" >nul 2>nul
    if exist "%~dp0.venv\Scripts\python.exe" set "PY=%~dp0.venv\Scripts\python.exe"
  )
)

rem ---- Pick a free loopback port and a per-launch nonce ---------------
for /f "usebackq delims=" %%p in (`%PY% -c "import socket;s=socket.socket();s.bind(('127.0.0.1',0));print(s.getsockname()[1]);s.close()"`) do set "PORT=%%p"
for /f "usebackq delims=" %%n in (`%PY% -c "import secrets;print(secrets.token_urlsafe(24))"`) do set "NONCE=%%n"
if not defined PORT set "PORT=8765"
if not defined NONCE set "NONCE=local"

rem ---- Start the server; it opens the browser at the nonce URL -------
%PY% server.py --port %PORT% --nonce %NONCE% --open
set "RC=%errorlevel%"
if not "%RC%"=="0" (
  echo.
  echo [SAnalyzer] Server exited with code %RC%. See the message above.
  pause
)
endlocal

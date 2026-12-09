@echo off
setlocal
cd /d "%~dp0.." || (echo Cannot change to repo root. & pause & exit /b 1)
set "PY="
where python >nul 2>nul && set "PY=python"
if not defined PY where py >nul 2>nul && set "PY=py"
if not defined PY (
  echo Python was not found. Install Python 3 and try again.
  pause
  exit /b 1
)
echo Serving http://127.0.0.1:8000/site/ - press Ctrl+C to stop.
start "" http://127.0.0.1:8000/site/
%PY% -m http.server 8000 --bind 127.0.0.1 --directory .
if errorlevel 1 (
  echo Server exited with an error. Is port 8000 already in use?
  pause
  exit /b 1
)

@echo off
setlocal
where py.exe >nul 2>&1
if errorlevel 1 (
  python.exe -I "%~dp0assistant.py"
) else (
  py.exe -3 -I "%~dp0assistant.py"
)
if errorlevel 1 echo Check that Python 3.10 or newer is installed.
pause

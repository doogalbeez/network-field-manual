@echo off
setlocal EnableExtensions DisableDelayedExpansion
set "ps=%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"
if not exist "%ps%" (
  echo Windows PowerShell is missing. Build on a Windows PC or run Field.cmd offline.
  exit /b 1
)
if not exist "%~dp0Get-NetKit.ps1" (
  echo Extract the complete NetKit folder before running this launcher.
  pause
  exit /b 1
)
if "%~1"=="" (
  "%ps%" -NoLogo -NoProfile -ExecutionPolicy RemoteSigned -File "%~dp0Get-NetKit.ps1" -Root "%~dp0." -Menu
) else (
  "%ps%" -NoLogo -NoProfile -ExecutionPolicy RemoteSigned -File "%~dp0Get-NetKit.ps1" %*
)
set "rc=%errorlevel%"
if not "%rc%"=="0" echo NetKit exited with code %rc%. Review the messages above.
if "%~1"=="" pause
exit /b %rc%

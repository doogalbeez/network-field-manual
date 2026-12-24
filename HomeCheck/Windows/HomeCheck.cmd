@echo off
rem HomeCheck for Windows. Double-click for a menu, or pass options: HomeCheck.cmd -Only dns,upnp
setlocal EnableExtensions DisableDelayedExpansion
set "ps=%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"
set "script=%~dp0HomeCheck.ps1"
if not exist "%script%" goto missing
if not "%~1"=="" goto direct

:menu
echo.
echo   HOMECHECK    Read-only. It changes nothing.
echo.
echo     1   Check this network           Start here, on your main network
echo     2   Check from guest Wi-Fi       Join the guest or IoT Wi-Fi first
echo     3   Lag while the line is busy   Uses up to 130 MB of data
echo     R   Open the reports folder
echo     Q   Quit
echo.
"%SystemRoot%\System32\choice.exe" /c 123RQ /n /m "Choose: "
if errorlevel 5 exit /b 0
if errorlevel 4 goto reports
if errorlevel 3 goto lag
if errorlevel 2 goto guest
if errorlevel 1 goto normal
exit /b 0

:normal
call :run
goto pause

:guest
call :run -Guest
goto pause

:lag
call :run -Only bufferbloat
goto pause

:reports
if exist "%~dp0reports\" (start "" "%~dp0reports") else echo No reports yet. Press 1 first.
goto menu

:pause
echo.
pause
goto menu

:direct
call :run %*
exit /b %errorlevel%

rem Bypass applies to this one run, so a downloaded copy works without unblocking it first
:run
echo.
"%ps%" -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%script%" %*
exit /b %errorlevel%

:missing
echo HomeCheck.ps1 is not next to this file. Extract the whole ZIP first, then run HomeCheck.cmd again.
pause
exit /b 2

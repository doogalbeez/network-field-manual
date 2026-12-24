@echo off
setlocal EnableExtensions DisableDelayedExpansion
pushd "%~dp0." || exit /b 1
set "PATH=%CD%\Tools\Console\PuTTY;%CD%\Tools\Perf\PsPing;%PATH%"
if exist Tools\Perf\iperf3\ for /r "Tools\Perf\iperf3" %%F in (iperf3.exe) do if exist "%%~fF" set "PATH=%%~dpF;%PATH%"
:menu
cls
echo  NETKIT 4.0.1    /    OFFLINE FIELD DESK
echo.
echo    1   No connectivity      Adapter, addressing, routes and ARP
echo    2   DHCP and DNS         Lease details and lookup tools
echo    3   Slow network         Throughput, latency and path
echo    4   Wi-Fi                Interface and signal
echo    5   Console and USB      Serial ports, drivers and SSH
echo    6   Packet analysis      Connections and capture readiness
echo    7   Save report          Local snapshot to Reports
echo    8   Inventory            Offline HTML and plain text
echo    9   Verify installed     Requires PowerShell
echo    L   Open Network Field Manual and guided triage
echo    T   Browse tools         C  Command prompt       Q  Quit
echo.
if not exist "%SystemRoot%\System32\choice.exe" goto fallback
choice /c 123456789TCLQ /n /m "Select a task: "
if errorlevel 13 goto done
if errorlevel 12 goto manual
if errorlevel 11 goto shell
if errorlevel 10 goto tools
if errorlevel 9 goto verify
if errorlevel 8 goto inventory
if errorlevel 7 goto report
if errorlevel 6 goto capture
if errorlevel 5 goto console
if errorlevel 4 goto wifi
if errorlevel 3 goto perf
if errorlevel 2 goto dns
if errorlevel 1 goto network
goto done
:manual
if exist "index.html" (
  start "" "%CD%\index.html"
) else if exist "..\Manual\index.html" (
  start "" "%CD%\..\Manual\index.html"
) else (
  echo Standalone NetKit. Add Manual beside NetKit, then run option 6 in Get-NetKit.
  goto wait
)
goto menu
:fallback
echo Choice is unavailable. Opening the text guide and command prompt.
type README.txt
type Docs\Field-Guide.txt
"%ComSpec%" /d /k
goto done
:network
ipconfig.exe /all
route.exe print
arp.exe -a
echo Check link, adapter driver and gateway. WinPE sees its own configuration.
call :open Tools\NirSoft\NetworkInterfacesView
goto wait
:dns
ipconfig.exe /all
echo Check the lease and DNS addresses. Try nslookup with a known local name.
call :open Tools\DNS-DHCP\dhcptest
call :open Tools\NirSoft\DNSDataView
goto wait
:perf
echo Use C for the command prompt. Run iperf3 -s on an approved peer.
echo Example client: iperf3 -c 192.168.1.10   Add -R for reverse direction.
echo Replace sample IP with your peer. Check endpoint loss in WinMTR.
call :open Tools\Perf
goto wait
:wifi
netsh.exe wlan show interfaces
echo WinPE needs working WLAN drivers and services.
call :open Tools\NirSoft\WifiInfoView
goto wait
:console
reg.exe query HKLM\HARDWARE\DEVICEMAP\SERIALCOMM
echo Check hardware ID and console speed against equipment documentation.
call :open Tools\Console
call :open Tools\NirSoft\USBDeview
call :open Drivers
call :open Extras
goto wait
:capture
sc.exe query npcap
where.exe pktmon.exe
echo Live capture depends on driver support. Test a saved capture first.
call :open Tools\Perf\TCPView
if exist Apps\WiresharkPortable\ (call :open Apps\WiresharkPortable) else call :open Tools\Capture\Wireshark
goto wait
:report
if not exist Reports\ mkdir Reports
if not exist Reports\ goto failed
set "log=Reports\Network-%RANDOM%-%RANDOM%.txt"
if exist "%log%" goto failed
call :snapshot >"%log%" 2>&1
if not exist "%log%" goto failed
echo Review "%log%" for missing commands. Contains sensitive network details.
goto wait
:failed
echo Check USB free space and write access.
goto wait
:inventory
if exist Docs\Inventory.html start "" "%CD%\Docs\Inventory.html"
if exist Docs\Field-Guide.txt (type Docs\Field-Guide.txt) else type README.txt
goto wait
:verify
call ".\Get-NetKit.cmd" -Root "." -Verify -Profile Installed
goto wait
:tools
call :open Tools
goto wait
:shell
echo Type exit to return. Try where iperf3 or where psping64.
"%ComSpec%" /d /k
goto menu
:open
if not exist "%~1\" (
  echo Not present: %~1
  exit /b 0
)
if exist "%SystemRoot%\explorer.exe" (start "" "%SystemRoot%\explorer.exe" "%CD%\%~1") else dir /b "%~1"
exit /b 0
:snapshot
echo %DATE% %TIME%   %COMPUTERNAME%
ipconfig.exe /all
route.exe print
arp.exe -a
netstat.exe -ano
netsh.exe wlan show interfaces
exit /b 0
:wait
pause
goto menu
:done
popd
exit /b 0

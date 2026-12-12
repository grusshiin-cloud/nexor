@echo off
setlocal
rem Downloads the latest NEXOR installer from GitHub Releases and runs it.
rem Use this if you downloaded the source ZIP (Code -> Download ZIP).
set "URL=https://github.com/grusshiin-cloud/nexor/releases/latest/download/NEXOR-Setup.exe"
set "OUT=%~dp0NEXOR-Setup.exe"

echo.
echo   NEXOR: downloading the installer...
echo   %URL%
echo.

powershell -NoProfile -ExecutionPolicy Bypass -Command "try { [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 } catch {}; Invoke-WebRequest -Uri '%URL%' -OutFile '%OUT%' -UseBasicParsing"

if not exist "%OUT%" goto fail
if defined NEXOR_TEST (echo   Test mode: installer downloaded. & exit /b 0)

powershell -NoProfile -ExecutionPolicy Bypass -Command "Unblock-File -LiteralPath '%OUT%'; Start-Process -FilePath '%OUT%'"
exit /b 0

:fail
echo.
echo   Could not download the installer.
echo   Open this link in a browser and download NEXOR-Setup.exe:
echo   %URL%
echo.
pause
exit /b 1

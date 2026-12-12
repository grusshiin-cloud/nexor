@echo off
setlocal
rem NEXOR: runs the installer and removes the "downloaded from the internet" mark first,
rem so SmartScreen ("Windows protected your PC") does not appear.
rem If the setup is not next to this file (e.g. you downloaded the source ZIP),
rem it is downloaded from GitHub Releases automatically.
set "SETUP="
for /f "delims=" %%f in ('dir /b /o-d "%~dp0NEXOR-Setup*.exe" 2^>nul') do (
  if not defined SETUP set "SETUP=%~dp0%%f"
)
if not defined SETUP goto download
goto run

:download
set "URL=https://github.com/grusshiin-cloud/nexor/releases/latest/download/NEXOR-Setup.exe"
set "SETUP=%~dp0NEXOR-Setup.exe"
echo.
echo   Installer not found next to this file - downloading it from GitHub...
echo   %URL%
echo.
powershell -NoProfile -ExecutionPolicy Bypass -Command "try { [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 } catch {}; Invoke-WebRequest -Uri '%URL%' -OutFile '%SETUP%' -UseBasicParsing"
if not exist "%SETUP%" goto fail
if defined NEXOR_TEST (echo   Test mode: installer downloaded. & exit /b 0)

:run
powershell -NoProfile -ExecutionPolicy Bypass -Command "Unblock-File -LiteralPath '%SETUP%'; Start-Process -FilePath '%SETUP%'"
exit /b 0

:fail
echo.
echo   Could not download the installer. Open the link in a browser:
echo   %URL%
echo.
pause
exit /b 1

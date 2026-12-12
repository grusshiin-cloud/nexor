@echo off
setlocal
rem NEXOR: runs the installer and removes the "downloaded from the internet" mark first,
rem so SmartScreen ("Windows protected your PC") does not appear.
set "SETUP="
for /f "delims=" %%f in ('dir /b /o-d "%~dp0NEXOR-Setup*.exe" 2^>nul') do (
  if not defined SETUP set "SETUP=%~dp0%%f"
)
if not defined SETUP (
  echo NEXOR-Setup.exe not found next to this file.
  echo Put this file into the same folder as the installer and run it again.
  pause
  exit /b 1
)
powershell -NoProfile -ExecutionPolicy Bypass -Command "Unblock-File -LiteralPath '%SETUP%'; Start-Process -FilePath '%SETUP%'"

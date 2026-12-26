@echo off
setlocal
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%~dp0Generate.ps1" -CheckLinks %*
set "genstatus=%ERRORLEVEL%"
echo.
pause
exit /b %genstatus%

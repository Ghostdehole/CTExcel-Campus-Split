@echo off
setlocal
"%SystemRoot%\System32\ipconfig.exe" /flushdns
set "status=%ERRORLEVEL%"
if "%status%"=="0" (
  echo Reload the affected browser tab with Ctrl+F5.
) else (
  echo DNS refresh failed. Check the Windows message above.
)
pause
exit /b %status%

@echo off
setlocal

set "LOGFILE=C:\Program Files (x86)\ossec-agent\active-responses.log"

powershell.exe -ExecutionPolicy Bypass -NoProfile -File "%~dp0remediate-certutil.ps1" -AlertJson "%1"

if %errorlevel% neq 0 (
    echo [%date% %time%] ERROR: remediate-certutil.ps1 exited with code %errorlevel% >> "%LOGFILE%"
    exit /b %errorlevel%
)

exit /b 0

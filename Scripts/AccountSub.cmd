@echo off
setlocal
if not "%~1"=="" (
    node "%~dp0AccountSub.mjs" %*
    exit /b %errorlevel%
)
node "%~dp0AccountSub.mjs" --web
pause
endlocal

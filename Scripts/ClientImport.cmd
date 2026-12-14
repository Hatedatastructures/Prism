@echo off
setlocal
set "image=%~dp0..\build\Prism-Mihomo.png"
if exist "%image%.pending" (
    node "%~dp0ClientImport.mjs" --activate "%image%"
) else (
    node "%~dp0ClientImport.mjs"
)
pause
endlocal

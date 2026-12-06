@echo off
setlocal
cd /d "%~dp0"

where java >nul 2>&1
if errorlevel 1 (
    echo Java est introuvable dans le PATH.
    pause
    exit /b 1
)

if not exist coffre-serveur.jar (
    call build_executables.bat
    if errorlevel 1 exit /b 1
)

java -jar coffre-serveur.jar %*
pause

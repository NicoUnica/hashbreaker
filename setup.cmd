@echo off
setlocal EnableExtensions DisableDelayedExpansion
set "INSTALL_DIR=%~dp0"
set "NO_LAUNCH="
set "NO_PAUSE="
set "DISPLAY_MODE="

:arguments
if "%~1"=="" goto prepare
if /i "%~1"=="--no-launch" (
    set "NO_LAUNCH=-NoLaunch"
    shift /1
    goto arguments
)
if /i "%~1"=="--no-pause" (
    set "NO_PAUSE=1"
    shift /1
    goto arguments
)
if /i "%~1"=="--compatible" (
    set "DISPLAY_MODE=-Compatible"
    shift /1
    goto arguments
)
echo Uso: setup.cmd [--compatible] [--no-launch] [--no-pause]
set "STATUS=2"
goto failed

:prepare
if not exist "%INSTALL_DIR%setup.ps1" (
    echo Falta setup.ps1. Extrae o descarga toda la carpeta de HashBreaker antes de abrir setup.cmd.
    set "STATUS=1"
    goto failed
)
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%INSTALL_DIR%setup.ps1" %NO_LAUNCH% %DISPLAY_MODE%
set "STATUS=%errorlevel%"
if "%STATUS%"=="0" exit /b 0

:failed
echo.
echo La preparacion de HashBreaker no ha terminado. Revisa el mensaje anterior.
if not defined NO_PAUSE pause
exit /b %STATUS%

@echo off
setlocal enabledelayedexpansion
cd /d "%~dp0"

if "%PID_FILE%"=="" set "PID_FILE=%~dp0cf-edge-standalone.pid"
if "%LOG_FILE%"=="" set "LOG_FILE=%~dp0cf-edge-standalone.log"

set "BIN="
for %%P in (
  "%~dp0cf-edge-standalone.exe"
  "%~dp0target\release\cf-edge-standalone.exe"
  "%~dp0target\x86_64-pc-windows-gnu\release\cf-edge-standalone.exe"
  "%~dp0target\debug\cf-edge-standalone.exe"
) do (
  if exist %%P (
    set "BIN=%%~P"
    goto :found
  )
)

where cf-edge-standalone.exe >nul 2>nul
if %errorlevel%==0 (
  set "BIN=cf-edge-standalone.exe"
  goto :found
)

echo Error: cf-edge-standalone.exe not found. Build it with "cargo build --release" first.
exit /b 1

:found
set "ACTION=%~1"
if "%ACTION%"=="" set "ACTION=status"

if /i "%ACTION%"=="logs" (
  if not exist "%LOG_FILE%" (
    echo Log file not found: %LOG_FILE%
    exit /b 1
  )
  powershell -NoProfile -Command "Get-Content -Path '%LOG_FILE%' -Tail 50"
  exit /b %errorlevel%
)

shift
set "EXTRA_ARGS="
:collect_args
if "%~1"=="" goto :run_cmd
set "EXTRA_ARGS=!EXTRA_ARGS! "%~1""
shift
goto :collect_args

:run_cmd
"%BIN%" %ACTION% --pid-file "%PID_FILE%" --log-file "%LOG_FILE%" %EXTRA_ARGS%
exit /b %errorlevel%

@echo off
setlocal
cd /d "%~dp0"
where node >nul 2>nul
if errorlevel 1 (
  echo Instale Node.js 26.9 ou mais recente.
  pause
  exit /b 1
)
if not exist "node_modules\electron\cli.js" (
  echo Execute npm ci nesta pasta antes de abrir o aplicativo.
  pause
  exit /b 1
)
set ELECTRON_RUN_AS_NODE=
call npm run desktop
if errorlevel 1 pause

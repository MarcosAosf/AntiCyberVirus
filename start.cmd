@echo off
setlocal
cd /d "%~dp0"
where node >nul 2>nul
if errorlevel 1 (
  echo Node.js nao foi encontrado. Instale Node.js 26.9 ou mais recente.
  pause
  exit /b 1
)
node server.mjs
pause

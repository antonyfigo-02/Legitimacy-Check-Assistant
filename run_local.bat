@echo off
title IDGuard Full-Stack Local Launcher
echo =================================================================
echo        IDGuard AI Cybersecurity Platform - Local Launcher
echo =================================================================
echo.

cd /d "%~dp0"

echo [1/4] Checking MySQL Database Service...
sc query MySQL80 | find "RUNNING" >nul
if %ERRORLEVEL% equ 0 (
    echo     [OK] MySQL80 service is active and running.
) else (
    echo     [*] Starting MySQL80 Windows Service...
    net start MySQL80
)

echo.
echo [2/4] Starting Flask Backend Server (Port 5000)...
start "IDGuard Backend (Flask)" cmd /k "cd /d "%~dp0backend" && .venv\Scripts\python.exe run.py"

echo.
echo [3/4] Starting Vite Frontend Server (Port 5173)...
start "IDGuard Frontend (Vite)" cmd /k "cd /d "%~dp0frontend" && npm run dev"

echo.
echo [4/4] Waiting for services to initialize...
timeout /t 3 /nobreak >nul

echo.
echo =================================================================
echo  IDGuard is now running locally!
echo.
echo  Frontend URL: http://localhost:5173
echo  Backend API:  http://127.0.0.1:5000
echo  API Health:   http://127.0.0.1:5000/api/health
echo =================================================================
echo.
echo Opening browser to http://localhost:5173 ...
start http://localhost:5173

pause


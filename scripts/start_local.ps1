<#
.SYNOPSIS
    IDGuard Local Full-Stack Startup Script
.DESCRIPTION
    Launches MySQL verification, Flask Backend, and Vite Frontend locally.
#>

$ProjectRoot = Split-Path -Parent $PSScriptRoot
Set-Location $ProjectRoot

Write-Host "=================================================================" -ForegroundColor Cyan
Write-Host "       IDGuard AI Cybersecurity Platform - Local Launcher        " -ForegroundColor Cyan
Write-Host "=================================================================" -ForegroundColor Cyan
Write-Host ""

# 1. Verify MySQL Service
Write-Host "[1/3] Verifying MySQL Database..." -ForegroundColor Yellow
$mysql = Get-Service -Name MySQL80 -ErrorAction SilentlyContinue
if ($mysql -and $mysql.Status -eq 'Running') {
    Write-Host "    [OK] MySQL80 service is active and running on port 3306." -ForegroundColor Green
} else {
    Write-Host "    [*] Starting MySQL80 service..." -ForegroundColor Yellow
    Start-Service -Name MySQL80 -ErrorAction SilentlyContinue
}

# 2. Launch Backend in new window
Write-Host "[2/3] Launching Flask Backend Server on port 5000..." -ForegroundColor Yellow
Start-Process powershell -ArgumentList "-NoExit", "-Command", "cd '$ProjectRoot\backend'; .venv\Scripts\python run.py"

# 3. Launch Frontend in new window
Write-Host "[3/3] Launching React Vite Frontend Server on port 5173..." -ForegroundColor Yellow
Start-Process powershell -ArgumentList "-NoExit", "-Command", "cd '$ProjectRoot\frontend'; npm run dev"

Start-Sleep -Seconds 3

Write-Host ""
Write-Host "=================================================================" -ForegroundColor Green
Write-Host " IDGuard is running locally!" -ForegroundColor Green
Write-Host "  Frontend URL: http://localhost:5173" -ForegroundColor Cyan
Write-Host "  Backend API:  http://127.0.0.1:5000" -ForegroundColor Cyan
Write-Host "  Health Probe: http://127.0.0.1:5000/api/health" -ForegroundColor Cyan
Write-Host "=================================================================" -ForegroundColor Green
Write-Host ""

Start-Process "http://localhost:5173"


@echo off
setlocal
title SentinelFlow - Keep this window open
cd /d "%~dp0"
echo Starting SentinelFlow. Keep this window open while using the dashboard.
if exist ".venv\Scripts\python.exe" (
    ".venv\Scripts\python.exe" app.py --open
) else (
    python app.py --open
)
if errorlevel 1 pause

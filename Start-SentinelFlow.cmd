@echo off
setlocal
title SentinelFlow - Keep this window open
cd /d "%~dp0"
echo Starting SentinelFlow. Keep this window open while using the dashboard.
python app.py --open
if errorlevel 1 pause

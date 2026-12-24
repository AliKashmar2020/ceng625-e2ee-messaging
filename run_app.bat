@echo off
REM Double-click this file to start the E2EE Messaging app (Windows).
cd /d "%~dp0"
title CENG625 - E2EE Messaging
python src\gui.py
if errorlevel 1 (
    echo.
    echo The app could not start. Check that Python and the cryptography library are installed:
    echo     pip install -r requirements.txt
    pause
)

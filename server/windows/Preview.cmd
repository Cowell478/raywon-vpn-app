@echo off
cd /d "%~dp0" || exit /b 1
runtime\python.exe console.py preview
pause

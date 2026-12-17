@echo off
title Database Admin Portal Server
echo Starting the DBA Dashboard...

:: This line makes sure it runs in the exact folder where the bat file is located
cd /d "%~dp0"

:: Use UTF-8 mode so Python's console output (emoji/status text) cannot crash
set PYTHONUTF8=1

:: Use the Windows Python launcher (py) because "python" may hit the Microsoft Store stub
py -3 app.py

pause

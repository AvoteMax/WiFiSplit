@echo off
rem WiFiSplit installer. Right-click this file and choose "Run as administrator".
rem (One admin approval is needed: routes, the startup task and the connection priority.)
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0install.ps1"
pause

@echo off
node "%~dp0nodekiller.js" %*
if errorlevel 1 if "%~1"=="" pause

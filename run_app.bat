@echo off
rem Launch CallTrace (no console window). Files dropped on this .bat are opened.
cd /d "%~dp0"
set "PYW=%LocalAppData%\Python\bin\pythonw.exe"
if exist "%PYW%" goto run
set "PYW=%LocalAppData%\Python\pythoncore-3.14-64\pythonw.exe"
if exist "%PYW%" goto run
start "" pyw "%~dp0calltrace.py" %*
exit /b

:run
start "" "%PYW%" "%~dp0calltrace.py" %*

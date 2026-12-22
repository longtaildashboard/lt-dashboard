@echo off
title Long Tail Dashboard - local preview
rem Builds the dashboard from a folder of Long Tail SAP exports and opens it at http://localhost:8765
rem Drag a folder onto this file, or run it and type the folder. Data stays on this PC (_local_store).
where py >nul 2>nul || (echo Python launcher "py" not found. & pause & exit /b 1)
set "FOLDER=%~1"
if "%FOLDER%"=="" set /p FOLDER=Folder with the exports (Enter = skip, just open what is loaded):
set /p DASH_PASSWORD=Password for the local copy:
cd /d "%~dp0pipeline"
if not "%FOLDER%"=="" py run.py folder ..\_local_store "%FOLDER%" || (pause & exit /b 1)
py assemble.py ..\_local_store ..\_site || (pause & exit /b 1)
start "" http://localhost:8765/
echo Close this window to stop the preview.
py -m http.server 8765 --directory ..\_site

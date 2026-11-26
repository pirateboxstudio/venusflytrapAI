@echo off
setlocal
py -3 -c "import sys; sys.exit(0 if sys.version_info >= (3,9) else 1)" >nul 2>&1
if errorlevel 1 (
  echo Python 3.9 or newer and the Python launcher are required.
  echo Install Python from https://www.python.org/downloads/windows/ and try again.
  pause
  exit /b 1
)
py -3 "%~dp0installer\install.py"
if errorlevel 1 (
  pause
  exit /b 1
)
echo Installation complete.
echo Folder: %LOCALAPPDATA%\DeviceWatch
echo Open that folder and double-click "Start Device Watch.cmd", or use the "Device Watch" shortcut on your Desktop.
explorer "%LOCALAPPDATA%\DeviceWatch"
pause

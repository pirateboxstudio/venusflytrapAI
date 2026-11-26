@echo off
setlocal
cd /d "%~dp0"
echo Starting the monitoring agent.
echo Administrator rights are required for Windows sign-in logs and firewall actions.
if exist "runtime\python.exe" (
  "runtime\python.exe" agent\agent.py --server http://127.0.0.1:8765 --token-file token.txt
) else (
  py -3 agent\agent.py --server http://127.0.0.1:8765 --token-file token.txt
)
if errorlevel 1 pause

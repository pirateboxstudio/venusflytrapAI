@echo off
schtasks /Delete /TN "Device Watch Agent" /F
echo If the task was removed, monitoring will no longer start automatically.
pause

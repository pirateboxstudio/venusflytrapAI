"""Install Device Watch for the current user without overwriting their data."""
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys

SOURCE = Path(__file__).resolve().parent.parent


def install(destination):
    destination = Path(destination).expanduser().resolve()
    if destination == SOURCE:
        raise ValueError('Installation directory must differ from the source directory')
    destination.mkdir(parents=True, exist_ok=True)
    (destination / 'static').mkdir(exist_ok=True)
    (destination / 'agent').mkdir(exist_ok=True)
    for name in ('server.py', 'launch.py', 'detection.py'):
        shutil.copy2(SOURCE / name, destination / name)
    for name in ('agent.py', 'collect.ps1'):
        shutil.copy2(SOURCE / 'agent' / name, destination / 'agent' / name)
    for name in ('index.html', 'app.js', 'style.css', 'manifest.webmanifest', 'sw.js', 'icon.svg'):
        shutil.copy2(SOURCE / 'static' / name, destination / 'static' / name)
    token_path = destination / 'token.txt'
    try:
        with token_path.open('x', encoding='utf-8') as file:
            file.write(secrets.token_urlsafe(32) + '\n')
        try:
            token_path.chmod(0o600)
        except OSError:
            pass
    except FileExistsError:
        if len(token_path.read_text(encoding='utf-8').strip()) < 32:
            raise ValueError('Existing token.txt is invalid; repair it before reinstalling')
    launcher = destination / 'Start Device Watch.cmd'
    launcher.write_text(
        '@echo off\r\ncd /d "%~dp0"\r\npy -3 launch.py\r\nif errorlevel 1 pause\r\n', encoding='utf-8', newline='')
    (destination / 'Start Device Watch Agent.cmd').write_text(
        '@echo off\r\ncd /d "%~dp0"\r\n'
        'echo Starting the monitoring agent. Administrator rights are needed for sign-in logs.\r\n'
        'py -3 agent\\agent.py --server http://127.0.0.1:8765 --token-file token.txt\r\n'
        'if errorlevel 1 pause\r\n', encoding='utf-8', newline='')
    (destination / 'Install Agent Autostart.cmd').write_text(
        '@echo off\r\ncd /d "%~dp0"\r\n'
        'net session >nul 2>&1\r\n'
        'if errorlevel 1 (\r\n'
        '  echo Run this file as administrator to install the at-logon monitoring task.\r\n'
        '  pause\r\n  exit /b 1\r\n)\r\n'
        'powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0install_autostart.ps1"\r\n'
        'pause\r\n', encoding='utf-8', newline='')
    (destination / 'Remove Agent Autostart.cmd').write_text(
        '@echo off\r\n'
        'schtasks /Delete /TN "Device Watch Agent" /F\r\n'
        'echo If the task was removed, monitoring will no longer start automatically.\r\npause\r\n',
        encoding='utf-8', newline='')
    (destination / 'install_autostart.ps1').write_text(
        "$ErrorActionPreference = 'Stop'\n"
        "$launcher = Join-Path $PSScriptRoot 'Start Device Watch Agent.cmd'\n"
        "$action = New-ScheduledTaskAction -Execute 'cmd.exe' -Argument ('/c \"\"{0}\"\"' -f $launcher)\n"
        "$trigger = New-ScheduledTaskTrigger -AtLogOn\n"
        "Register-ScheduledTask -TaskName 'Device Watch Agent' -Action $action -Trigger $trigger "
        "-RunLevel Highest -Force | Out-Null\n"
        "Write-Host 'Autostart installed. The agent will run at every sign-in with elevated rights.'\n",
        encoding='utf-8', newline='')
    if os.name == 'nt':
        create_desktop_shortcut(launcher)
    return destination


def create_desktop_shortcut(launcher):
    """Best-effort desktop shortcut so the install is easy to find later."""
    script = (
        "$s=(New-Object -ComObject WScript.Shell).CreateShortcut("
        f"'{Path.home() / 'Desktop' / 'Device Watch.lnk'}');"
        f"$s.TargetPath='{launcher}';$s.WorkingDirectory='{launcher.parent}';$s.Save()"
    )
    try:
        subprocess.run(
            ['powershell', '-NoProfile', '-NonInteractive', '-Command', script],
            check=True, capture_output=True, timeout=30,
        )
    except (OSError, subprocess.SubprocessError):
        pass


def main():
    if len(sys.argv) > 2:
        raise SystemExit('Usage: python install.py [destination]')
    default = Path(os.environ.get('LOCALAPPDATA', Path.home())) / 'DeviceWatch'
    try:
        destination = install(sys.argv[1] if len(sys.argv) == 2 else default)
    except (OSError, ValueError) as exc:
        raise SystemExit(f'Installation failed: {exc}')
    print(f'Installed to {destination}')
    print('Open "Start Device Watch.cmd" in that folder, or the "Device Watch" desktop shortcut.')


if __name__ == '__main__':
    main()

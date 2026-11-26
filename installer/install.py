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
    for name in ('Start Device Watch.cmd', 'Start Device Watch Agent.cmd',
                 'Install Agent Autostart.cmd', 'Remove Agent Autostart.cmd', 'install_autostart.ps1'):
        text = (SOURCE / 'installer' / 'templates' / name).read_text(encoding='utf-8')
        (destination / name).write_text(text.replace('\n', '\r\n'), encoding='utf-8', newline='')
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

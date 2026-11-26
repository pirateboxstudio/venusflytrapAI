"""Start the local server using the installation's persistent token."""
import os
from pathlib import Path
import sys
import threading
import webbrowser

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
import server


def main():
    root = Path(__file__).resolve().parent
    token = (root / 'token.txt').read_text(encoding='utf-8').strip()
    if len(token) < 32:
        raise SystemExit('Invalid token.txt; expected a token of at least 32 characters.')
    server.TOKEN = token
    server.AGENT_TOKEN = os.environ.get('WATCH_AGENT_TOKEN') or token
    server.DB = str(root / 'watch.sqlite3')
    # Keep the bundled launcher local-only. Use a separately configured server
    # and HTTPS proxy or VPN for access from other devices.
    os.environ['WATCH_HOST'] = '127.0.0.1'
    os.environ['WATCH_PORT'] = '8765'
    print('Device Watch token (keep private):', token, flush=True)
    print('Keep this window open while using Device Watch. Press Ctrl+C to stop.', flush=True)
    timer = threading.Timer(1.0, lambda: webbrowser.open('http://127.0.0.1:8765'))
    timer.daemon = True
    timer.start()
    try:
        server.main()
    except KeyboardInterrupt:
        print('\nDevice Watch stopped.')


if __name__ == '__main__':
    main()

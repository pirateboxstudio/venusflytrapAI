"""Create the persistent token and database after the Windows installer copies files."""
import secrets
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
import server


def main():
    token_path = ROOT / 'token.txt'
    if not token_path.exists():
        token_path.write_text(secrets.token_urlsafe(32) + '\n', encoding='utf-8')
        try:
            token_path.chmod(0o600)
        except OSError:
            pass
    (ROOT / 'evidence').mkdir(exist_ok=True)
    server.DB = str(ROOT / 'watch.sqlite3')
    server.init_db()


if __name__ == '__main__':
    main()

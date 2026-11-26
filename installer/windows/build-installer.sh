#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
VERSION="${VERSION:-0.3.1}"
BUILD="$ROOT/installer/windows/build"
PAYLOAD="$BUILD/payload"
OUT="$ROOT/dist/DeviceWatch-Setup-$VERSION.exe"
PYEMBED="${PYEMBED_ZIP:-$ROOT/.toolchain/pyembed.zip}"
MAKENSIS="${MAKENSIS:-$(command -v makensis || true)}"
NSISDIR="${NSISDIR:-$ROOT/.toolchain/nsis/usr/share/nsis}"

if [ -z "$MAKENSIS" ] && [ -x "$ROOT/.toolchain/nsis/usr/bin/makensis" ]; then
  MAKENSIS="$ROOT/.toolchain/nsis/usr/bin/makensis"
fi
if [ -z "$MAKENSIS" ] || [ ! -x "$MAKENSIS" ]; then
  echo "makensis (NSIS) is required. Set MAKENSIS or install nsis." >&2
  exit 1
fi
if [ ! -f "$PYEMBED" ]; then
  echo "Downloading Python 3.11 embeddable runtime..."
  mkdir -p "$(dirname "$PYEMBED")"
  curl -fsSL -o "$PYEMBED" "https://www.python.org/ftp/python/3.11.9/python-3.11.9-embed-amd64.zip"
fi

rm -rf "$BUILD"
mkdir -p "$PAYLOAD" "$ROOT/dist"
cp "$ROOT/server.py" "$ROOT/launch.py" "$ROOT/detection.py" "$ROOT/README.md" "$PAYLOAD/"
cp -R "$ROOT/agent" "$ROOT/static" "$PAYLOAD/"
cp "$ROOT"/installer/templates/*.cmd "$ROOT"/installer/templates/*.ps1 "$PAYLOAD/"
cp "$ROOT/installer/windows-bootstrap.py" "$PAYLOAD/bootstrap.py"
python3 -c "import pathlib,sys; [p.write_bytes(p.read_bytes().replace(b'\\r\\n', b'\\n').replace(b'\\n', b'\\r\\n')) for p in map(pathlib.Path, sys.argv[1:])]" "$PAYLOAD"/*.cmd
if [ -f "$ROOT/dist/DeviceWatchAgent.apk" ]; then
  cp "$ROOT/dist/DeviceWatchAgent.apk" "$PAYLOAD/DeviceWatchAgent.apk"
fi

unzip -q "$PYEMBED" -d "$PAYLOAD/runtime"
PTH="$(find "$PAYLOAD/runtime" -maxdepth 1 -name 'python*._pth' | head -1)"
if [ -z "$PTH" ]; then
  echo "The Python embeddable archive has no ._pth file." >&2
  exit 1
fi
grep -qx '\.\.' "$PTH" || printf '..\n' >> "$PTH"

for required in python.exe _sqlite3.pyd sqlite3.dll; do
  if [ ! -f "$PAYLOAD/runtime/$required" ]; then
    echo "Bundled runtime is missing $required." >&2
    exit 1
  fi
done

(
  cd "$ROOT/installer/windows"
  NSISDIR="$NSISDIR" "$MAKENSIS" -V2 -DVERSION="$VERSION" -DOUTFILE="$OUT" -DPAYLOAD="$PAYLOAD" DeviceWatch.nsi
)

MAGIC="$(od -An -tx1 -N2 "$OUT" | tr -d ' \n')"
if [ "$MAGIC" != "4d5a" ]; then
  echo "Installer output is not a Windows PE executable." >&2
  exit 1
fi
ls -lh "$OUT"
echo "Built $OUT"

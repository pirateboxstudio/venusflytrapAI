#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
SDK="${ANDROID_SDK_ROOT:-${ANDROID_HOME:-$HOME/Android/Sdk}}"
BUILD_TOOLS="${BUILD_TOOLS:-34.0.0}"
BT="$SDK/build-tools/$BUILD_TOOLS"
ANDROID_JAR="$SDK/platforms/android-34/android.jar"
OUT="$ROOT/build"

for tool in "$BT/aapt2" "$BT/d8" "$BT/zipalign" "$BT/apksigner" "$ANDROID_JAR"; do
  if [ ! -e "$tool" ]; then
    echo "Missing $tool. Install SDK platform 34 and build-tools $BUILD_TOOLS." >&2
    exit 1
  fi
done

rm -rf "$OUT"
mkdir -p "$OUT/gen" "$OUT/classes" "$OUT/dex" "$ROOT/dist"

"$BT/aapt2" compile --dir "$ROOT/app/src/main/res" -o "$OUT/resources.zip"
"$BT/aapt2" link \
  -o "$OUT/unsigned.apk" \
  -I "$ANDROID_JAR" \
  --manifest "$ROOT/app/src/main/AndroidManifest.xml" \
  --java "$OUT/gen" \
  --min-sdk-version 26 \
  --target-sdk-version 34 \
  --version-code 1 \
  --version-name 0.1.0 \
  -R "$OUT/resources.zip"

javac -encoding UTF-8 --release 8 -Xlint:-options \
  -classpath "$ANDROID_JAR" -d "$OUT/classes" \
  $(find "$ROOT/app/src/main/java" "$OUT/gen" -name '*.java')

"$BT/d8" --lib "$ANDROID_JAR" --min-api 26 --output "$OUT/dex" \
  $(find "$OUT/classes" -name '*.class')

(cd "$OUT/dex" && zip -q -j "$OUT/unsigned.apk" classes.dex)
"$BT/zipalign" -f 4 "$OUT/unsigned.apk" "$OUT/aligned.apk"

KEYSTORE="$ROOT/keystore/debug.keystore"
if [ ! -f "$KEYSTORE" ]; then
  mkdir -p "$ROOT/keystore"
  keytool -genkeypair -keystore "$KEYSTORE" -storepass android -keypass android \
    -alias devicewatch -keyalg RSA -keysize 2048 -validity 10000 \
    -dname "CN=Device Watch Debug, O=Device Watch, C=US"
fi

"$BT/apksigner" sign --ks "$KEYSTORE" --ks-key-alias devicewatch \
  --ks-pass pass:android --key-pass pass:android \
  --out "$ROOT/dist/DeviceWatchAgent.apk" "$OUT/aligned.apk"
"$BT/apksigner" verify --print-certs "$ROOT/dist/DeviceWatchAgent.apk" | head -5
ls -lh "$ROOT/dist/DeviceWatchAgent.apk"

#!/usr/bin/env bash
set -euo pipefail

if [ "$#" -lt 3 ] || [ "$#" -gt 4 ]; then
  echo "Usage: $0 <publish_dir> <version> <output_zip> [app_parent_dir]" >&2
  exit 1
fi

PUBLISH_DIR="$1"
VERSION="$2"
OUTPUT_ZIP="$3"
APP_PARENT_DIR="${4:-}"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
ICON_PNG="$REPO_ROOT/src/ScanBMC.App/Assets/scanbmc.png"
PLIST_TEMPLATE="$SCRIPT_DIR/Info.plist.template"

if [ ! -f "$PUBLISH_DIR/ScanBMC" ]; then
  echo "Error: missing ScanBMC binary in $PUBLISH_DIR" >&2
  exit 1
fi

TMP_WORK="$(mktemp -d)"
cleanup() {
  rm -rf "$TMP_WORK"
}
trap cleanup EXIT

if [ -n "$APP_PARENT_DIR" ]; then
  mkdir -p "$APP_PARENT_DIR"
  APP_BUNDLE="$APP_PARENT_DIR/ScanBMC.app"
else
  APP_BUNDLE="$TMP_WORK/ScanBMC.app"
fi

rm -rf "$APP_BUNDLE"
mkdir -p "$APP_BUNDLE/Contents/MacOS" "$APP_BUNDLE/Contents/Resources"

cp "$PUBLISH_DIR/ScanBMC" "$APP_BUNDLE/Contents/MacOS/ScanBMC"
chmod +x "$APP_BUNDLE/Contents/MacOS/ScanBMC"

shopt -s nullglob
for dylib in "$PUBLISH_DIR"/*.dylib; do
  cp "$dylib" "$APP_BUNDLE/Contents/MacOS/"
  chmod +x "$APP_BUNDLE/Contents/MacOS/$(basename "$dylib")"
done
shopt -u nullglob

if [ -f "$ICON_PNG" ] && command -v sips >/dev/null 2>&1 && command -v iconutil >/dev/null 2>&1; then
  ICONSET_DIR="$TMP_WORK/ScanBMC.iconset"
  mkdir -p "$ICONSET_DIR"
  sips -z 16 16     "$ICON_PNG" --out "$ICONSET_DIR/icon_16x16.png"      >/dev/null
  sips -z 32 32     "$ICON_PNG" --out "$ICONSET_DIR/icon_16x16@2x.png"   >/dev/null
  sips -z 32 32     "$ICON_PNG" --out "$ICONSET_DIR/icon_32x32.png"      >/dev/null
  sips -z 64 64     "$ICON_PNG" --out "$ICONSET_DIR/icon_32x32@2x.png"   >/dev/null
  sips -z 128 128   "$ICON_PNG" --out "$ICONSET_DIR/icon_128x128.png"    >/dev/null
  sips -z 256 256   "$ICON_PNG" --out "$ICONSET_DIR/icon_128x128@2x.png" >/dev/null
  sips -z 256 256   "$ICON_PNG" --out "$ICONSET_DIR/icon_256x256.png"    >/dev/null
  sips -z 512 512   "$ICON_PNG" --out "$ICONSET_DIR/icon_256x256@2x.png" >/dev/null
  sips -z 512 512   "$ICON_PNG" --out "$ICONSET_DIR/icon_512x512.png"    >/dev/null
  sips -z 1024 1024 "$ICON_PNG" --out "$ICONSET_DIR/icon_512x512@2x.png" >/dev/null
  iconutil -c icns "$ICONSET_DIR" -o "$APP_BUNDLE/Contents/Resources/ScanBMC.icns"
fi

sed "s/{{VERSION}}/${VERSION}/g" "$PLIST_TEMPLATE" > "$APP_BUNDLE/Contents/Info.plist"

codesign --force --deep --sign - "$APP_BUNDLE"

mkdir -p "$(dirname "$OUTPUT_ZIP")"
rm -f "$OUTPUT_ZIP"
ditto -c -k --sequesterRsrc --keepParent "$APP_BUNDLE" "$OUTPUT_ZIP"

echo "Built $OUTPUT_ZIP"

#!/usr/bin/env bash
set -euo pipefail

if [ "$#" -ne 4 ]; then
  echo "Usage: $0 <publish_dir> <version> <arch> <output_tar_gz>" >&2
  exit 1
fi

PUBLISH_DIR="$1"
VERSION="$2"
ARCH="$3"
OUTPUT_TAR="$4"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
ICON_PNG="$REPO_ROOT/src/ScanBMC.App/Assets/scanbmc.png"
DESKTOP_FILE="$SCRIPT_DIR/scanbmc.desktop"

if [ ! -f "$PUBLISH_DIR/ScanBMC" ]; then
  echo "Error: missing ScanBMC binary in $PUBLISH_DIR" >&2
  exit 1
fi

STAGE_PARENT="$(mktemp -d)"
cleanup() {
  rm -rf "$STAGE_PARENT"
}
trap cleanup EXIT

PKG_NAME="ScanBMC-${VERSION}-linux-${ARCH}"
STAGE_DIR="$STAGE_PARENT/$PKG_NAME"
mkdir -p "$STAGE_DIR"

cp "$PUBLISH_DIR/ScanBMC" "$STAGE_DIR/ScanBMC"
chmod +x "$STAGE_DIR/ScanBMC"
cp "$ICON_PNG" "$STAGE_DIR/scanbmc.png"
cp "$DESKTOP_FILE" "$STAGE_DIR/scanbmc.desktop"

mkdir -p "$(dirname "$OUTPUT_TAR")"
rm -f "$OUTPUT_TAR"
tar -czf "$OUTPUT_TAR" -C "$STAGE_PARENT" "$PKG_NAME"

echo "Built $OUTPUT_TAR"

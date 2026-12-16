#!/usr/bin/env bash
# Build the macOS NativeE5Metal.bundle from the e5-patched MaliMetal frontend
# and the native metal2vulkan bridge.  The optional fifth argument is the e5
# PanVK ICD (libvulkan_panfrost.dylib); when present it is embedded next to
# the bundle executable.
#
# Usage:
#   build-metal-plugin.sh <e5-repo> <prepared-e5-sources> <bridge.a> <out-dir> [icd]
set -euo pipefail

E5_REPO="${1:?usage: $0 <e5-repo> <prepared-e5-sources> <bridge.a> <out-dir> [icd]}"
E5_SOURCES="${2:?usage: $0 <e5-repo> <prepared-e5-sources> <bridge.a> <out-dir> [icd]}"
BRIDGE="${3:?usage: $0 <e5-repo> <prepared-e5-sources> <bridge.a> <out-dir> [icd]}"
OUT="${4:?usage: $0 <e5-repo> <prepared-e5-sources> <bridge.a> <out-dir> [icd]}"
ICD="${5:-}"

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PLUGIN_DIR="$HERE/metal"
MALI_METAL="${MALI_METAL:-$E5_SOURCES/mali_metal}"
FRONTEND_DIR="$MALI_METAL/metal-plugin/frontend"
FRONTEND_SRC="$FRONTEND_DIR/NativeBridgeMetalFrontend.mm"
PLUGIN_SRC="$PLUGIN_DIR/NativeE5MetalPlugin.mm"
TARGET="${METAL_PLUGIN_TARGET:-arm64e-apple-macos26.0}"

[ -f "$PLUGIN_SRC" ] || { echo "missing adapted plugin: $PLUGIN_SRC" >&2; exit 1; }
[ -f "$FRONTEND_SRC" ] || { echo "missing e5 frontend: $FRONTEND_SRC" >&2; exit 1; }
[ -f "$BRIDGE" ] || { echo "missing bridge: $BRIDGE" >&2; exit 1; }

# The upstream frontend carries iOS 16.5-SDK compatibility declarations.  The
# macOS 26/27 SDK already defines MTLLanguageVersion3_1 as an enum; redeclaring
# it as a static const breaks the macOS build.  Drop only that outdated copy;
# MTLBindingAccess is a same-type typedef and is harmless.
python3 - "$FRONTEND_SRC" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
old = "static const MTLLanguageVersion MTLLanguageVersion3_1 = (MTLLanguageVersion)((3 << 16) | 1);\n"
if old in s:
    p.write_text(s.replace(old, "", 1))
    print("removed iOS-16.5 MTLLanguageVersion3_1 compatibility declaration")
PY

SDKROOT="$(xcrun --sdk macosx --show-sdk-path)"
CLANGXX="$(xcrun --sdk macosx --find clang++)"
BUNDLE="$OUT/NativeE5Metal.bundle"
rm -rf "$BUNDLE"
mkdir -p "$BUNDLE/Contents/MacOS"

COMMON=(
  -target "$TARGET" -isysroot "$SDKROOT" -O2 -g0 -std=c++17 -fobjc-arc
  -Wall -Wextra -Wno-deprecated-declarations -Wno-unused-parameter
  -Wno-unused-variable -Wno-unused-function -Wno-unused-but-set-variable
  -DNATIVE_E5_KERNEL_CACHE_SYNC=1 -DNATIVE_E5_UI_TRACE=1
  -I"$PLUGIN_DIR" -I"$FRONTEND_DIR" -I"$MALI_METAL/metal-plugin/bridge"
  -I"$E5_REPO/scripts/gpu"
)
LINK=(
  -bundle -Wl,-undefined,dynamic_lookup -Wl,-dead_strip
  -Wl,-adhoc_codesign
)
FRAMEWORKS=(
  -framework Foundation -framework Metal -framework IOSurface
  -framework IOKit -framework CoreFoundation -framework CoreGraphics
  -framework QuartzCore -lobjc -lc++
)

"$CLANGXX" "${COMMON[@]}" "${LINK[@]}" \
  -x objective-c++ "$PLUGIN_SRC" "$FRONTEND_SRC" -x none "$BRIDGE" \
  "${FRAMEWORKS[@]}" -o "$BUNDLE/Contents/MacOS/NativeE5Metal"

cp "$PLUGIN_DIR/Info.plist" "$BUNDLE/Contents/Info.plist"
strip -x "$BUNDLE/Contents/MacOS/NativeE5Metal"
if [ -n "$ICD" ]; then
    [ -f "$ICD" ] || { echo "missing ICD: $ICD" >&2; exit 1; }
    cp "$ICD" "$BUNDLE/Contents/MacOS/libvulkan_panfrost.dylib"
    strip -x "$BUNDLE/Contents/MacOS/libvulkan_panfrost.dylib"
    codesign --force --sign - --pagesize 4096 --identifier com.e5.NativeE5Metal.icd \
        "$BUNDLE/Contents/MacOS/libvulkan_panfrost.dylib"
fi

# Sign the bundle as a whole (its main executable is the plugin).  The ICD is
# signed first so the bundle's resource seal covers its final bytes.  The W201DS
# owner trust module uses 4 KiB-page code hashes, like the boot addon tools.
codesign --force --sign - --pagesize 4096 --identifier com.e5.NativeE5Metal "$BUNDLE"
codesign --verify --strict "$BUNDLE"
plugin_detail="$(codesign --display --verbose=4 "$BUNDLE" 2>&1)"
echo "$plugin_detail" | grep -q '^Page size=4096$' || {
    echo "plugin signature is not 4 KiB-page" >&2; exit 1;
}
plugin_cdhash="$(echo "$plugin_detail" | awk -F= '/^CDHash=/{print $2; exit}')"
[ ${#plugin_cdhash} -eq 40 ] || { echo "bad plugin CDHash: $plugin_cdhash" >&2; exit 1; }
{
    echo "plugin $plugin_cdhash"
    if [ -n "$ICD" ]; then
        icd_detail="$(codesign --display --verbose=4 \
            "$BUNDLE/Contents/MacOS/libvulkan_panfrost.dylib" 2>&1)"
        echo "$icd_detail" | grep -q '^Page size=4096$' || {
            echo "ICD signature is not 4 KiB-page" >&2; exit 1;
        }
        icd_cdhash="$(echo "$icd_detail" | awk -F= '/^CDHash=/{print $2; exit}')"
        [ ${#icd_cdhash} -eq 40 ] || { echo "bad ICD CDHash: $icd_cdhash" >&2; exit 1; }
        echo "icd $icd_cdhash"
    fi
} > "$OUT/cdhashes.txt"

echo "Built $BUNDLE"
ls -l "$BUNDLE/Contents/MacOS"
cat "$OUT/cdhashes.txt"
codesign --display --verbose=4 "$BUNDLE/Contents/MacOS/NativeE5Metal" 2>&1 | \
    sed -n '1,6p' || true

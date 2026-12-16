#!/usr/bin/env bash
# Build the e5 Mesa PanVK ICD for the W201DS macOS 27 userland.
#
# e5's Mesa target options use a prebuilt host toolchain (mesa_clc,
# vtn_bindgen2, panfrost_compile).  Since e5-xnu is not public, this script
# builds those tools from the same e5-patched Mesa source natively on macOS,
# then configures the actual ICD with the e5 build options.
#
# Usage: build-mesa-panvk.sh <e5-repo> <prepared-e5-sources> <output-dir>
set -euo pipefail

E5_REPO="${1:?usage: $0 <e5-repo> <prepared-e5-sources> <output-dir>}"
E5_SOURCES="${2:?usage: $0 <e5-repo> <prepared-e5-sources> <output-dir>}"
OUT="${3:?usage: $0 <e5-repo> <prepared-e5-sources> <output-dir>}"
: "${MESA_VENV:?set MESA_VENV to the python venv containing meson}"

MESA_SRC="$E5_SOURCES/mesa"
BREW="${HOMEBREW_PREFIX:-$(brew --prefix)}"
LLVM_PREFIX="${LLVM_PREFIX:-$(brew --prefix llvm)}"
BISON_PREFIX="${BISON_PREFIX:-$(brew --prefix bison)}"
GLSLANG_PREFIX="${GLSLANG_PREFIX:-$(brew --prefix glslang)}"
SPIRV_TOOLS_PREFIX="${SPIRV_TOOLS_PREFIX:-$(brew --prefix spirv-tools)}"
SPIRV_TRANSLATOR_PREFIX="${SPIRV_TRANSLATOR_PREFIX:-$(brew --prefix spirv-llvm-translator)}"
LIBCLC_PREFIX="${LIBCLC_PREFIX:-$(brew --prefix libclc)}"
MESON="${MESON:-$MESA_VENV/bin/meson}"
NINJA="${NINJA:-$(command -v ninja)}"
JAIL="${JOBS:-4}"

export MACOSX_DEPLOYMENT_TARGET="${MACOSX_DEPLOYMENT_TARGET:-26.0}"
export SDKROOT="$(xcrun --sdk macosx --show-sdk-path)"
export LLVM_CONFIG="$LLVM_PREFIX/bin/llvm-config"
export PATH="$OUT/host-prefix/bin:$MESA_VENV/bin:$BISON_PREFIX/bin:$GLSLANG_PREFIX/bin:$LLVM_PREFIX/bin:$SPIRV_TOOLS_PREFIX/bin:$SPIRV_TRANSLATOR_PREFIX/bin:$PATH"
export PKG_CONFIG_PATH="$OUT/deps/lib/pkgconfig:$BREW/lib/pkgconfig:$BREW/share/pkgconfig:$LIBCLC_PREFIX/share/pkgconfig:$SPIRV_TRANSLATOR_PREFIX/lib/pkgconfig:$SPIRV_TOOLS_PREFIX/lib/pkgconfig:$SPIRV_TOOLS_PREFIX/share/pkgconfig"
export DYLD_FALLBACK_LIBRARY_PATH="$LLVM_PREFIX/lib${DYLD_FALLBACK_LIBRARY_PATH:+:$DYLD_FALLBACK_LIBRARY_PATH}"
export CC="${CC:-/usr/bin/clang}"
export CXX="${CXX:-/usr/bin/clang++}"
export AR="${AR:-/usr/bin/ar}"

[ -d "$MESA_SRC/src/panfrost" ] || { echo "missing e5 Mesa source at $MESA_SRC" >&2; exit 1; }
mkdir -p "$OUT/deps/include" "$OUT/deps/lib/pkgconfig" "$OUT/logs"

TARGET_TRIPLE="arm64e-apple-macos${MACOSX_DEPLOYMENT_TARGET}"
HOST_TRIPLE="arm64-apple-macos${MACOSX_DEPLOYMENT_TARGET}"
CLANG="$(xcrun --find clang)"

# ---------------------------------------------------------------------------
# e5-drmuapi: the Mesa e5 KMD's DRM replacement (public e5 darwin-compat).
# ---------------------------------------------------------------------------
cp "$E5_REPO/scripts/gpu/E5MaliG1Abi.h" "$OUT/deps/include/"
cp "$E5_REPO/scripts/gpu/E5MaliG1Ext.h" "$OUT/deps/include/"
cp "$E5_REPO/scripts/gpu/darwin-compat/include/xf86drm.h" "$OUT/deps/include/"
"$CLANG" -target "$HOST_TRIPLE" -isysroot "$SDKROOT" -O2 -fPIC \
    -I"$OUT/deps/include" -I"$MESA_SRC/include" \
    -c "$E5_REPO/scripts/gpu/darwin-compat/drm_unavailable.c" \
    -o "$OUT/deps/drm_unavailable.o"
"$AR" rcs "$OUT/deps/lib/libe5-drmuapi.a" "$OUT/deps/drm_unavailable.o"
cat > "$OUT/deps/lib/pkgconfig/e5-drmuapi.pc" <<PC
prefix=$OUT/deps
exec_prefix=\${prefix}
libdir=\${exec_prefix}/lib
includedir=\${prefix}/include

Name: e5-drmuapi
Description: e5 Darwin DRM UAPI declarations and ENOTSUP stubs
Version: 1.0
Cflags: -I\${includedir} -I$MESA_SRC/include
Libs: -L\${libdir} -le5-drmuapi -framework IOKit
PC

# ---------------------------------------------------------------------------
# Host pass: same source, LLVM enabled, tools installed into host-prefix.
# ---------------------------------------------------------------------------
HOST_OPTS=(
  -Dvulkan-drivers=panfrost -Dgallium-drivers= -Dplatforms=
  -Dpanfrost-kmds=e5
  -Dllvm=enabled -Dshared-llvm=enabled
  -Dmesa-clc=enabled -Dinstall-mesa-clc=true
  -Dprecomp-compiler=enabled -Dinstall-precomp-compiler=true
  -Dglx=disabled -Degl=disabled -Dgbm=disabled -Dopengl=false -Dgles1=disabled -Dgles2=disabled
  -Dshared-glapi=disabled -Dtools= -Dvideo-codecs= -Dvulkan-layers=
  -Dxmlconfig=disabled -Dshader-cache=disabled
  -Dvalgrind=disabled -Dlibunwind=disabled -Dlmsensors=disabled -Dzstd=disabled
  -Dexpat=disabled -Dbuild-tests=false -Dbuildtype=release
)
rm -rf "$OUT/host-prefix" "$OUT/host-build"
if ! "$MESON" setup "$OUT/host-build" "$MESA_SRC" \
    --prefix="$OUT/host-prefix" --wrap-mode=nodownload \
    "${HOST_OPTS[@]}" >"$OUT/logs/host-configure.log" 2>&1; then
    echo "host configure failed" >&2
    tail -40 "$OUT/logs/host-configure.log" >&2
    exit 1
fi
if ! CCC_OVERRIDE_OPTIONS='# +-Wl,-undefined,dynamic_lookup' \
    "$NINJA" -C "$OUT/host-build" -j"$JAIL" install >"$OUT/logs/host-build.log" 2>&1; then
    echo "host build failed" >&2
    tail -60 "$OUT/logs/host-build.log" >&2
    exit 1
fi
for tool in mesa_clc vtn_bindgen2 panfrost_compile; do
    if [ ! -x "$OUT/host-prefix/bin/$tool" ]; then
        echo "host tool not installed: $tool" >&2
        ls -l "$OUT/host-prefix/bin" >&2 || true
        exit 1
    fi
done

# Homebrew LLVM and the other host dependencies only ship arm64 slices, so
# the host tools must stay arm64.  Rebuild the e5-drmuapi stub for the arm64e
# target pass; the target driver is loaded by the arm64e WindowServer.
"$CLANG" -target "$TARGET_TRIPLE" -isysroot "$SDKROOT" -O2 -fPIC \
    -I"$OUT/deps/include" -I"$MESA_SRC/include" \
    -c "$E5_REPO/scripts/gpu/darwin-compat/drm_unavailable.c" \
    -o "$OUT/deps/drm_unavailable.o"
"$AR" rcs "$OUT/deps/lib/libe5-drmuapi.a" "$OUT/deps/drm_unavailable.o"
export CFLAGS="${CFLAGS:-} -target $TARGET_TRIPLE -isysroot $SDKROOT"
export CXXFLAGS="${CXXFLAGS:-} -target $TARGET_TRIPLE -isysroot $SDKROOT"
export LDFLAGS="${LDFLAGS:-} -target $TARGET_TRIPLE -isysroot $SDKROOT"

# ---------------------------------------------------------------------------
# Target pass: e5-manifest options, using the host tools as system tools.
# ---------------------------------------------------------------------------
TARGET_OPTS=(
  -Dbuildtype=release -Db_ndebug=true
  -Dplatforms= -Dexpat=disabled -Dgallium-drivers= -Dvulkan-drivers=panfrost -Dpanfrost-kmds=e5
  -Dshader-cache=disabled -Dvulkan-layers=
  -Dgles1=disabled -Dgles2=disabled -Dopengl=false
  -Dgbm=disabled -Dglx=disabled -Degl=disabled
  -Dllvm=disabled -Dvalgrind=disabled -Dlibunwind=disabled -Dlmsensors=disabled
  -Dbuild-tests=false -Dtools= -Dzstd=disabled -Dvideo-codecs= -Dxmlconfig=disabled
  -Dmesa-clc=system -Dprecomp-compiler=system -Dspirv-tools=disabled
)
rm -rf "$OUT/mesa-build"
if ! "$MESON" setup "$OUT/mesa-build" "$MESA_SRC" \
    --wrap-mode=nodownload "${TARGET_OPTS[@]}" >"$OUT/logs/mesa-configure.log" 2>&1; then
    echo "target configure failed" >&2
    tail -60 "$OUT/logs/mesa-configure.log" >&2
    exit 1
fi
if ! CCC_OVERRIDE_OPTIONS='# +-Wl,-undefined,dynamic_lookup' \
    "$NINJA" -C "$OUT/mesa-build" -j"$JAIL" \
    src/panfrost/vulkan/libvulkan_panfrost.dylib >"$OUT/logs/mesa-build.log" 2>&1; then
    echo "target build failed" >&2
    tail -80 "$OUT/logs/mesa-build.log" >&2
    exit 1
fi

cp "$OUT/mesa-build/src/panfrost/vulkan/libvulkan_panfrost.dylib" "$OUT/libvulkan_panfrost.dylib"
ls -l "$OUT/libvulkan_panfrost.dylib"

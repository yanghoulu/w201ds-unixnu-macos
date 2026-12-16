#!/usr/bin/env bash
# Build the e5-patched metal2vulkan native bridge for macOS arm64e.
# Usage: build-native-bridge.sh <prepared-e5-sources> [output-dir]
set -euo pipefail

E5_SOURCES="${1:?usage: $0 <prepared-e5-sources> [output-dir]}"
OUT="${2:-$PWD/native-metal-bridge-build}"
: "${E5_REPO:?set E5_REPO to the pinned UniXNU-e5 checkout (for scripts/gpu/metal/Cargo.lock)}"

MALI_METAL="${MALI_METAL:-$E5_SOURCES/mali_metal}"
M2V="${M2V:-$E5_SOURCES/metal2vulkan}"
BRIDGE_RS="${BRIDGE_RS:-$MALI_METAL/metal-plugin/bridge/NativeMetalBridge.rs}"
LLVM_AS="${LLVM_AS:-llvm-as}"
CARGO="${CARGO:-cargo}"
RUST_TOOLCHAIN="${RUST_TOOLCHAIN:-1.98.0}"
TARGET="${TARGET:-arm64e-apple-darwin}"
MACOSX_DEPLOYMENT_TARGET="${MACOSX_DEPLOYMENT_TARGET:-27.0}"

[ -f "$BRIDGE_RS" ] || { echo "missing bridge source: $BRIDGE_RS" >&2; exit 1; }
[ -f "$E5_REPO/scripts/gpu/metal/Cargo.lock" ] || { echo "missing e5 Cargo.lock" >&2; exit 1; }
mkdir -p "$OUT"

export PATH="$(dirname "$(command -v "$LLVM_AS")"):$PATH"
export SDKROOT="$(xcrun --sdk macosx --show-sdk-path)"
export MACOSX_DEPLOYMENT_TARGET
export CC_arm64e_apple_darwin="$(xcrun --find clang)"
export AR_arm64e_apple_darwin="$(xcrun --find ar)"

if command -v sha256sum >/dev/null 2>&1; then
    SHA256="sha256sum"
else
    SHA256="shasum -a 256"
fi

"$LLVM_AS" -o "$OUT/runtime_examples.air" \
    "$M2V/crates/metal2vulkan-validation/fixtures/public/examples/runtime_examples.ll"
"$LLVM_AS" -o "$OUT/function_constant.air" \
    "$M2V/crates/metal2vulkan-validation/fixtures/public/kernel_function_constant_gate_fold.ll"
"$LLVM_AS" -o "$OUT/scanout_convert.air" \
    "$MALI_METAL/metal-plugin/bridge/scanout_convert.ll"

RUNTIME_ID="$(
    {
        git -C "$M2V" rev-parse HEAD
        (cd "$M2V" && find crates Cargo.toml -type f -not -path '*/target/*' | sort | xargs $SHA256)
    } | $SHA256 | cut -c1-32
)"

cat > "$OUT/Cargo.toml" <<TOML
[package]
name = "native-metal-bridge"
version = "0.1.0"
edition = "2024"
rust-version = "1.98"
[workspace]
[lib]
crate-type = ["staticlib"]
path = "$BRIDGE_RS"
[dependencies]
metal2vulkan = { path = "$M2V/crates/metal2vulkan", features = ["ash"] }
metal2vulkan-runtime = { path = "$M2V/crates/metal2vulkan-runtime" }
libc = "0.2"
sha2 = { version = "0.10", features = ["asm"] }
[profile.release]
panic = "unwind"
debug = 1
lto = "fat"
codegen-units = 1
TOML

cp "$E5_REPO/scripts/gpu/metal/Cargo.lock" "$OUT/Cargo.lock"

export NMB_FIXTURE_AIR="$OUT/runtime_examples.air"
export NMB_FC_AIR="$OUT/function_constant.air"
export NMB_SCANOUT_AIR="$OUT/scanout_convert.air"
export NMB_RUNTIME_ID="$RUNTIME_ID"

echo "RUST_TOOLCHAIN=$RUST_TOOLCHAIN TARGET=$TARGET MACOSX_DEPLOYMENT_TARGET=$MACOSX_DEPLOYMENT_TARGET"
BUILD_STD=()
if [ "$TARGET" = "arm64e-apple-darwin" ]; then
    # rustup does not ship a prebuilt arm64e std (this is a Tier 3 target);
    # build std from the rust-src component instead.
    BUILD_STD=(-Z build-std=std,panic_abort)
    export RUSTC_BOOTSTRAP=1
fi
"$CARGO" "+$RUST_TOOLCHAIN" "${BUILD_STD[@]}" build --release --locked \
    --manifest-path "$OUT/Cargo.toml" \
    --target "$TARGET" --target-dir "$OUT/target"

ls -l "$OUT/target/$TARGET/release/libnative_metal_bridge.a"

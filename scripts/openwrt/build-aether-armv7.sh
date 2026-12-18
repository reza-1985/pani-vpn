#!/bin/sh
set -eu

source_dir=$(realpath "${1:?Aether source directory required}")
sdk=$(realpath "${2:?OpenWrt ipq40xx SDK directory required}")
out=$(realpath -m "${3:-dist/aether-armv7}")
target=armv7-unknown-linux-musleabihf

set -- "$sdk"/staging_dir/toolchain-arm_cortex-a7+neon-vfpv4_*
if [ "$#" != 1 ] || [ ! -x "$1/bin/arm-openwrt-linux-muslgnueabi-gcc" ]; then
    echo 'Could not find the Cortex-A7 toolchain inside the SDK.' >&2
    exit 1
fi
toolchain=$1
work=$(mktemp -d)
trap 'rm -f "$work/libunwind.a"; rmdir "$work"' EXIT

rust_lib=$(rustc --print target-libdir --target "$target")
test -r "$rust_lib/self-contained/libunwind.a"
ln -s "$rust_lib/self-contained/libunwind.a" "$work/libunwind.a"

export STAGING_DIR="$sdk/staging_dir"
export CARGO_TARGET_ARMV7_UNKNOWN_LINUX_MUSLEABIHF_LINKER="$toolchain/bin/arm-openwrt-linux-muslgnueabi-gcc"
export CC_armv7_unknown_linux_musleabihf="$CARGO_TARGET_ARMV7_UNKNOWN_LINUX_MUSLEABIHF_LINKER"
export CXX_armv7_unknown_linux_musleabihf="$toolchain/bin/arm-openwrt-linux-muslgnueabi-g++"
export AR_armv7_unknown_linux_musleabihf="$toolchain/bin/arm-openwrt-linux-muslgnueabi-ar"
export CFLAGS_armv7_unknown_linux_musleabihf="-mfloat-abi=hard -mfpu=neon-vfpv4"
export CXXFLAGS_armv7_unknown_linux_musleabihf="$CFLAGS_armv7_unknown_linux_musleabihf"
export BINDGEN_EXTRA_CLANG_ARGS_armv7_unknown_linux_musleabihf="--target=$target --sysroot=$toolchain -isystem $toolchain/include"
export CARGO_TARGET_ARMV7_UNKNOWN_LINUX_MUSLEABIHF_RUSTFLAGS="--cfg libc_unstable_musl_v1_2_3 -Clink-self-contained=no -Clink-arg=-static"

cd "$source_dir/aether"
target_dir=$(realpath -m "${CARGO_TARGET_DIR:-target}")
export CARGO_TARGET_DIR="$target_dir"
cargo rustc --locked --release --target "$target" --bin aether -- -L "native=$work"

mkdir -p "$out"
install -m 755 "$target_dir/$target/release/aether" "$out/aether"

#!/usr/bin/env bash
# Build the same quiche source as the host using the NDK selected by Gradle.
set -euo pipefail
ndk=${1:?Android NDK directory}
api=${2#android-}
target_dir=${3:?Cargo target directory}
abi=${4:-arm64-v8a}
case "$abi" in
    arm64-v8a) rust_target=aarch64-linux-android; clang_target=aarch64-linux-android ;;
    armeabi-v7a) rust_target=armv7-linux-androideabi; clang_target=armv7a-linux-androideabi ;;
    x86) rust_target=i686-linux-android; clang_target=i686-linux-android ;;
    x86_64) rust_target=x86_64-linux-android; clang_target=x86_64-linux-android ;;
    *) echo "Unsupported Android ABI: $abi" >&2; exit 1 ;;
esac
manifest=$(dirname "$(realpath "$0")")/Cargo.toml
case "$(uname -s)" in
    Linux) host_tag=linux-x86_64 ;;
    Darwin) host_tag=darwin-x86_64 ;;
    *) echo "Unsupported Android build host" >&2; exit 1 ;;
esac
bin="$ndk/toolchains/llvm/prebuilt/$host_tag/bin"
export ANDROID_NDK_HOME="$ndk"
suffix=${rust_target//-/_}
linker_name=$(printf '%s' "$suffix" | tr '[:lower:]' '[:upper:]')
exec env "CC_$suffix=$bin/${clang_target}${api}-clang" \
    "CXX_$suffix=$bin/${clang_target}${api}-clang++" "AR_$suffix=$bin/llvm-ar" \
    "CARGO_TARGET_${linker_name}_LINKER=$bin/${clang_target}${api}-clang" \
    cargo build --locked --manifest-path "$manifest" --release --target "$rust_target" --target-dir "$target_dir"

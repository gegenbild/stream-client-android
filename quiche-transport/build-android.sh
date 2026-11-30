#!/usr/bin/env bash
# Build the same quiche source as the host using the NDK selected by Gradle.
set -euo pipefail
ndk=${1:?Android NDK directory}
api=${2#android-}
target_dir=${3:?Cargo target directory}
manifest=${4:-$(dirname "$(realpath "$0")")/Cargo.toml}
case "$(uname -s)" in
    Linux) host_tag=linux-x86_64 ;;
    Darwin) host_tag=darwin-x86_64 ;;
    *) echo "Unsupported Android build host" >&2; exit 1 ;;
esac
bin="$ndk/toolchains/llvm/prebuilt/$host_tag/bin"
export ANDROID_NDK_HOME="$ndk"
export CC_aarch64_linux_android="$bin/aarch64-linux-android${api}-clang"
export CXX_aarch64_linux_android="$bin/aarch64-linux-android${api}-clang++"
export AR_aarch64_linux_android="$bin/llvm-ar"
export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$CC_aarch64_linux_android"
exec cargo build --locked --manifest-path "$manifest" --release --target aarch64-linux-android --target-dir "$target_dir"

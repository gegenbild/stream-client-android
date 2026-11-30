#!/usr/bin/env bash
#
# Build the pinned MsQuic source for Android arm64, API 21, and 16 KiB pages.
#
# The script applies Artemis' Android-only patches to a temporary Git worktree.
# It never changes the pinned third-party/msquic submodule checkout.

set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
readonly SCRIPT_DIR
REPOSITORY_ROOT="$(cd -- "${SCRIPT_DIR}/../.." && pwd)"
readonly REPOSITORY_ROOT
MSQUIC_SOURCE="${REPOSITORY_ROOT}/third-party/msquic"
if [[ ! -d "${MSQUIC_SOURCE}/src/inc" ]]; then
    MSQUIC_SOURCE="$(cd -- "${REPOSITORY_ROOT}/../.." && pwd)/third_party/msquic"
fi
readonly MSQUIC_SOURCE
readonly EXPECTED_MSQUIC_COMMIT="5895bf3e1bc35a4f0701b4054b7bc3369ca4dd95"
readonly EXPECTED_NDK_REVISION="27.3.13750724"
readonly BUILD_ROOT="${MSQUIC_ANDROID_BUILD_DIR:-${SCRIPT_DIR}/cmake-build-arm64-api21}"
readonly SOURCE_WORKTREE="${BUILD_ROOT}/source"
readonly CMAKE_BUILD_DIR="${BUILD_ROOT}/build"
readonly DEFAULT_OUTPUT="${BUILD_ROOT}/libmsquic.so"
readonly OUTPUT_PATH="${1:-${DEFAULT_OUTPUT}}"

fail() {
    echo "error: $*" >&2
    exit 1
}

resolve_ndk() {
    if [[ -n "${ANDROID_NDK_HOME:-}" ]]; then
        printf '%s\n' "${ANDROID_NDK_HOME}"
        return
    fi
    if [[ -n "${ANDROID_NDK_ROOT:-}" ]]; then
        printf '%s\n' "${ANDROID_NDK_ROOT}"
        return
    fi
    if [[ -n "${ANDROID_HOME:-}" ]]; then
        printf '%s\n' "${ANDROID_HOME}/ndk/${EXPECTED_NDK_REVISION}"
        return
    fi
    if [[ -n "${ANDROID_SDK_ROOT:-}" ]]; then
        printf '%s\n' "${ANDROID_SDK_ROOT}/ndk/${EXPECTED_NDK_REVISION}"
        return
    fi
    fail "set ANDROID_NDK_HOME to Android NDK ${EXPECTED_NDK_REVISION}"
}

ANDROID_NDK="$(resolve_ndk)"
readonly ANDROID_NDK
readonly TOOLCHAIN_FILE="${ANDROID_NDK}/build/cmake/android.toolchain.cmake"

[[ -f "${TOOLCHAIN_FILE}" ]] || fail "Android toolchain not found at ${TOOLCHAIN_FILE}"
[[ -f "${ANDROID_NDK}/source.properties" ]] || fail "NDK source.properties is missing"

toolchain_prebuilts=("${ANDROID_NDK}"/toolchains/llvm/prebuilt/*)
[[ "${#toolchain_prebuilts[@]}" -eq 1 ]] ||
    fail "expected one NDK host toolchain, found ${#toolchain_prebuilts[@]}"
readonly ANDROID_TOOLCHAIN_BIN="${toolchain_prebuilts[0]}/bin"
[[ -x "${ANDROID_TOOLCHAIN_BIN}/clang" ]] ||
    fail "NDK clang not found at ${ANDROID_TOOLCHAIN_BIN}"
export ANDROID_NDK_ROOT="${ANDROID_NDK}"
export PATH="${ANDROID_TOOLCHAIN_BIN}:${PATH}"

actual_ndk_revision="$(
    sed -n 's/^Pkg\.Revision[[:space:]]*=[[:space:]]*//p' \
        "${ANDROID_NDK}/source.properties"
)"
[[ "${actual_ndk_revision}" == "${EXPECTED_NDK_REVISION}" ]] ||
    fail "expected NDK ${EXPECTED_NDK_REVISION}, found ${actual_ndk_revision}"

actual_msquic_commit="$(git -C "${MSQUIC_SOURCE}" rev-parse HEAD)"
[[ "${actual_msquic_commit}" == "${EXPECTED_MSQUIC_COMMIT}" ]] ||
    fail "expected MsQuic ${EXPECTED_MSQUIC_COMMIT}, found ${actual_msquic_commit}"

cleanup() {
    if git -C "${MSQUIC_SOURCE}" worktree list --porcelain |
        grep -Fxq "worktree ${SOURCE_WORKTREE}"; then
        git -C "${MSQUIC_SOURCE}" worktree remove --force "${SOURCE_WORKTREE}"
    fi
}
trap cleanup EXIT

cleanup
mkdir -p "${BUILD_ROOT}" "$(dirname -- "${OUTPUT_PATH}")"
git -C "${MSQUIC_SOURCE}" worktree add --detach "${SOURCE_WORKTREE}" \
    "${EXPECTED_MSQUIC_COMMIT}"
git -C "${SOURCE_WORKTREE}" submodule update --init --depth 1 \
    submodules/clog submodules/openssl

for patch_path in "${SCRIPT_DIR}"/patches/*.patch; do
    git -C "${SOURCE_WORKTREE}" apply --check "${patch_path}"
    git -C "${SOURCE_WORKTREE}" apply "${patch_path}"
done

cmake -S "${SOURCE_WORKTREE}" -B "${CMAKE_BUILD_DIR}" \
    -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_TOOLCHAIN_FILE="${TOOLCHAIN_FILE}" \
    -DANDROID_ABI=arm64-v8a \
    -DANDROID_PLATFORM=android-21 \
    -DQUIC_BUILD_SHARED=ON \
    -DQUIC_BUILD_TEST=OFF \
    -DQUIC_BUILD_PERF=OFF \
    -DQUIC_BUILD_TOOLS=OFF \
    -DQUIC_TLS_LIB=openssl \
    -DQUIC_USE_EXTERNAL_OPENSSL=OFF \
    -DQUIC_USE_SYSTEM_LIBCRYPTO=OFF \
    -DCMAKE_SHARED_LINKER_FLAGS="-Wl,-z,max-page-size=16384 -Wl,-z,common-page-size=16384"
cmake --build "${CMAKE_BUILD_DIR}" --config Release --target msquic --parallel

readonly BUILT_LIBRARY="${CMAKE_BUILD_DIR}/bin/Release/libmsquic.so"
[[ -f "${BUILT_LIBRARY}" ]] || fail "MsQuic output not found at ${BUILT_LIBRARY}"
install -m 0755 "${BUILT_LIBRARY}" "${OUTPUT_PATH}"

"${SCRIPT_DIR}/verify-prebuilt.sh" "${OUTPUT_PATH}" --allow-unknown-hash
sha256sum "${OUTPUT_PATH}"

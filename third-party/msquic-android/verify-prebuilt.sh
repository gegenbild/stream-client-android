#!/usr/bin/env bash
#
# Verify the ABI, API floor, dynamic dependencies, and page alignment of MsQuic.

set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
readonly SCRIPT_DIR
REPOSITORY_ROOT="$(cd -- "${SCRIPT_DIR}/../.." && pwd)"
readonly REPOSITORY_ROOT
readonly DEFAULT_LIBRARY="${REPOSITORY_ROOT}/app/src/nonRoot_quic/jniLibs/arm64-v8a/libmsquic.so"
readonly LIBRARY_PATH="${1:-${DEFAULT_LIBRARY}}"
readonly HASH_MODE="${2:-}"
readonly EXPECTED_SHA256="26bd13aa2153c563193e54f4223fb2e4248a92edd929e73e996219b263b19705"

fail() {
    echo "error: $*" >&2
    exit 1
}

[[ -f "${LIBRARY_PATH}" ]] || fail "library not found: ${LIBRARY_PATH}"

actual_sha256="$(sha256sum "${LIBRARY_PATH}" | awk '{print $1}')"
if [[ "${HASH_MODE}" != "--allow-unknown-hash" ]]; then
    [[ "${actual_sha256}" == "${EXPECTED_SHA256}" ]] ||
        fail "unexpected SHA-256: ${actual_sha256}"
fi

file_description="$(file --brief "${LIBRARY_PATH}")"
[[ "${file_description}" == *"ELF 64-bit LSB shared object, ARM aarch64"* ]] ||
    fail "library is not an Android arm64 shared object: ${file_description}"
[[ "${file_description}" == *"for Android 21"* ]] ||
    fail "library does not declare Android API 21: ${file_description}"
[[ "${file_description}" == *"built by NDK r27d (13750724)"* ]] ||
    fail "library was not built by pinned NDK r27d: ${file_description}"

while IFS= read -r load_line; do
    alignment="${load_line##* }"
    (( alignment >= 0x4000 )) ||
        fail "PT_LOAD alignment ${alignment} is below 16 KiB"
done < <(readelf -lW "${LIBRARY_PATH}" | awk '$1 == "LOAD"')

mapfile -t needed_libraries < <(
    readelf -d "${LIBRARY_PATH}" |
        sed -n 's/.*Shared library: \[\([^]]*\)\].*/\1/p' |
        sort
)
readonly expected_libraries=("libc.so" "libdl.so" "libm.so")
[[ "${needed_libraries[*]}" == "${expected_libraries[*]}" ]] ||
    fail "unexpected dynamic dependencies: ${needed_libraries[*]}"

for exported_symbol in MsQuicOpenVersion MsQuicClose; do
    readelf -Ws "${LIBRARY_PATH}" |
        awk -v symbol="${exported_symbol}" '$8 == symbol { found = 1 } END { exit !found }' ||
        fail "missing exported symbol: ${exported_symbol}"
done

printf 'verified %s\n' "${LIBRARY_PATH}"
printf 'sha256  %s\n' "${actual_sha256}"
printf '%s\n' "${file_description}"

#!/usr/bin/env bash
#
# Rebuild Artemis' pinned OpenSSL libcrypto assets for every Android ABI.
#
# The source archive is downloaded and verified in a temporary directory. Only
# the resulting static libcrypto archive and ABI-specific public headers are
# promoted into the repository.

set -euo pipefail

fail() {
    echo "error: $*" >&2
    exit 1
}

require_command() {
    command -v "$1" >/dev/null 2>&1 || fail "required command not found: $1"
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

for required_command in \
    basename \
    cat \
    cp \
    curl \
    dirname \
    find \
    getconf \
    grep \
    install \
    make \
    mkdir \
    mktemp \
    mv \
    perl \
    sed \
    sha256sum \
    sort \
    tail \
    tar \
    xargs; do
    require_command "${required_command}"
done

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
readonly SCRIPT_DIR
readonly DEFAULT_OUTPUT_DIR="${SCRIPT_DIR}/openssl"
readonly OPENSSL_VERSION="3.5.7"
readonly OPENSSL_SOURCE_URL="https://github.com/openssl/openssl/releases/download/openssl-${OPENSSL_VERSION}/openssl-${OPENSSL_VERSION}.tar.gz"
readonly OPENSSL_SOURCE_SHA256="a8c0d28a529ca480f9f36cf5792e2cd21984552a3c8e4aa11a24aa31aeac98e8"
readonly EXPECTED_NDK_REVISION="27.3.13750724"
readonly ANDROID_API_LEVEL="21"
readonly SOURCE_DATE_EPOCH="1780963200"

mkdir -p -- "${1:-${DEFAULT_OUTPUT_DIR}}"
OUTPUT_DIR="$(cd -- "${1:-${DEFAULT_OUTPUT_DIR}}" && pwd -P)"
readonly OUTPUT_DIR
[[ "${OUTPUT_DIR}" != "/" ]] || fail "refusing to use the filesystem root as output"

ANDROID_NDK="$(resolve_ndk)"
ANDROID_NDK="$(cd -- "${ANDROID_NDK}" && pwd -P)"
readonly ANDROID_NDK
[[ -f "${ANDROID_NDK}/source.properties" ]] ||
    fail "NDK source.properties is missing from ${ANDROID_NDK}"

actual_ndk_revision="$(
    sed -n 's/^Pkg\.Revision[[:space:]]*=[[:space:]]*//p' \
        "${ANDROID_NDK}/source.properties"
)"
[[ "${actual_ndk_revision}" == "${EXPECTED_NDK_REVISION}" ]] ||
    fail "expected NDK ${EXPECTED_NDK_REVISION}, found ${actual_ndk_revision}"

toolchain_prebuilts=("${ANDROID_NDK}"/toolchains/llvm/prebuilt/*)
[[ "${#toolchain_prebuilts[@]}" -eq 1 ]] ||
    fail "expected one NDK host toolchain, found ${#toolchain_prebuilts[@]}"
readonly TOOLCHAIN_BIN="${toolchain_prebuilts[0]}/bin"
readonly LLVM_AR="${TOOLCHAIN_BIN}/llvm-ar"
readonly LLVM_NM="${TOOLCHAIN_BIN}/llvm-nm"
readonly LLVM_READELF="${TOOLCHAIN_BIN}/llvm-readelf"
[[ -x "${TOOLCHAIN_BIN}/clang" ]] ||
    fail "NDK clang not found at ${TOOLCHAIN_BIN}"
[[ -x "${LLVM_AR}" && -x "${LLVM_NM}" && -x "${LLVM_READELF}" ]] ||
    fail "required NDK LLVM inspection tools are missing"

export ANDROID_NDK_HOME="${ANDROID_NDK}"
export ANDROID_NDK_ROOT="${ANDROID_NDK}"
export LC_ALL=C
export PATH="${TOOLCHAIN_BIN}:${PATH}"
export SOURCE_DATE_EPOCH
export TZ=UTC

BUILD_JOBS="${OPENSSL_BUILD_JOBS:-$(
    getconf _NPROCESSORS_ONLN 2>/dev/null || printf '1\n'
)}"
readonly BUILD_JOBS
[[ "${BUILD_JOBS}" =~ ^[1-9][0-9]*$ ]] ||
    fail "OPENSSL_BUILD_JOBS must be a positive integer"

# Test-only hooks exercise transactional promotion without recompiling OpenSSL.
PROMOTION_FAIL_AFTER="${OPENSSL_TEST_FAIL_PROMOTION_AFTER:-0}"
readonly PROMOTION_FAIL_AFTER
[[ "${PROMOTION_FAIL_AFTER}" =~ ^[0-9]+$ ]] ||
    fail "OPENSSL_TEST_FAIL_PROMOTION_AFTER must be a non-negative integer"

abis=(armeabi-v7a arm64-v8a x86 x86_64)
configure_targets=(android-arm android-arm64 android-x86 android-x86_64)
elf_machines=("ARM" "AArch64" "Intel 80386" "Advanced Micro Devices X86-64")
metadata_files=(LICENSE.txt PREBUILT-PROVENANCE.md SHA256SUMS VERSION)
managed_paths=("${abis[@]}" include "${metadata_files[@]}")
install_paths=("${abis[@]}" "${metadata_files[@]}")

BUILD_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/artemis-openssl.XXXXXXXX")"
readonly BUILD_ROOT
PROMOTION_ROOT=""
PROMOTION_PREVIOUS=""
PROMOTION_ACTIVE=0
PROMOTION_COMMITTED=0
INSTALL_ATTEMPTED_PATHS=()

remove_managed_path() {
    local path="$1"

    if [[ -e "${path}" || -L "${path}" ]]; then
        find "${path}" -depth -delete
    fi
}

rollback_promotion() {
    local index
    local managed_path
    local target_path
    local previous_path

    echo "Rolling back interrupted OpenSSL asset promotion" >&2

    # Attempted paths are recorded before rename, so interruption at the rename
    # boundary cannot leave an untracked replacement behind.
    for ((index = ${#INSTALL_ATTEMPTED_PATHS[@]} - 1; index >= 0; index--)); do
        managed_path="${INSTALL_ATTEMPTED_PATHS[index]}"
        remove_managed_path "${OUTPUT_DIR}/${managed_path}" || return 1
    done

    for managed_path in "${managed_paths[@]}"; do
        target_path="${OUTPUT_DIR}/${managed_path}"
        previous_path="${PROMOTION_PREVIOUS}/${managed_path}"
        if [[ -e "${previous_path}" || -L "${previous_path}" ]]; then
            remove_managed_path "${target_path}" || return 1
            mv -- "${previous_path}" "${target_path}" || return 1
        fi
    done
}

cleanup() {
    local cleanup_status=$?
    local preserve_promotion=0

    trap - EXIT
    trap '' HUP INT TERM
    set +e

    if [[ "${PROMOTION_ACTIVE}" -eq 1 &&
        "${PROMOTION_COMMITTED}" -eq 0 ]]; then
        if ! rollback_promotion; then
            echo "error: failed to roll back OpenSSL asset promotion" >&2
            echo "recovery files remain in ${PROMOTION_ROOT}" >&2
            cleanup_status=1
            preserve_promotion=1
        fi
    fi

    if [[ "${preserve_promotion}" -eq 0 &&
        -n "${PROMOTION_ROOT}" &&
        (-e "${PROMOTION_ROOT}" || -L "${PROMOTION_ROOT}") ]]; then
        remove_managed_path "${PROMOTION_ROOT}" || cleanup_status=1
    fi
    if [[ -e "${BUILD_ROOT}" || -L "${BUILD_ROOT}" ]]; then
        remove_managed_path "${BUILD_ROOT}" || cleanup_status=1
    fi

    exit "${cleanup_status}"
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

readonly ASSET_STAGE="${BUILD_ROOT}/assets"
mkdir -p -- "${ASSET_STAGE}"

build_assets() {
    local source_archive="${BUILD_ROOT}/openssl-${OPENSSL_VERSION}.tar.gz"

    curl --fail --location --proto '=https' --retry 3 --show-error \
        --silent "${OPENSSL_SOURCE_URL}" --output "${source_archive}"
    printf '%s  %s\n' "${OPENSSL_SOURCE_SHA256}" \
        "$(basename -- "${source_archive}")" |
        (cd -- "${BUILD_ROOT}" && sha256sum --check --strict)

    for index in "${!abis[@]}"; do
        abi="${abis[index]}"
        configure_target="${configure_targets[index]}"
        source_dir="${BUILD_ROOT}/source-${abi}"
        asset_dir="${ASSET_STAGE}/${abi}"

        mkdir -p -- "${source_dir}" "${asset_dir}/include"
        tar -xzf "${source_archive}" -C "${source_dir}" --strip-components=1

        (
            cd -- "${source_dir}"
            printf 'Configuring OpenSSL %s for %s (Android API %s)\n' \
                "${OPENSSL_VERSION}" "${abi}" "${ANDROID_API_LEVEL}"
            ./Configure "${configure_target}" \
                "--api=3.5" \
                "--prefix=/usr/local/openssl-${OPENSSL_VERSION}" \
                "--openssldir=/usr/local/openssl-${OPENSSL_VERSION}/ssl" \
                "-D__ANDROID_API__=${ANDROID_API_LEVEL}" \
                no-shared \
                no-module \
                no-dso \
                no-engine \
                no-deprecated \
                no-legacy \
                no-tests \
                no-apps \
                no-docs
            generated_log="${BUILD_ROOT}/${abi}-generated.log"
            if ! make --silent --jobs "${BUILD_JOBS}" build_generated \
                >"${generated_log}" 2>&1; then
                echo "OpenSSL generated-source build failed for ${abi}" >&2
                tail -n 200 "${generated_log}" >&2
                exit 1
            fi
            printf 'Building OpenSSL %s libcrypto for %s\n' \
                "${OPENSSL_VERSION}" "${abi}"
            library_log="${BUILD_ROOT}/${abi}-libcrypto.log"
            if ! make --silent --jobs "${BUILD_JOBS}" libcrypto.a \
                >"${library_log}" 2>&1; then
                echo "OpenSSL libcrypto build failed for ${abi}" >&2
                tail -n 200 "${library_log}" >&2
                exit 1
            fi
        )

        install -m 0644 "${source_dir}/libcrypto.a" "${asset_dir}/libcrypto.a"
        cp -LR -- "${source_dir}/include/openssl" "${asset_dir}/include/"
        find "${asset_dir}/include" -type f -name '*.in' -delete

        grep -Fq "OPENSSL_VERSION_TEXT \"OpenSSL ${OPENSSL_VERSION}" \
            "${asset_dir}/include/openssl/opensslv.h" ||
            fail "${abi} headers do not identify OpenSSL ${OPENSSL_VERSION}"
        grep -Eq '^# *define OPENSSL_CONFIGURED_API 30500$' \
            "${asset_dir}/include/openssl/configuration.h" ||
            fail "${abi} headers do not enforce the OpenSSL 3.5 API"

        first_object="$("${LLVM_AR}" t "${asset_dir}/libcrypto.a" | sed -n '1p')"
        [[ -n "${first_object}" ]] || fail "${abi} libcrypto archive is empty"
        "${LLVM_AR}" p "${asset_dir}/libcrypto.a" "${first_object}" \
            >"${BUILD_ROOT}/${abi}-first-object.o"
        "${LLVM_READELF}" --file-header "${BUILD_ROOT}/${abi}-first-object.o" \
            >"${BUILD_ROOT}/${abi}-file-header.txt"
        grep -Fq "Machine:                           ${elf_machines[index]}" \
            "${BUILD_ROOT}/${abi}-file-header.txt" ||
            fail "${abi} libcrypto archive has the wrong machine type"

        "${LLVM_NM}" --defined-only "${asset_dir}/libcrypto.a" \
            >"${BUILD_ROOT}/${abi}-symbols.txt"
        for required_symbol in EVP_CIPHER_CTX_new EVP_EncryptInit_ex RAND_bytes SHA256; do
            grep -Eq "[[:space:]]${required_symbol}$" \
                "${BUILD_ROOT}/${abi}-symbols.txt" ||
                fail "${abi} libcrypto is missing ${required_symbol}"
        done
    done

    if [[ -n "$(find "${ASSET_STAGE}" -type f -name 'libssl*' -print -quit)" ]]; then
        fail "the staged assets unexpectedly contain libssl"
    fi

    install -m 0644 "${BUILD_ROOT}/source-armeabi-v7a/LICENSE.txt" \
        "${ASSET_STAGE}/LICENSE.txt"
    printf '%s\n' "${OPENSSL_VERSION}" >"${ASSET_STAGE}/VERSION"
    cat >"${ASSET_STAGE}/PREBUILT-PROVENANCE.md" <<EOF
# Artemis OpenSSL libcrypto provenance

- Source: \`${OPENSSL_SOURCE_URL}\`
- Version: OpenSSL ${OPENSSL_VERSION} LTS
- Source SHA-256:
  \`${OPENSSL_SOURCE_SHA256}\`
- License: Apache License 2.0; see \`LICENSE.txt\`
- Toolchain: Android NDK r27d (\`${EXPECTED_NDK_REVISION}\`)
- Targets: Android API ${ANDROID_API_LEVEL} for \`armeabi-v7a\`, \`arm64-v8a\`,
  \`x86\`, and \`x86_64\`
- Configuration: static libcrypto, OpenSSL API 3.5, shared libraries, modules,
  DSO loading, engines, deprecated APIs, the legacy provider, tests,
  applications, and documentation disabled
- Runtime provider model: the default provider is compiled into libcrypto;
  no provider module or libssl artifact is shipped

Each ABI directory contains the generated public headers from that exact
configuration. \`SHA256SUMS\` covers every promoted library, header, and
provenance file.
EOF

    (
        cd -- "${ASSET_STAGE}"
        find "${abis[@]}" LICENSE.txt PREBUILT-PROVENANCE.md VERSION \
            -type f -print0 |
            sort -z |
            xargs -0 sha256sum >SHA256SUMS
        sha256sum --check --quiet --strict SHA256SUMS
    )
}

stage_test_assets() {
    local test_source="$1"
    local install_path

    test_source="$(cd -- "${test_source}" && pwd -P)"
    [[ "${test_source}" != "${OUTPUT_DIR}" ]] ||
        fail "test asset source must differ from the output directory"

    for install_path in "${install_paths[@]}"; do
        [[ -e "${test_source}/${install_path}" ]] ||
            fail "test asset source is missing ${install_path}"
        cp -R -- "${test_source}/${install_path}" \
            "${ASSET_STAGE}/${install_path}"
    done
    (
        cd -- "${ASSET_STAGE}"
        sha256sum --check --quiet --strict SHA256SUMS
    )
}

if [[ -n "${OPENSSL_TEST_ASSET_SOURCE:-}" ]]; then
    stage_test_assets "${OPENSSL_TEST_ASSET_SOURCE}"
else
    build_assets
fi

# Keep staging and backups on the output filesystem so every asset swap is a
# rename. Android.mk is deliberately absent from managed_paths.
PROMOTION_ROOT="$(
    mktemp -d "${OUTPUT_DIR}/.openssl-promotion.XXXXXXXX"
)"
PROMOTION_NEW="${PROMOTION_ROOT}/new"
PROMOTION_PREVIOUS="${PROMOTION_ROOT}/previous"
mkdir -p -- "${PROMOTION_NEW}" "${PROMOTION_PREVIOUS}"

for install_path in "${install_paths[@]}"; do
    cp -R -- "${ASSET_STAGE}/${install_path}" "${PROMOTION_NEW}/${install_path}"
done

(
    cd -- "${PROMOTION_NEW}"
    sha256sum --check --quiet --strict SHA256SUMS
)

if [[ -n "$(
    find "${PROMOTION_NEW}" -type f -name 'libssl*' -print -quit
)" ]]; then
    fail "the promotion tree unexpectedly contains libssl"
fi

PROMOTION_ACTIVE=1
for managed_path in "${managed_paths[@]}"; do
    if [[ -e "${OUTPUT_DIR}/${managed_path}" ||
        -L "${OUTPUT_DIR}/${managed_path}" ]]; then
        mv -- "${OUTPUT_DIR}/${managed_path}" \
            "${PROMOTION_PREVIOUS}/${managed_path}"
    fi
done

promotion_step=0
for install_path in "${install_paths[@]}"; do
    INSTALL_ATTEMPTED_PATHS+=("${install_path}")
    mv -- "${PROMOTION_NEW}/${install_path}" "${OUTPUT_DIR}/${install_path}"
    ((promotion_step += 1))
    if [[ "${PROMOTION_FAIL_AFTER}" -gt 0 &&
        "${promotion_step}" -eq "${PROMOTION_FAIL_AFTER}" ]]; then
        fail "injected OpenSSL promotion failure after ${promotion_step} paths"
    fi
done

for abi in "${abis[@]}"; do
    if [[ -n "$(
        find "${OUTPUT_DIR}/${abi}" -type f -name 'libssl*' -print -quit
    )" ]]; then
        fail "the promoted ${abi} assets unexpectedly contain libssl"
    fi
done
(
    cd -- "${OUTPUT_DIR}"
    sha256sum --check --quiet --strict SHA256SUMS
)
PROMOTION_COMMITTED=1
PROMOTION_ACTIVE=0

printf 'OpenSSL %s libcrypto assets are ready in %s\n' \
    "${OPENSSL_VERSION}" "${OUTPUT_DIR}"
for abi in "${abis[@]}"; do
    sha256sum "${OUTPUT_DIR}/${abi}/libcrypto.a"
done

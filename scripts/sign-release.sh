#!/usr/bin/env bash
#
# Signs an unsigned Artemis release APK with the local release keystore.
#
# The keystore and credentials live outside the repo so they are never
# committed:
#   ~/.android/artemis-local-release.jks   the PKCS12 keystore
#   ~/.android/artemis-local-release.env   shell env file exporting:
#     ARTEMIS_RELEASE_KEYSTORE             path to the .jks
#     ARTEMIS_RELEASE_KEY_ALIAS            key alias ("artemis")
#     ARTEMIS_RELEASE_KEYSTORE_PASSWORD    keystore password (stored as a
#                                           base64 *string*; it is used
#                                           verbatim, NOT base64-decoded)
#     ARTEMIS_RELEASE_KEY_PASSWORD         key password (same encoding)
#
# Usage:
#   scripts/sign-release.sh <unsigned.apk> [output.apk]
#
# If the output path is omitted, the signed APK is written next to the input
# with "-signed" inserted before ".apk".
#
# Prerequisites: Android SDK build-tools 37.0.0 (or newer) on the path or at
# $ANDROID_HOME. apksigner performs zipalign internally, so no separate
# zipalign step is needed.
#
# The signed APK can be installed over a previously installed local release
# build (same keystore -> same signature -> upgrade retains data). It CANNOT
# upgrade the official ClassicOldSong/Apollo GitHub release (different
# signature). Keep using the same keystore for all future local releases.

set -euo pipefail

if [[ $# -lt 1 ]]; then
  echo "Usage: $0 <unsigned.apk> [output.apk]" >&2
  exit 1
fi

INPUT="$1"
if [[ ! -f "$INPUT" ]]; then
  echo "Error: input APK not found: $INPUT" >&2
  exit 1
fi

if [[ $# -ge 2 ]]; then
  OUTPUT="$2"
else
  # Turn "<name>-release-unsigned.apk" into "<name>-release-signed.apk".
  base="${INPUT%.apk}"
  base="${base%-unsigned}"
  OUTPUT="${base}-signed.apk"
fi

ENV_FILE="$HOME/.android/artemis-local-release.env"
if [[ ! -f "$ENV_FILE" ]]; then
  echo "Error: credentials env file not found: $ENV_FILE" >&2
  echo "Create it with ARTEMIS_RELEASE_KEYSTORE, ARTEMIS_RELEASE_KEY_ALIAS," >&2
  echo "ARTEMIS_RELEASE_KEYSTORE_PASSWORD, ARTEMIS_RELEASE_KEY_PASSWORD." >&2
  exit 1
fi

# shellcheck disable=SC1090
set -a
. "$ENV_FILE"
set +a

: "${ARTEMIS_RELEASE_KEYSTORE:?ARTEMIS_RELEASE_KEYSTORE not set in $ENV_FILE}"
: "${ARTEMIS_RELEASE_KEY_ALIAS:?ARTEMIS_RELEASE_KEY_ALIAS not set in $ENV_FILE}"
: "${ARTEMIS_RELEASE_KEYSTORE_PASSWORD:?ARTEMIS_RELEASE_KEYSTORE_PASSWORD not set in $ENV_FILE}"
: "${ARTEMIS_RELEASE_KEY_PASSWORD:?ARTEMIS_RELEASE_KEY_PASSWORD not set in $ENV_FILE}"

if [[ ! -f "$ARTEMIS_RELEASE_KEYSTORE" ]]; then
  echo "Error: keystore not found: $ARTEMIS_RELEASE_KEYSTORE" >&2
  exit 1
fi

# Locate apksigner. Prefer $ANDROID_HOME, fall back to PATH.
ANDROID_HOME="${ANDROID_HOME:-/opt/android-sdk}"
APKSIGNER=""
for bt in "$ANDROID_HOME/build-tools"/*/apksigner; do
  if [[ -x "$bt" ]]; then
    APKSIGNER="$bt"
  fi
done
if [[ -z "$APKSIGNER" ]]; then
  if command -v apksigner >/dev/null 2>&1; then
    APKSIGNER="$(command -v apksigner)"
  else
    echo "Error: apksigner not found in $ANDROID_HOME/build-tools/*/ or PATH" >&2
    exit 1
  fi
fi

echo "Signing: $INPUT"
echo "  -> $OUTPUT"
echo "Keystore: $ARTEMIS_RELEASE_KEYSTORE (alias: $ARTEMIS_RELEASE_KEY_ALIAS)"

# apksigner sign performs zipalign internally, so we go straight from the
# unsigned APK to a signed+aligned APK.
"$APKSIGNER" sign \
  --ks "$ARTEMIS_RELEASE_KEYSTORE" \
  --ks-key-alias "$ARTEMIS_RELEASE_KEY_ALIAS" \
  --ks-pass "pass:$ARTEMIS_RELEASE_KEYSTORE_PASSWORD" \
  --key-pass "pass:$ARTEMIS_RELEASE_KEY_PASSWORD" \
  --out "$OUTPUT" \
  "$INPUT"

# Silence JDK 26 restricted-method warnings during verify by filtering them.
"$APKSIGNER" verify --print-certs "$OUTPUT" 2>/dev/null | grep -E 'certificate SHA-256 digest|Signer:' | head -2

echo "Done. Verify with:"
echo "  $APKSIGNER verify --verbose \"$OUTPUT\""

#!/usr/bin/env bash
set -euo pipefail

# Build libphantomsocks.aar for Android using gomobile bind.
#
# Prerequisites:
#   1. Android SDK & NDK installed (ANDROID_HOME / ANDROID_NDK_HOME set, or default macOS ~/Library/Android/sdk)
#   2. gomobile installed:
#        go install golang.org/x/mobile/cmd/gomobile@latest
#        go install golang.org/x/mobile/cmd/gobind@latest
#        gomobile init
#
# Usage:
#   ./scripts/build_android_aar.sh [output_aar_path]
# Default output: dist/libphantomsocks.aar

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
OUT_AAR="${1:-${REPO_ROOT}/dist/libphantomsocks.aar}"
TARGETS="${ANDROID_TARGETS:-android/arm64,android/arm}"
ANDROID_API="${ANDROID_API:-24}"
BUILD_TAGS="${BUILD_TAGS:-tunnel,masque,quicgo}"

# Auto-detect default macOS Android SDK path if ANDROID_HOME is unset.
if [[ -z "${ANDROID_HOME:-}" && -d "${HOME}/Library/Android/sdk" ]]; then
    export ANDROID_HOME="${HOME}/Library/Android/sdk"
fi

# Ensure GOPATH/bin is in PATH so gomobile/gobind are found.
GOPATH_BIN="$(go env GOPATH)/bin"
export PATH="${GOPATH_BIN}:${PATH}"

if ! command -v gomobile >/dev/null 2>&1; then
    echo "error: gomobile not found in PATH." >&2
    echo "Install with:" >&2
    echo "  go install golang.org/x/mobile/cmd/gomobile@latest" >&2
    echo "  go install golang.org/x/mobile/cmd/gobind@latest" >&2
    echo "  gomobile init" >&2
    exit 1
fi

mkdir -p "$(dirname "${OUT_AAR}")"

# Android 15+ requires 16 KB ELF page alignment for native libraries.
export CGO_LDFLAGS="${CGO_LDFLAGS:-} -Wl,-z,max-page-size=16384"

echo "Building ${OUT_AAR} (targets=${TARGETS}, api=${ANDROID_API}, tags=${BUILD_TAGS})..."
cd "${REPO_ROOT}"
gomobile bind \
    -v \
    -target="${TARGETS}" \
    -androidapi="${ANDROID_API}" \
    -tags="${BUILD_TAGS}" \
    -javapkg="io.github.macronut.phantomsocks" \
    -ldflags="-s -w" \
    -o "${OUT_AAR}" \
    ./mobile

echo "Done: ${OUT_AAR}"

#!/usr/bin/env bash
set -euo pipefail

# Build Mobile.xcframework for iOS and macOS using gomobile bind.
#
# Prerequisites (macOS with Xcode):
#   1. Xcode Command Line Tools installed (xcode-select --install)
#   2. gomobile installed:
#        go install golang.org/x/mobile/cmd/gomobile@latest
#        go install golang.org/x/mobile/cmd/gobind@latest
#        gomobile init
#
# Usage:
#   ./scripts/build_apple_xcframework.sh [output_xcframework_path]
# Default output: dist/Mobile.xcframework

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
OUT_XCFRAMEWORK="${1:-${REPO_ROOT}/dist/Mobile.xcframework}"
TARGETS="${APPLE_TARGETS:-ios,macos}"
IOS_VERSION="${IOS_VERSION:-15.0}"
BUILD_TAGS="${BUILD_TAGS:-tunnel,masque,quicgo}"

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

mkdir -p "$(dirname "${OUT_XCFRAMEWORK}")"
rm -rf "${OUT_XCFRAMEWORK}"

echo "Building ${OUT_XCFRAMEWORK} (targets=${TARGETS}, ios=${IOS_VERSION}, tags=${BUILD_TAGS})..."
cd "${REPO_ROOT}"
gomobile bind \
    -v \
    -target="${TARGETS}" \
    -iosversion="${IOS_VERSION}" \
    -tags="${BUILD_TAGS}" \
    -prefix="Phantom" \
    -ldflags="-s -w" \
    -o "${OUT_XCFRAMEWORK}" \
    ./mobile

echo "Done: ${OUT_XCFRAMEWORK}"

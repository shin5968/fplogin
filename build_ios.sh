#!/usr/bin/env bash
# Cross-compile fplogin for iOS 16.5 arm64 (cgo + Xcode iPhoneOS SDK).
# usage: login/build_ios.sh [OUT_DIR]   (default: <repo>/out/login)
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/.." && pwd)"
out="${1:-$root/out/login}"
mkdir -p "$out"
out="$(cd "$out" && pwd)"

if ! command -v xcrun >/dev/null 2>&1; then
    echo "build_ios.sh: xcrun not found (needs macOS with Xcode)" >&2
    exit 1
fi
if ! command -v go >/dev/null 2>&1; then
    echo "build_ios.sh: go not found in PATH (need Go 1.27+)" >&2
    exit 1
fi

clang="$(xcrun --sdk iphoneos --find clang)"
sdk="${THEOS:-$HOME/theos}/sdks/iPhoneOS16.5.sdk"
if [[ ! -d "$sdk/usr/include" ]]; then
    sdk="$(xcrun --sdk iphoneos --show-sdk-path)"
fi
wrapper="$(mktemp "${TMPDIR:-/tmp}/fplogin-cc.XXXXXX")"
trap 'rm -f "$wrapper"' EXIT
cat > "$wrapper" <<EOF
#!/bin/sh
exec "$clang" -arch arm64 -isysroot "$sdk" -miphoneos-version-min=16.0 "\$@"
EOF
chmod +x "$wrapper"

echo "build_ios.sh: go=$(go version | awk '{print $3}') sdk=$sdk"
# The guest may trap EL0 CNTFRQ_EL0/CNTVCT_EL0 reads (SIGILL); Go's arm64 runtime
# procyield() reads them inside spin locks. Patch the toolchain source once.
goroot="$(go env GOROOT)"
python3 "$here/patch_go_runtime.py" "$goroot/src/runtime/asm_arm64.s"
(
    cd "$here"
    CC="$wrapper" CGO_ENABLED=1 GOOS=ios GOARCH=arm64 \
        go build -trimpath -ldflags="-s -w" -o "$out/fplogin" ./cmd/fplogin
)
chmod 0755 "$out/fplogin"
if command -v ldid >/dev/null 2>&1; then
    ldid -S "$out/fplogin" || true
fi
if [[ -f "$root/tools/xc5_cpu_check.py" ]]; then
    python3 "$root/tools/xc5_cpu_check.py" "$out"
fi
file "$out/fplogin"
ls -lh "$out/fplogin"

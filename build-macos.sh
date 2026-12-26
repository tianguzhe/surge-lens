#!/bin/bash
# Build only the requested architecture. Distribute the executable without the data directory.
set -euo pipefail
cd "$(dirname "$0")"
[[ "$(uname -s)" == Darwin ]] || { echo "Build on macOS" >&2; exit 1; }
arch="${1:-$(uname -m)}"
case "$arch" in
    arm64)  target=aarch64-apple-darwin ;;
    x86_64) target=x86_64-apple-darwin ;;
    *) echo "Usage: bash build-macos.sh [arm64|x86_64]" >&2; exit 2 ;;
esac

export CARGO_TARGET_DIR="$PWD/target"
cargo build --locked --release --target "$target"
out="dist/$arch"
mkdir -p "$out"
install -m 755 "$CARGO_TARGET_DIR/$target/release/surgelens" "$out/surgelens"
codesign --force --sign - "$out/surgelens"
codesign --verify "$out/surgelens"
if [[ "$arch" == "$(uname -m)" ]]; then
    "$out/surgelens" audit --help >/dev/null
    install -m 755 "$out/surgelens" dist/surgelens
fi
archive="surgelens-macos-$arch.tar.gz"
COPYFILE_DISABLE=1 tar -czf "dist/$archive" -C "$out" surgelens
cd dist
shasum -a 256 "$archive" | tee "$archive.sha256"

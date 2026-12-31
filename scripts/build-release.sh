#!/usr/bin/env bash
# Build the binaries of AccessPQ for every platform, from a Linux machine.
#
# The Windows and the macOS binaries are cross-compiled: the toolchains are
# installed by this script, and nothing is downloaded when the program runs.
#
#   Linux    : the native compiler, and `musl-gcc` for the static build.
#   Windows  : the GNU toolchain of mingw-w64, with NASM for BoringSSL.
#   macOS    : zig for the C code, and `ld64.lld` for the link — the Apple
#              SDK is not needed: the stub of `libSystem` that zig carries
#              is used as the system library.
#
# The native binaries of the workflow of the continuous integration are
# preferred for a release: they are built with the compiler of Apple and
# with the runtime of Microsoft, and they are signed.
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
DIST=${DIST:-$ROOT/dist}
# The build directory used to default to `/opt/at`, a path that only exists on
# the machine this script was written on. It is now inside the source tree,
# and it can still be moved with `CARGO_TARGET_DIR`.
export CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-$ROOT/target}
export RUSTUP_HOME=${RUSTUP_HOME:-$HOME/.rustup}
export CARGO_HOME=${CARGO_HOME:-$HOME/.cargo}

mkdir -p "$DIST"

need() {
    command -v "$1" >/dev/null 2>&1 || {
        echo "missing: $1" >&2
        exit 1
    }
}

install_toolchains() {
    if [ "${INSTALL_TOOLCHAINS:-1}" = "1" ]; then
        sudo apt-get update -qq
        sudo apt-get install -y -qq mingw-w64 nasm musl-tools lld zip
    fi
    if [ ! -x "${ZIG:-zig}" ]; then
        ZIG_VERSION=0.13.0
        ZIG_DIR="${ZIG_HOME:-$HOME/.cache}/zig-linux-x86_64-$ZIG_VERSION"
        if [ ! -x "$ZIG_DIR/zig" ]; then
            curl -sL "https://ziglang.org/download/$ZIG_VERSION/zig-linux-x86_64-$ZIG_VERSION.tar.xz" \
                | tar -xJ -C "$(dirname "$ZIG_DIR")"
        fi
        export ZIG="$ZIG_DIR/zig"
        export PATH="$(dirname "$ZIG"):$PATH"
    fi
}

install_toolchains

# ---------------------------------------------------------------- Linux -----
echo "== linux x86_64"
cargo build --release --locked --target x86_64-unknown-linux-gnu
cp "$CARGO_TARGET_DIR/x86_64-unknown-linux-gnu/release/accesspq" \
   "$DIST/accesspq-linux-x86_64"

echo "== linux x86_64, statically linked"
CC_x86_64_unknown_linux_musl=musl-gcc \
CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=musl-gcc \
RUSTFLAGS="-C target-feature=+crt-static -C relocation-model=static" \
    cargo build --release --locked --target x86_64-unknown-linux-musl
cp "$CARGO_TARGET_DIR/x86_64-unknown-linux-musl/release/accesspq" \
   "$DIST/accesspq-linux-x86_64-musl"

# -------------------------------------------------------------- Windows -----
echo "== windows x86_64"
CC_x86_64_pc_windows_gnu=x86_64-w64-mingw32-gcc \
AR_x86_64_pc_windows_gnu=x86_64-w64-mingw32-ar \
CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER=x86_64-w64-mingw32-gcc \
RUSTFLAGS="-C target-feature=+crt-static" \
    cargo build --release --locked --target x86_64-pc-windows-gnu
cp "$CARGO_TARGET_DIR/x86_64-pc-windows-gnu/release/accesspq.exe" \
   "$DIST/accesspq-windows-x86_64.exe"

# ---------------------------------------------------------------- macOS -----
# The linker is `ld64.lld`, with the stub of `libSystem` of zig.
ZIG_DARWIN_LIB="$("$ZIG" env | sed -n 's/.*"lib_dir": "\([^"]*\)".*/\1/p')/libc/darwin"
cat > /tmp/zig-macos-link.sh <<'LINKER'
#!/bin/sh
set -e
TRI=${ZIG_MACOS_TRIPLE:?}; ARCH=${ZIG_MACOS_ARCH:?}
BUILD=${CARGO_TARGET_DIR}/$TRI/release/build
ZIG_LIB=${ZIG_DARWIN_LIB:?}
MIN=10.12; [ "$ARCH" = "arm64" ] && MIN=11.0
LIBS=""
for out in "$BUILD"/*/output; do
    [ -f "$out" ] || continue
    for lib in $(sed -n 's/^cargo:rustc-link-lib=static=//p' "$out"); do LIBS="$LIBS -l$lib"; done
done
ARGS=""; SKIP=0
for arg in "$@"; do
    [ "$SKIP" = "1" ] && { SKIP=0; continue; }
    case "$arg" in
        -arch) SKIP=1; continue;;
        -mmacosx-version-min=*) continue;;
        -mmacosx-version-min) SKIP=1; continue;;
        -liconv|-lc|-lm|-nodefaultlibs) continue;;
        -Wl,-dead_strip) ARGS="$ARGS \"-dead_strip\""; continue;;
        *) ARGS="$ARGS \"$arg\"";;
    esac
done
eval exec ld.lld -flavor darwin -arch "$ARCH" -platform_version macos "$MIN" 11.0 \
    -e _main -L "$ZIG_LIB" $LIBS -lSystem $ARGS
LINKER
chmod +x /tmp/zig-macos-link.sh

for pair in "x86_64:x86_64" "aarch64:arm64"; do
    rust_target=${pair%%:*}; zig_arch=${pair##*:}
    echo "== macos $rust_target"
    ZIG_MACOS_TRIPLE="$rust_target-apple-darwin" \
    ZIG_MACOS_ARCH="$zig_arch" \
    ZIG_DARWIN_LIB="$ZIG_DARWIN_LIB" \
    CARGO_TARGET_$(echo "$rust_target" | tr 'a-z-' 'A-Z_')_LINKER=/tmp/zig-macos-link.sh \
        cargo build --release --locked --target "$rust_target-apple-darwin"
    cp "$CARGO_TARGET_DIR/$rust_target-apple-darwin/release/accesspq" \
       "$DIST/accesspq-macos-$rust_target"
done

# --------------------------------------------------------- control plane ----
echo "== the control plane"
cd "$ROOT/control"
for target in windows/amd64 darwin/amd64 darwin/arm64 linux/amd64 linux/arm64; do
    os=${target%%/*}; arch=${target##*/}; suffix=""
    [ "$os" = "windows" ] && suffix=".exe"
    CGO_ENABLED=0 GOOS=$os GOARCH=$arch go build -trimpath -ldflags="-s -w" \
        -o "dist/accesspq-control-$os-$arch$suffix" ./cmd/accesspq-control
done

echo
echo "the binaries are in $DIST"
ls -la "$DIST"

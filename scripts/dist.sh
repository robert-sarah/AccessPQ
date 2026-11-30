#!/usr/bin/env bash
# Pack the distribution of AccessPQ: the sources, and the binaries of every
# platform that is available in `dist/`.
#
# The binaries are built by the scripts of `scripts/build-release.sh`, and by
# the workflow of the continuous integration on a native runner.
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
DIST=${DIST:-$ROOT/dist}
STAGE=${STAGE:-${TMPDIR:-/tmp}/accesspq-stage}
VERSION=$(sed -n 's/^version = "\(.*\)"/\1/p' "$ROOT/Cargo.toml" | head -1)
NAME=accesspq-$VERSION

mkdir -p "$DIST" "$STAGE"

# ---------------------------------------------------------------- sources ---
rm -rf "$STAGE/$NAME-source"
mkdir -p "$STAGE/$NAME-source"
cd "$ROOT"
tar --exclude='./target' \
    --exclude='./fuzz/target' \
    --exclude='./fuzz/corpus' \
    --exclude='./fuzz/artifacts' \
    --exclude='./control/dist' \
    --exclude='./control/bin' \
    --exclude='./dist' \
    --exclude='./incoming' \
    --exclude='./resume' \
    --exclude='./.accesspq' \
    --exclude='*/__pycache__' \
    --exclude='./.pytest_cache' \
    --exclude='./.git' \
    --exclude='./.intentionally-empty-file.o' \
    -cf - . | tar -xf - -C "$STAGE/$NAME-source"
rm -f "$STAGE/$NAME-source"/*.log
tar -czf "$DIST/$NAME-source.tar.gz" -C "$STAGE" "$NAME-source"
echo "wrote $DIST/$NAME-source.tar.gz"

# --------------------------------------------------------------- binaries ---
stage_dist() {
    local dir=$1
    rm -rf "$dir"
    mkdir -p "$dir/bin" "$dir/docs" "$dir/examples"
    cp "$ROOT/README.md" "$ROOT/SECURITY.md" "$ROOT/CHANGELOG.md" "$dir/"
    cp "$ROOT/LICENSE-MIT" "$ROOT/LICENSE-APACHE" "$dir/"
    cp "$ROOT/accesspq.example.toml" "$dir/"
    cp "$ROOT/docs"/*.md "$dir/docs/"
    cp "$ROOT/scripts"/*.sh "$dir/examples/"
}

# The bill of materials of the binaries. It describes the dependencies of
# the project: it is the same for every platform, and it is generated once,
# with the node of the build machine — a binary of another platform cannot
# be executed here.
generate_sbom() {
    local binary=$1
    [ -x "$binary" ] || return 0
    local home
    home=$(mktemp -d)
    HOME="$home" ACCESSPQ_NONINTERACTIVE=1 "$binary" sbom generate \
        --output "$DIST/SBOM.spdx.json" >/dev/null 2>&1 || true
    rm -rf "$home"
}

# The signed manifest of the artefacts. The key of the release is *not*
# shipped: it is the one of the maintainer.
generate_provenance() {
    local binary=$1
    local key=${ACCESSPQ_PROVENANCE_KEY:-}
    [ -x "$binary" ] || return 0
    [ -n "$key" ] && [ -f "$key" ] || return 0
    local home
    home=$(mktemp -d)
    HOME="$home" ACCESSPQ_NONINTERACTIVE=1 "$binary" sbom provenance \
        "$DIST"/accesspq-* --output "$DIST/provenance.json" --key "$key" \
        >/dev/null 2>&1 || true
    rm -rf "$home"
}

package() {
    local name=$1        # the name of the archive, without the extension
    local node=$2        # the binary of the node
    local control=$3     # the binary of the control plane
    local dir="$STAGE/$name"
    stage_dist "$dir"
    cp "$node" "$dir/bin/accesspq"
    cp "$control" "$dir/bin/accesspq-control"
    chmod +x "$dir/bin"/*
    [ -f "$DIST/SBOM.spdx.json" ] && cp "$DIST/SBOM.spdx.json" "$dir/"
    [ -f "$DIST/provenance.json" ] && cp "$DIST/provenance.json" "$dir/"
    tar -czf "$DIST/$name.tar.gz" -C "$STAGE" "$name"
    echo "wrote $DIST/$name.tar.gz"
}

package_windows() {
    local dir="$STAGE/$NAME-windows-x86_64"
    stage_dist "$dir"
    cp "$DIST/accesspq-windows-x86_64.exe" "$dir/bin/accesspq.exe"
    cp "$ROOT/control/dist/accesspq-control-windows-amd64.exe" "$dir/bin/accesspq-control.exe"
    [ -f "$DIST/SBOM.spdx.json" ] && cp "$DIST/SBOM.spdx.json" "$dir/"
    [ -f "$DIST/provenance.json" ] && cp "$DIST/provenance.json" "$dir/"
    (cd "$STAGE" && zip -q -r "$DIST/$NAME-windows-x86_64.zip" "$(basename "$dir")")
    echo "wrote $DIST/$NAME-windows-x86_64.zip"
}

# The bill of materials, and the signed manifest of the artefacts.
generate_sbom "$DIST/accesspq-linux-x86_64"
generate_provenance "$DIST/accesspq-linux-x86_64"

# The archives that can be built from the binaries that are present.
[ -f "$DIST/accesspq-linux-x86_64" ] && \
    package "$NAME-linux-x86_64" "$DIST/accesspq-linux-x86_64" "$ROOT/control/dist/accesspq-control-linux-amd64"
[ -f "$DIST/accesspq-linux-x86_64-musl" ] && \
    package "$NAME-linux-x86_64-musl" "$DIST/accesspq-linux-x86_64-musl" "$ROOT/control/dist/accesspq-control-linux-amd64"
[ -f "$DIST/accesspq-macos-x86_64" ] && \
    package "$NAME-macos-x86_64" "$DIST/accesspq-macos-x86_64" "$ROOT/control/dist/accesspq-control-darwin-amd64"
[ -f "$DIST/accesspq-macos-aarch64" ] && \
    package "$NAME-macos-arm64" "$DIST/accesspq-macos-aarch64" "$ROOT/control/dist/accesspq-control-darwin-arm64"
[ -f "$DIST/accesspq-windows-x86_64.exe" ] && package_windows

# ------------------------------------------------------------- checksums ----
cd "$DIST"
rm -f SHA256SUMS
sha256sum ./*.tar.gz ./*.zip > SHA256SUMS 2>/dev/null || true
echo
echo "the distribution is in $DIST:"
ls -la "$DIST"

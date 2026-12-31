#!/usr/bin/env bash
# Shared helpers of the example scripts.
#
# Every example script sources this file. It answers one question, the same
# way everywhere: **where is the `accesspq` binary?**
#
# The scripts used to hard-code `/opt/at/release/accesspq`, which is where
# the build machine of the author happens to put its `CARGO_TARGET_DIR`.
# They failed out of the box on every other machine. The binary is now
# looked up in this order:
#
#   1. the `BIN` environment variable, when it is set;
#   2. `$CARGO_TARGET_DIR/release/accesspq`, when `CARGO_TARGET_DIR` is set;
#   3. `target/release/accesspq` then `target/debug/accesspq` in the source
#      tree of this checkout;
#   4. `accesspq` on the `PATH`.
#
# When none of them exists, the script builds it — with `cargo build
# --release` — or stops with a message that says exactly what to do.

# The root of the source tree, whatever the directory the script is called
# from.
accesspq_root() {
    cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd
}

# Print the path of the `accesspq` binary, building it when it is missing.
#
# Usage: BIN=$(accesspq_binary)
accesspq_binary() {
    local root
    root=$(accesspq_root)

    local candidates=()
    if [ -n "${BIN:-}" ]; then
        # An explicit BIN is never second-guessed.
        if [ -x "$BIN" ]; then
            printf '%s\n' "$BIN"
            return 0
        fi
        echo "BIN is set to '$BIN', which is not an executable file." >&2
        return 1
    fi

    if [ -n "${CARGO_TARGET_DIR:-}" ]; then
        candidates+=("$CARGO_TARGET_DIR/release/accesspq" "$CARGO_TARGET_DIR/debug/accesspq")
    fi
    candidates+=("$root/target/release/accesspq" "$root/target/debug/accesspq")

    local candidate
    for candidate in "${candidates[@]}"; do
        if [ -x "$candidate" ]; then
            printf '%s\n' "$candidate"
            return 0
        fi
    done

    if command -v accesspq >/dev/null 2>&1; then
        command -v accesspq
        return 0
    fi

    # Nothing was found: build it, once, from this checkout.
    if command -v cargo >/dev/null 2>&1; then
        echo "== the accesspq binary was not found: building it (cargo build --release)" >&2
        if (cd "$root" && cargo build --release >/dev/null); then
            if [ -x "$root/target/release/accesspq" ]; then
                printf '%s\n' "$root/target/release/accesspq"
                return 0
            fi
        fi
    fi

    cat >&2 <<EOF
The accesspq binary was not found.

Build it first:

    cd $root && cargo build --release

or point the script at an existing binary:

    BIN=/path/to/accesspq $0
EOF
    return 1
}

# A working directory for the examples, inside the source tree.
#
# The scripts used to write in `/workspace/.tmp/...`, which does not exist on
# most machines. The directory is now created next to the sources, and it can
# be moved with `HOME_DIR`.
#
# Usage: WORK_DIR=$(accesspq_work_dir chat-e2e)
accesspq_work_dir() {
    local name=${1:-accesspq-example}
    local root
    root=$(accesspq_root)
    printf '%s\n' "${HOME_DIR:-$root/.tmp/$name}"
}

#!/usr/bin/env bash
# Live test of the identity model: the names, the collisions and the
# directories of the organisations.
#
# The binary is found automatically (see scripts/lib.sh); set BIN to use a
# particular one.
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
# shellcheck source=scripts/lib.sh
. "$ROOT/scripts/lib.sh"

BIN=$(accesspq_binary)
HOME_DIR=$(accesspq_work_dir identity-e2e)

echo "== binary: $BIN"

rm -rf "$HOME_DIR"
mkdir -p "$HOME_DIR"
export HOME="$HOME_DIR"

PKI="$HOME_DIR/pki"
WORK="$HOME_DIR/work"
mkdir -p "$WORK"

echo "== identities"
"$BIN" identity create alice >/dev/null
"$BIN" identity create bob >/dev/null
"$BIN" identity create mallory >/dev/null

echo "== the creation never replaces an identity silently"
if "$BIN" identity create alice >/dev/null 2>"$WORK/error.txt"; then
    echo "FAIL: the identity was replaced"
    exit 1
fi
grep -q "already exists" "$WORK/error.txt" && echo "OK: the refusal is explicit"

echo "== the contacts and their aliases"
"$BIN" identity export bob --output "$WORK/bob.json" >/dev/null
"$BIN" identity export mallory --output "$WORK/mallory.json" >/dev/null
"$BIN" identity add --identity alice --input "$WORK/bob.json" --alias "Bob (work)" >/dev/null
"$BIN" identity add --identity alice --input "$WORK/mallory.json" --alias "Mallo (work)" >/dev/null

# The alias of a contact is unique.
if "$BIN" identity add --identity alice --input "$WORK/mallory.json" --alias "Bob (work)" \
    >/dev/null 2>"$WORK/error.txt"; then
    echo "FAIL: the nickname was taken twice"
    exit 1
fi
grep -qE "alias|fingerprint" "$WORK/error.txt" && echo "OK: the alias is unique"

# The resolution accepts the identifier, the fingerprint, the name and the
# alias.
BOB_ID=$("$BIN" identity show bob --json | python3 -c 'import json,sys; print(json.load(sys.stdin)["identifier"])')
BOB_FP=$("$BIN" identity show bob --json | python3 -c 'import json,sys; print(json.load(sys.stdin)["fingerprint"])')
for query in "$BOB_ID" "$BOB_FP" "bob" "Bob (work)"; do
    "$BIN" identity verify --identity alice --peer "$query" >/dev/null \
        || { echo "FAIL: the query $query was not resolved"; exit 1; }
done
echo "OK: the peer is resolved by the identifier, the fingerprint, the name and the alias"

echo "== the directory of the organisation"
"$BIN" pki init --key-type ed25519 --root "$PKI" >/dev/null
"$BIN" pki bind --identity alice --name alice --root "$PKI" >/dev/null
"$BIN" pki bind --identity bob --name bob --root "$PKI" >/dev/null

# A name is bound to one identity.
if "$BIN" pki bind --identity mallory --name alice --root "$PKI" >/dev/null 2>"$WORK/error.txt"; then
    echo "FAIL: the name was bound twice"
    exit 1
fi
grep -q "already bound" "$WORK/error.txt" && echo "OK: the name is bound to one identity"

"$BIN" pki directory --organization "Test Organisation" --output "$WORK/directory.json" --root "$PKI" >/dev/null
grep -q '"signature"' "$WORK/directory.json" && echo "OK: the directory is signed"

# A tampered directory is refused.
python3 - "$WORK/directory.json" <<'PY'
import json, sys
path = sys.argv[1]
document = json.load(open(path))
document["entries"][0]["name"] = "mallory"
json.dump(document, open(path, "w"))
PY
if "$BIN" identity trust --input "$WORK/directory.json" --ca "$PKI/ca.crt" \
    >/dev/null 2>"$WORK/error.txt"; then
    echo "FAIL: the tampered directory was trusted"
    exit 1
fi
grep -q "signature" "$WORK/error.txt" && echo "OK: the tampered directory is refused"

# The real directory is trusted.
"$BIN" pki directory --organization "Test Organisation" --output "$WORK/directory.json" --root "$PKI" >/dev/null
"$BIN" identity trust --input "$WORK/directory.json" --ca "$PKI/ca.crt" >/dev/null
"$BIN" identity trusted >/dev/null
echo "OK: the directory of the organisation is trusted"

echo
echo "all the checks passed"

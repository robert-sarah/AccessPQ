#!/usr/bin/env bash
# Live end-to-end encrypted chat test.
#
# Two identities exchange a message through the relay. The relay only ever
# sees an opaque payload.
#
# The binary is found automatically (see scripts/lib.sh); set BIN to use a
# particular one.
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
# shellcheck source=scripts/lib.sh
. "$ROOT/scripts/lib.sh"

BIN=$(accesspq_binary)
HOME_DIR=$(accesspq_work_dir chat-e2e)
PORT=${PORT:-9443}
ADDR="127.0.0.1:${PORT}"

echo "== binary: $BIN"

rm -rf "$HOME_DIR"
mkdir -p "$HOME_DIR"
export HOME="$HOME_DIR"

PKI="$HOME_DIR/.accesspq/pki"
CFG="$HOME_DIR/accesspq.toml"

echo "== authority, server certificate and client certificate"
"$BIN" pki init "AccessPQ Chat Test CA" --root "$PKI" >/dev/null
"$BIN" pki issue server.test --days 30 --san server.test --san localhost --san 127.0.0.1 --root "$PKI" >/dev/null
# The server authenticates its clients by default: the two peers present a
# certificate that the same authority signed.
"$BIN" pki issue peer.test --days 30 --usage client --root "$PKI" >/dev/null

cat > "$CFG" <<EOF
[server]
listen = "${ADDR}"
file_dir = "${HOME_DIR}/files"

[tls]
cert = "${PKI}/certs/server.test.crt"
key = "${PKI}/certs/server.test.key"
ca = "${PKI}/ca.crt"
# Mutual TLS is on by default: the clients must present a certificate.
mtls = true
require_pq = true
alpn = "accesspq/1"
# The certificate this node presents when it connects, as a client.
client_cert = "${PKI}/certs/peer.test.crt"
client_key = "${PKI}/certs/peer.test.key"

[client]
ca = "${PKI}/ca.crt"
sni = "server.test"

[control]
metrics = false

[audit]
enabled = false
EOF

echo "== identities"
"$BIN" --config "$CFG" identity create alice >/dev/null
"$BIN" --config "$CFG" identity create bob >/dev/null
"$BIN" --config "$CFG" identity export bob --output "$HOME_DIR/bob.json" >/dev/null
"$BIN" --config "$CFG" identity export alice --output "$HOME_DIR/alice.json" >/dev/null
"$BIN" --config "$CFG" identity add --identity alice --input "$HOME_DIR/bob.json" >/dev/null
"$BIN" --config "$CFG" identity add --identity bob --input "$HOME_DIR/alice.json" >/dev/null

ALICE_ID=$("$BIN" --config "$CFG" identity show alice --json | python3 -c 'import json,sys; print(json.load(sys.stdin)["identifier"])')
BOB_ID=$("$BIN" --config "$CFG" identity show bob --json | python3 -c 'import json,sys; print(json.load(sys.stdin)["identifier"])')
echo "   alice: $ALICE_ID"
echo "   bob  : $BOB_ID"

# The peers verify each other out of band: a conversation with an unverified
# peer is refused.
"$BIN" --config "$CFG" identity verify --identity alice --peer "$BOB_ID" >/dev/null
"$BIN" --config "$CFG" identity verify --identity bob --peer "$ALICE_ID" >/dev/null
echo "   the peers are verified"

echo "== server"
"$BIN" --config "$CFG" serve --listen "$ADDR" --no-audit > "$HOME_DIR/server.log" 2>&1 &
SERVER_PID=$!
trap 'kill $SERVER_PID 2>/dev/null || true' EXIT
sleep 2

echo "== bob waits for the conversation"
"$BIN" --config "$CFG" chat --server "$ADDR" --identity bob --peer "$ALICE_ID" \
    --conversation team --duration 8 > "$HOME_DIR/bob.log" 2>&1 &
BOB_PID=$!
sleep 1

echo "== alice sends the message"
"$BIN" --config "$CFG" chat --server "$ADDR" --identity alice --peer "$BOB_ID" \
    --conversation team --message "the eagle lands at dawn" --duration 5 \
    > "$HOME_DIR/alice.log" 2>&1 || true

wait $BOB_PID || true

echo
echo "---- bob output"
cat "$HOME_DIR/bob.log"
echo "---- alice output"
cat "$HOME_DIR/alice.log"

echo
echo "== the relay never sees the clear text"
if grep -q "the eagle lands at dawn" "$HOME_DIR/server.log"; then
    echo "FAIL: the clear text appears in the log of the server"
    exit 1
fi
echo "OK: the clear text does not appear in the log of the server"

if ! grep -q "the eagle lands at dawn" "$HOME_DIR/bob.log"; then
    echo "FAIL: bob did not decrypt the message"
    exit 1
fi
echo "OK: bob decrypted the message"

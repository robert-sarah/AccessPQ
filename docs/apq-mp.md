# APQ-MP: the messaging protocol

Version 2.0.0.

APQ-MP is the application protocol of AccessPQ. It runs on the control
stream of a QUIC connection, and carries the application messages, the
acknowledgements, the subscriptions and the presence notifications.

The framing is defined in [spec.md §4](spec.md#4-apq-mp-the-framing).

---

## 1. The session

A session is the set of frames exchanged on the control stream of one QUIC
connection.

* The client **MUST** open the control stream first, and **MUST** write the
  32 byte session preamble before any frame (see
  [spec.md §3.4](spec.md#34-the-session-keys)).
* The server **MUST** accept the control stream, read the preamble, and
  **MUST NOT** send any frame before it has read it.
* Every frame carries a sequence number that increases by one per frame, per
  direction.
* The sequence numbers of the two directions are independent.

---

## 2. The control messages

The payload of a `DATA` frame holds a CBOR map with a `type` key. The
messages are the following.

### 2.1 `subscribe` / `unsubscribe`

```json
{"type": "subscribe", "topic": "alerts"}
```

The server **MUST** answer with an `ok` message. The subscription only
applies to the connection that sent it.

### 2.2 `publish`

```json
{"type": "publish", "topic": "alerts", "body": "the sensor is alive"}
```

The server **MUST** broadcast the message to every subscriber of the topic,
except the sender, and **MUST** answer the sender with an `ok` message.

The body **MAY** be compressed when it is larger than 1 KiB; the `COMPRESSED`
flag of the frame then signals it.

### 2.3 `history`

```json
{"type": "history", "topic": "alerts", "limit": 20}
```

The server answers with a `history` server message that holds the last
entries of the topic, from the most recent to the oldest.

### 2.4 `ack_stats`

The server answers with the statistics of the session: the number of
clients, the number of connections, the number of transfers in progress and
the number of entries of the history.

### 2.5 `chat`

```json
{"type": "chat", "conversation": "general", "body": "hello", "receipt": true}
```

The message is broadcast on the topic `chat:<conversation>`. When `receipt`
is true, the server answers the sender with an `ok` message that holds the
identifier of the parent message.

### 2.6 `chat_secure`

```json
{"type": "chat_secure", "conversation": "team",
 "payload": "<base64>", "handshake": "<base64>"}
```

The message is broadcast on the topic `chat:<conversation>`, exactly like
`chat`, but the payload is the ciphertext of an end-to-end encrypted
conversation. The relay forwards it without interpretation.

The `handshake` field holds the handshake of the session, encoded with CBOR
and then in base64. It is present on the first message of a session only;
the answers of the peer carry no ciphertext. The handshake is described in
[chat.md §2](chat.md#2-the-hybrid-handshake).

A `chat` message **MUST NOT** be used to carry the content of a
conversation: a client that receives one in a conversation it protects
**MUST** refuse it.

### 2.7 `presence`

```json
{"type": "presence", "state": "online", "expires_in": 30}
```

The presence notifications are broadcast to every client, whatever their
subscriptions.

### 2.8 `file_list`, `file_offer`, `file_accept`, `file_request`, `file_end`

The file transfer messages, described in [apq-ft.md](apq-ft.md).

### 2.9 `error`

```json
{"type": "error", "code": "not_found", "message": "no such topic"}
```

---

## 3. The flow control

The receiver holds a **credit window**, in bytes, that the sender **MUST NOT**
exceed. The window is refreshed by the acknowledgements: the bytes of a
cumulative acknowledgement give the credit back.

```
consume_credit(size):
    if credit - size < 0:
        raise FlowControlError
    credit -= size

refill_credit(size):
    credit += size
```

A sender that runs out of credit **MUST** wait for an acknowledgement before
writing again.

---

## 4. The acknowledgements

The receiver answers a frame that carries the `REQUIRE_ACK` flag with an
`ACK` frame.

```
cumulative: u32 BE      the highest sequence number received
bitmap_len: u16 BE
bitmap:     bitmap_len bytes
```

The bitmap is stored in little endian bytes: the bit `i` corresponds to the
sequence number `cumulative + i + 1`, and a set bit means that the frame is
missing.

A `NACK` frame carries the list of the missing sequence numbers, in the same
format.

The retransmission is **at most once** per frame: a frame that is received
twice is deduplicated with its message identifier (a UUIDv7).

---

## 5. The rate limiting

A session **MAY** hold a rate limiter, expressed in messages per second. When
the limit is reached, the session **MUST** refuse the message with an
`error` message whose code is `rate_limited`.

The limiter is a token bucket: the bucket holds one token per allowed
message, and it is refilled at the configured rate.

---

## 6. The compression

A payload larger than 1 KiB **MAY** be compressed with zstd, at the level 3.
The `COMPRESSED` flag of the frame signals it, and the receiver **MUST**
decompress it before handing it to the application.

The compression **MUST** be skipped when it does not help: the compressed
size **MUST** be smaller than the original size, otherwise the original is
sent.

---

## 7. The end-to-end encryption

A frame that carries an end-to-end encrypted payload **MUST** set the
`E2EE` flag. The relay never sees the clear text of the body: the payload is
the ciphertext of the conversation, as described in [chat.md](chat.md).

The bodies of the conversations are **never** stored in the history of the
relay: only the topic, the publisher and the timestamp are kept. The relay
is a relay.

The bodies of the publications **MUST NOT** be stored when the
`server.e2ee_relay` setting is enabled. The setting has no effect on the
conversations, whose bodies are never stored.

---

## 8. The presence

The presence states are `online`, `offline` and `typing`. The `expires_in`
field carries the number of seconds after which the state is considered
stale.

---

## 9. The error handling

| Code | Meaning |
|---|---|
| `not_found` | The requested object does not exist |
| `rate_limited` | The rate limit of the session is reached |
| `request_failed` | The request could not be fulfilled |
| `invalid_message` | The payload could not be decoded |
| `flow_control` | The credit window is exhausted |
| `too_large` | The payload exceeds the configured maximum |

An error **MUST NOT** close the session: the sender may retry.

---

## 10. The interoperability

The framing is stable: a frame produced by version 2.0.0 **MUST** be
accepted by every later version, and a later version **MUST NOT** change the
meaning of an existing field.

The version byte **MUST** be incremented when a change breaks the
compatibility, and the new version **MUST** be refused by the older peers
with an `error` message whose code is `invalid_message`.

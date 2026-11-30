# APQ-FT: the file transfer protocol

Version 2.0.0.

APQ-FT transfers files over a QUIC connection, with a strong integrity
guarantee and the ability to resume an interrupted transfer.

---

## 1. The principles

* A file is split into **chunks** of a fixed size, 64 KiB by default.
* The chunks travel on **unidirectional streams**, in parallel.
* Every chunk carries the **BLAKE3** digest of its content.
* The transfer announces the **BLAKE3** digest of the whole file, which the
  receiver checks before the file is made available.
* The state of a transfer is persisted after every chunk, so that an
  interrupted transfer can be resumed.

---

## 2. The messages

| Message | Direction | Content |
|---|---|---|
| `file_offer` | client → server | The description of the file |
| `file_accept` | server → client | The acceptance, or the refusal |
| `file_list` | client → server | The request for the list of the files |
| `file_request` | client → server | The request for a file the server holds |
| `file_end` | both | The end of the transfer, and the result |
| `chunk_start` | both | The first frame of a file stream |

### 2.1 `file_offer`

```json
{
  "type": "file_offer",
  "offer": {
    "id": "0190f3a2-…",
    "name": "report.pdf",
    "size": 3145728,
    "hash": "blake3:6f1e…",
    "chunks": 48,
    "chunk_size": 65536,
    "compressed": true
  }
}
```

The server **MUST** refuse the offer when the size exceeds
`server.max_file_size` or when the number of chunks exceeds
`server.max_chunks`. The refusal carries the reason.

### 2.2 `file_accept`

```json
{"type": "file_accept", "accept": {"id": "0190f3a2-…", "accepted": true, "reason": null}}
```

### 2.3 `file_end`

```json
{"type": "file_end", "id": "0190f3a2-…", "hash_verified": true}
```

The server sends it once every chunk is received and the global hash is
verified. The client sends it to announce that it has sent every chunk.

**The server waits for the transfer to be complete before it answers**, the
last chunks possibly being still in flight when the notice arrives.

---

## 3. The file streams

Every chunk of a file travels on a single unidirectional stream, which opens
with a `chunk_start` message:

```
chunk_start { transfer_id }
chunk       { index, total, hash, compressed, data }
chunk       { … }
```

The `chunk` frames carry the `CHUNK` frame type.

The receiver **MUST** write every chunk at the offset `index × chunk_size`,
so the chunks may be received in any order.

The sender **MUST** finish the stream when it has sent every chunk, and
**MUST** wait for the acknowledgement of the peer before it announces the end
of the transfer.

---

## 4. The chunk encoding

The chunk is encoded with a compact binary format, and not with CBOR: the
content is mostly opaque bytes, and CBOR would store it as an array of
integers, which doubles the size of every chunk on the wire.

```
 0        1        2                10               18      20
 +--------+--------+----------------+----------------+-------+
 | version| flags  | index (8, BE)   | total (8, BE)  | hash  |
 +--------+--------+----------------+----------------+-------+
 | hash length (2, BE) | the hash, raw bytes                   |
 +----------------------+------------------------------------+
 | content length (4, BE)                                      |
 +------------------------------------------------------------+
 | the content, possibly compressed                             |
 +------------------------------------------------------------+
```

* the **version** is `0x01`;
* the **flags** hold the compression bit in the least significant bit;
* the **hash** is the BLAKE3 digest of the content, in its raw 32 byte form;
* the **content** is the compressed content when the flag is set.

The digest is computed on the content **as it is sent**: the receiver
verifies the digest before it decompresses the content.

---

## 5. The compression

The chunks **MAY** be compressed with zstd, at the level 3. The compression is
skipped when it does not help: when the compressed content is not smaller than
the original, the original is sent and the compression flag is cleared.

The compression is applied per chunk, never to the whole file: a transfer
therefore never needs to hold the whole file in memory.

---

## 6. The resumption

The receiver keeps a **resume state** for every transfer:

| Field | Meaning |
|---|---|
| `id` | The identifier of the transfer |
| `name` | The sanitised name of the file |
| `size` | The size of the file |
| `hash` | The global BLAKE3 digest |
| `chunk_count` | The number of chunks |
| `chunk_size` | The size of a chunk |
| `bitmap` | The bitmap of the received chunks |

The state is written atomically after every chunk, so that an interruption
never leaves a corrupted state on the disk.

When a client offers a file whose identifier is already known, the receiver
restores the state and only asks for the missing chunks.

The bitmap follows the same convention as the acknowledgement bitmap: the
bit `i` corresponds to the chunk `i`.

---

## 7. The integrity

Three levels of integrity are enforced:

1. **Per chunk** — the BLAKE3 digest of the content is checked when the
   chunk is received. A chunk that does not match **MUST** abort the
   transfer.
2. **Per file** — the BLAKE3 digest of the whole file is checked when the
   last chunk arrives. A file that does not match **MUST** be removed, and
   the transfer **MUST** be reported as failed.
3. **Per session** — every frame carries a MAC that covers the header and
   the payload.

---

## 8. The path sanitisation

Every file name that comes from the network **MUST** be sanitised before it
reaches the filesystem:

* the name **MUST NOT** hold a path separator (`/` or `\`), nor a NUL byte;
* the name **MUST NOT** be `.` or `..`, nor hold a `..` element;
* the name **MUST NOT** be absolute;
* the length of the name **MUST NOT** exceed 255 bytes.

The file is then written **inside** the directory of the receiver, and the
resolved path **MUST** be checked to be a direct child of it.

---

## 9. The limits

| Setting | Default | Meaning |
|---|---|---|
| `server.max_file_size` | 8 GiB | The largest accepted file |
| `server.max_chunks` | 131 072 | The largest number of chunks |
| `transfer.chunk_size` | 65 536 | The size of a chunk |
| `transfer.chunks` | 8 | The number of parallel streams |
| `transfer.verify` | true | The verification of the global hash |

The sender **MUST NOT** open more unidirectional streams than the receiver
advertises.

---

## 10. The error handling

| Situation | Behaviour |
|---|---|
| The file is too large | The offer is refused, with the reason |
| A chunk does not match its digest | The transfer is aborted |
| The global hash does not match | The file is removed, the transfer fails |
| The name is not acceptable | The offer is refused |
| The connection is lost | The resume state is kept, the transfer can resume |

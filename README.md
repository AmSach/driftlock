# DriftLock

DriftLock is a tiny, dependency-free Python protocol core for intermittently connected sensors, robots, and field nodes. It adds authenticated framing and persistent replay protection without requiring a broker, clock synchronisation, or a heavyweight networking stack.

## Why it exists

Store-and-forward networks can deliver the same packet more than once, deliver packets out of order, or expose messages to an untrusted relay. DriftLock handles the boring security boundary in one small module:

- HMAC-SHA256 authentication with a truncated 16-byte tag
- Fixed binary framing with an explicit payload limit
- Per-sender sequence numbers
- Persistent bounded replay window
- Standard-library only

It is a protocol building block, not a complete transport or encryption scheme. Use an authenticated-encryption layer when payload confidentiality is required.

## Quick start

```bash
python3 driftlock.py --demo
python3 -m pytest -q
```

The demo creates and verifies a frame containing `temperature=24.5`. The tests cover tampering, malformed input, persistence, replay, stale packets, empty payloads, and the maximum payload boundary.

## API

```python
from driftlock import ReplayWindow, decode, encode

key = b"use-a-random-secret-at-least-16-bytes"
wire = encode("sensor-7", 42, b"temperature=24.5", key)
message = decode(wire, key)

window = ReplayWindow("state/replay.json")
if window.accept(message):
    print(message.payload)
```

Generate production keys with a cryptographically secure random source, for example `secrets.token_bytes(32)`. Never commit keys or replay state to a public repository.

## Wire format

```
magic[4] | sender[16] | sequence[8] | length[4] | payload[length] | tag[16]
```

All integer fields are network byte order. The tag is the first 16 bytes of HMAC-SHA256 over the complete header and payload.

## Design limits

- Sender IDs are 1–16 UTF-8 bytes.
- Payloads are capped at 4096 bytes.
- Sequence numbers are unsigned 64-bit integers.
- The default replay window retains 128 sequence numbers per sender.
- State is written using a temporary file followed by an atomic replace.

## Security notes

DriftLock authenticates integrity and origin, but does not hide payload contents. Sequence numbers must not be reused with the same sender key. Rotate keys deliberately and coordinate replay-state migration when deploying across a fleet.

## License

MIT

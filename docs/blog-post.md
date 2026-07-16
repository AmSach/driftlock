# I built DriftLock for networks that disappear

Most messaging examples assume a healthy network: connect, send, receive, done. Field sensors, robots, and disaster-response nodes do not get that luxury. Links disappear, packets are forwarded by multiple peers, and the same message can arrive several times.

I built DriftLock as a small protocol core for that environment. It provides authenticated binary frames and a persistent replay window in one dependency-free Python module.

## The protocol

A frame contains a magic value, a fixed-size sender ID, a monotonic sequence number, a payload length, the payload, and a 16-byte HMAC-SHA256 tag. Decoding validates the header and length before checking the tag, so malformed input cannot quietly turn into an accepted message.

The replay filter stores a bounded set of sequence numbers per sender. A duplicate is rejected. A packet older than the configured window is rejected. State is persisted through a temporary file and atomic replacement, which matters when the process restarts after a power loss.

## What I deliberately did not build

DriftLock is not encryption and it is not a transport. The payload remains visible, and delivery is someone else's job. Keeping those boundaries explicit makes the module easier to audit and reuse with acoustic, LoRa, UDP, or store-and-forward transports.

## Try it

```bash
git clone https://github.com/AmSach/driftlock
cd driftlock
python3 driftlock.py --demo
python3 -m pytest -q
```

The project is intentionally small enough to read in one sitting. Feedback is welcome on key rotation, replay-state migration, and whether the wire format should reserve version bits for future authenticated-encryption support.

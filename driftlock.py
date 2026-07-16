#!/usr/bin/env python3
"""Deterministic framing and replay protection for intermittent links."""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import secrets
import struct
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Iterable, Optional, Set, Tuple

MAGIC = b"DLK1"
HEADER = struct.Struct("!4s16sQI")
MAX_PAYLOAD = 4096


class DriftLockError(ValueError):
    """Raised when a frame is malformed or fails authentication."""


@dataclass(frozen=True)
class Frame:
    """Decoded authenticated frame."""

    sender: str
    sequence: int
    payload: bytes


def _key_bytes(key: bytes | str) -> bytes:
    """Validate and normalise an HMAC key."""
    if isinstance(key, str):
        key = key.encode("utf-8")
    if not isinstance(key, bytes) or len(key) < 16:
        raise DriftLockError("key must contain at least 16 bytes")
    return key


def _sender_bytes(sender: str) -> bytes:
    """Encode a non-empty sender identifier into the fixed frame field."""
    if not isinstance(sender, str) or not sender or len(sender.encode("utf-8")) > 16:
        raise DriftLockError("sender must be 1-16 UTF-8 bytes")
    return sender.encode("utf-8").ljust(16, b"\0")


def encode(sender: str, sequence: int, payload: bytes, key: bytes | str) -> bytes:
    """Create an authenticated frame.

    Args:
        sender: Stable node identifier, up to 16 UTF-8 bytes.
        sequence: Monotonic non-negative message sequence.
        payload: Message bytes, capped at 4096 bytes.
        key: Shared HMAC-SHA256 secret, at least 16 bytes.
    Returns:
        Wire frame containing header, payload, and 16-byte authentication tag.
    Raises:
        DriftLockError: If an input is invalid.
    """
    secret = _key_bytes(key)
    if not isinstance(sequence, int) or isinstance(sequence, bool) or not 0 <= sequence <= 2**64 - 1:
        raise DriftLockError("sequence must be an unsigned 64-bit integer")
    if not isinstance(payload, bytes) or len(payload) > MAX_PAYLOAD:
        raise DriftLockError("payload must be bytes no larger than 4096 bytes")
    body = HEADER.pack(MAGIC, _sender_bytes(sender), sequence, len(payload)) + payload
    return body + hmac.new(secret, body, hashlib.sha256).digest()[:16]


def decode(frame: bytes, key: bytes | str) -> Frame:
    """Authenticate and decode one frame, rejecting malformed input."""
    secret = _key_bytes(key)
    if not isinstance(frame, bytes) or len(frame) < HEADER.size + 16:
        raise DriftLockError("frame is too short")
    magic, sender_raw, sequence, length = HEADER.unpack(frame[: HEADER.size])
    if magic != MAGIC or length > MAX_PAYLOAD:
        raise DriftLockError("invalid frame header")
    expected_len = HEADER.size + length + 16
    if len(frame) != expected_len:
        raise DriftLockError("frame length mismatch")
    body, tag = frame[:-16], frame[-16:]
    if not hmac.compare_digest(hmac.new(secret, body, hashlib.sha256).digest()[:16], tag):
        raise DriftLockError("authentication failed")
    sender = sender_raw.rstrip(b"\0").decode("utf-8")
    return Frame(sender=sender, sequence=sequence, payload=body[HEADER.size : HEADER.size + length])


class ReplayWindow:
    """Bounded persistent replay filter keyed by sender and sequence."""

    def __init__(self, path: str | Path, window: int = 128) -> None:
        if not isinstance(window, int) or window < 1 or window > 4096:
            raise ValueError("window must be between 1 and 4096")
        self.path = Path(path)
        self.window = window
        self._seen: Dict[str, Set[int]] = {}
        self._load()

    def _load(self) -> None:
        """Load state defensively, treating a missing file as empty."""
        if not self.path.exists():
            return
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
            if not isinstance(raw, dict):
                raise ValueError("state must be an object")
            self._seen = {str(k): {int(v) for v in values} for k, values in raw.items() if isinstance(values, list)}
        except (OSError, ValueError, TypeError, json.JSONDecodeError) as exc:
            raise DriftLockError(f"cannot load replay state: {exc}") from exc

    def accept(self, frame: Frame) -> bool:
        """Return true once for a sequence; reject duplicates and stale values."""
        if not isinstance(frame, Frame):
            raise TypeError("frame must be a Frame")
        seen = self._seen.setdefault(frame.sender, set())
        if frame.sequence in seen:
            return False
        if seen and frame.sequence < max(seen) - self.window + 1:
            return False
        seen.add(frame.sequence)
        cutoff = max(seen) - self.window + 1
        seen.intersection_update(range(cutoff, max(seen) + 1))
        self.path.parent.mkdir(parents=True, exist_ok=True)
        temp = self.path.with_suffix(self.path.suffix + ".tmp")
        temp.write_text(json.dumps({k: sorted(v) for k, v in self._seen.items()}), encoding="utf-8")
        temp.replace(self.path)
        return True


def demo() -> Dict[str, Any]:
    """Run a deterministic local encode/decode and replay demonstration."""
    key = b"driftlock-demo-key-2026"
    wire = encode("node-a", 7, b"temperature=24.5", key)
    decoded = decode(wire, key)
    return {"sender": decoded.sender, "sequence": decoded.sequence, "payload": decoded.payload.decode(), "bytes": len(wire)}


def main(argv: Optional[Iterable[str]] = None) -> int:
    """Run the command-line demonstration."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--demo", action="store_true", help="run the local framing demo")
    args = parser.parse_args(argv)
    if args.demo:
        print(json.dumps(demo(), indent=2))
        return 0
    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

from __future__ import annotations

import tempfile
from pathlib import Path

import pytest

from driftlock import DriftLockError, Frame, ReplayWindow, decode, encode

KEY = b"0123456789abcdef"


def test_round_trip() -> None:
    frame = decode(encode("node-a", 1, b"hello", KEY), KEY)
    assert frame == Frame("node-a", 1, b"hello")


def test_tamper_is_rejected() -> None:
    wire = bytearray(encode("node-a", 1, b"hello", KEY))
    wire[-1] ^= 1
    with pytest.raises(DriftLockError, match="authentication"):
        decode(bytes(wire), KEY)


def test_bad_inputs_are_rejected() -> None:
    with pytest.raises(DriftLockError):
        encode("", 1, b"x", KEY)
    with pytest.raises(DriftLockError):
        encode("node-a", 1, b"x", b"short")
    with pytest.raises(DriftLockError):
        decode(b"", KEY)


def test_replay_window_persists_and_rejects_stale() -> None:
    with tempfile.TemporaryDirectory() as directory:
        state = Path(directory) / "replay.json"
        window = ReplayWindow(state, window=2)
        assert window.accept(Frame("node-a", 3, b""))
        assert not window.accept(Frame("node-a", 3, b""))
        assert window.accept(Frame("node-a", 4, b""))
        assert not window.accept(Frame("node-a", 1, b""))
        restored = ReplayWindow(state, window=2)
        assert not restored.accept(Frame("node-a", 4, b""))


def test_empty_and_max_payloads() -> None:
    assert decode(encode("n", 0, b"", KEY), KEY).payload == b""
    payload = b"x" * 4096
    assert decode(encode("n", 2**64 - 1, payload, KEY), KEY).payload == payload
    with pytest.raises(DriftLockError):
        encode("n", 1, b"x" * 4097, KEY)

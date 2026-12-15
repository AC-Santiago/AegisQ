"""Deterministic prefix-consumption checks, not an RSS or total-memory bound.

Final bytes (or a header alone) cannot exclude eager buffering. These probes
allow no lookahead: one plaintext chunk per frame, and header + one complete
ciphertext frame for the first plaintext output. Inputs are produced lazily.
"""

import unittest
from collections.abc import Iterator
from itertools import chain

from aegisq import AegisCipher, SecurityLevel
from aegisq.exceptions import DecryptionError

LEVELS = (
    (SecurityLevel.ML_KEM_512, 784),
    (SecurityLevel.ML_KEM_768, 1104),
    (SecurityLevel.ML_KEM_1024, 1584),
)


def _plaintext() -> Iterator[bytes]:
    for index, size in enumerate((8, 3, 5)):
        yield bytes([65 + index]) * size


class _Probe:
    """Record actual iterator events, including attempted overconsumption/EOF."""

    def __init__(self, source: Iterator[bytes]) -> None:
        self.source = source
        self.events: list[str] = []
        self.allowed = 0
        self.pulls = 0

    def __iter__(self) -> "_Probe":
        self.events.append("iter")
        return self

    def __next__(self) -> bytes:
        self.events.append("next")
        self.pulls += 1
        if self.pulls > self.allowed:
            raise AssertionError(
                f"producer overconsumption: {self.pulls} > {self.allowed}"
            )
        return next(self.source)


class TestStreamProgress(unittest.TestCase):
    def test_encrypt_header_and_two_frames_before_exhaustion(self) -> None:
        for level, header_size in LEVELS:
            with self.subTest(level=level):
                cipher = AegisCipher(level=level)
                kp = cipher.generate_keypair()
                source = _Probe(_plaintext())
                encrypted = cipher.encrypt_stream(kp.public_key, source, chunk_size=8)
                self.assertEqual(source.events, [])
                header = next(encrypted)
                self.assertEqual(source.events, [])
                self.assertEqual(len(header), header_size)
                self.assertEqual(header[-4:], b"\x00\x00\x00\x08")
                frames = [header]
                for count, size in ((1, 8), (2, 3), (3, 5)):
                    source.allowed = count
                    frame = next(encrypted)
                    self.assertEqual(source.events, ["iter"] + ["next"] * count)
                    self.assertEqual(frame[:4], size.to_bytes(4, "big"))
                    self.assertEqual(len(frame), size + 20)
                    frames.append(frame)
                source.allowed = 4  # Exactly one unsuccessful pull discovers EOF.
                eof = next(encrypted)
                self.assertEqual(source.events, ["iter"] + ["next"] * 4)
                self.assertEqual(eof[:4], b"\x00" * 4)
                self.assertEqual(len(eof), 20)
                frames.append(eof)
                with self.assertRaises(StopIteration):
                    next(encrypted)
                self.assertEqual(source.events, ["iter"] + ["next"] * 4)
                recovered = list(cipher.decrypt_stream(kp.secret_key, frames))
                self.assertEqual(recovered, [b"A" * 8, b"B" * 3, b"C" * 5])

    def test_decrypt_two_frames_progressively_and_stop_at_authenticated_eof(
        self,
    ) -> None:
        for level, _ in LEVELS:
            with self.subTest(level=level):
                cipher = AegisCipher(level=level)
                kp = cipher.generate_keypair()

                ciphertext = cipher.encrypt_stream(
                    kp.public_key, _plaintext(), chunk_size=8
                )
                # A read past authenticated EOF would consume the next package.
                source = _Probe(chain(ciphertext, (b"outside this package",)))
                decrypted = cipher.decrypt_stream(kp.secret_key, source)
                self.assertEqual(source.events, [])
                recovered = []
                for count, expected in ((2, b"A" * 8), (3, b"B" * 3), (4, b"C" * 5)):
                    source.allowed = count
                    recovered.append(next(decrypted))
                    self.assertEqual(recovered[-1], expected)
                    self.assertEqual(source.events, ["iter"] + ["next"] * count)
                source.allowed = (
                    5  # EOF tag, but no source exhaustion or trailing read.
                )
                with self.assertRaises(StopIteration):
                    next(decrypted)
                self.assertEqual(source.events, ["iter"] + ["next"] * 5)
                self.assertEqual(b"".join(recovered), b"AAAAAAAABBBCCCCC")

    def test_authenticated_prefix_does_not_hide_late_stream_errors(self) -> None:
        for level, _ in LEVELS:
            cipher = AegisCipher(level=level)
            kp = cipher.generate_keypair()
            frames = list(
                cipher.encrypt_stream(kp.public_key, _plaintext(), chunk_size=8)
            )
            bad_data = frames[3][:-1] + bytes([frames[3][-1] ^ 1])
            bad_eof = frames[4][:-1] + bytes([frames[4][-1] ^ 1])
            cases = (
                (
                    "missing EOF",
                    frames[:-1],
                    True,
                    5,
                    "stream ended without EOF marker",
                ),
                (
                    "truncated frame",
                    frames[:3] + [frames[3][:-1]],
                    False,
                    5,
                    "frame truncated: expected 25 bytes, got 24",
                ),
                (
                    "altered data tag",
                    frames[:3] + [bad_data, frames[4]],
                    False,
                    4,
                    None,
                ),
                ("altered EOF tag", frames[:4] + [bad_eof], True, 5, None),
            )
            for name, chunks, third_is_valid, pulls, message in cases:
                with self.subTest(level=level, case=name):
                    source = _Probe(iter(chunks))
                    decrypted = cipher.decrypt_stream(kp.secret_key, source)
                    for count, expected in ((2, b"A" * 8), (3, b"B" * 3)):
                        source.allowed = count
                        self.assertEqual(next(decrypted), expected)
                        self.assertEqual(source.events, ["iter"] + ["next"] * count)
                    source.allowed = pulls
                    if third_is_valid:
                        self.assertEqual(next(decrypted), b"C" * 5)
                    with self.assertRaises(DecryptionError) as error:
                        next(decrypted)
                    if message is not None:
                        self.assertEqual(str(error.exception), message)
                    self.assertEqual(source.events, ["iter"] + ["next"] * pulls)
                    with self.assertRaises(StopIteration):
                        next(decrypted)
                    self.assertEqual(source.events, ["iter"] + ["next"] * pulls)

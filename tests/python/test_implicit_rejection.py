"""ML-KEM implicit rejection (FIPS 203 §7.3): an invalid ciphertext must never raise.

An error would be an oracle for chosen-ciphertext attacks. If one of these tests fails,
do not silence it: fix the implementation.
"""

from __future__ import annotations

import os
import pytest

from aegisq import AegisCipher, MlKem, SecurityLevel


ALL_LEVELS = [
    SecurityLevel.ML_KEM_512,
    SecurityLevel.ML_KEM_768,
    SecurityLevel.ML_KEM_1024,
]


def _level_name(level: SecurityLevel) -> str:
    """`SecurityLevel` is a PyO3 class without a `.name` attribute."""
    if level == SecurityLevel.ML_KEM_512:
        return "ML_KEM_512"
    if level == SecurityLevel.ML_KEM_768:
        return "ML_KEM_768"
    if level == SecurityLevel.ML_KEM_1024:
        return "ML_KEM_1024"
    return repr(level)


@pytest.fixture
def kem() -> MlKem:
    return MlKem()


@pytest.fixture
def valid_encapsulation(kem: MlKem):
    kp = kem.generate_keypair()
    capsule, ss = kem.encapsulate(kp.public_key)
    return kp, capsule, ss


class TestTamperedCapsuleNeverRaises:
    @pytest.mark.parametrize("level", ALL_LEVELS)
    def test_flip_every_byte_position(self, level: SecurityLevel) -> None:
        kem = MlKem(level=level)
        kp = kem.generate_keypair()
        capsule, original_ss = kem.encapsulate(kp.public_key)
        capsule_len = len(capsule)

        # 0xA5 exercises both high and low nibbles.
        for pos in range(capsule_len):
            tampered = bytearray(capsule)
            tampered[pos] ^= 0xA5

            try:
                recovered = kem.decapsulate(bytes(tampered), kp.secret_key)
            except Exception as exc:  # noqa: BLE001
                pytest.fail(
                    f"decapsulate raised {type(exc).__name__} at tamper position "
                    f"{pos} of {capsule_len} (level={_level_name(level)}): {exc}"
                )

            assert len(recovered) == 32, (
                f"rejection secret must be 32 bytes, got {len(recovered)} "
                f"at pos={pos} (level={_level_name(level)})"
            )

            assert recovered != original_ss, (
                f"rejection secret must differ from original at pos={pos} "
                f"(level={_level_name(level)}) — implicit rejection broken"
            )


class TestRejectionIndependence:
    """Equal outputs would let an attacker correlate tamperings with ciphertexts."""

    @pytest.mark.parametrize("level", ALL_LEVELS)
    def test_many_random_tamperings_produce_unique_outputs(
        self, level: SecurityLevel
    ) -> None:
        kem = MlKem(level=level)
        kp = kem.generate_keypair()
        capsule, _original_ss = kem.encapsulate(kp.public_key)

        # Birthday bound for 32 bytes: a collision in 64 samples is below 1 in 2^224.
        n_samples = 64
        outputs: set[bytes] = set()

        for i in range(n_samples):
            tampered = bytearray(capsule)
            # Deterministic masks make regressions easy to bisect; the `&` keeps them in 64 bits.
            mask = ((i + 1) * 0x9E3779B97F4A7C15 & 0xFFFFFFFFFFFFFFFF).to_bytes(
                8, "little"
            )
            for j in range(0, len(tampered) - 8, 8):
                for k in range(8):
                    tampered[j + k] ^= mask[k]

            recovered = kem.decapsulate(bytes(tampered), kp.secret_key)
            outputs.add(recovered)

        assert len(outputs) == n_samples, (
            f"expected {n_samples} distinct rejection secrets, got "
            f"{len(outputs)} (level={_level_name(level)}). Implicit rejection is "
            f"leaking information about the ciphertext."
        )


class TestRejectionDeterminism:
    @pytest.mark.parametrize("level", ALL_LEVELS)
    def test_repeated_decapsulation_is_stable(self, level: SecurityLevel) -> None:
        kem = MlKem(level=level)
        kp = kem.generate_keypair()
        capsule, _ = kem.encapsulate(kp.public_key)

        tampered = bytearray(capsule)
        tampered[0] ^= 0xFF
        tampered[-1] ^= 0xFF

        first = kem.decapsulate(bytes(tampered), kp.secret_key)
        for _ in range(10):
            again = kem.decapsulate(bytes(tampered), kp.secret_key)
            assert again == first, (
                "implicit rejection must be deterministic for the same "
                "(dk, c) pair — FIPS 203 §7.3"
            )


class TestWrongSecretKey:
    @pytest.mark.parametrize("level", ALL_LEVELS)
    def test_wrong_key_returns_32_bytes(self, level: SecurityLevel) -> None:
        kem = MlKem(level=level)
        kp_a = kem.generate_keypair()
        kp_b = kem.generate_keypair()

        capsule, original_ss = kem.encapsulate(kp_a.public_key)

        try:
            recovered = kem.decapsulate(capsule, kp_b.secret_key)
        except Exception as exc:  # noqa: BLE001
            pytest.fail(
                f"decapsulate with wrong key raised {type(exc).__name__} "
                f"for {_level_name(level)}: {exc}"
            )

        assert len(recovered) == 32
        # The probability of a collision is 2^-256.
        assert recovered != original_ss


class TestAegisCipherHybridTamper:
    """Implicit rejection runs first: only the AES-GCM tag may raise, as `DecryptionError`."""

    @pytest.mark.parametrize("level", ALL_LEVELS)
    def test_tampered_transit_package_raises_only_decryption_error(
        self, level: SecurityLevel
    ) -> None:
        from aegisq import DecryptionError

        sender = AegisCipher(level=level)
        receiver = AegisCipher(level=level)

        kp = receiver.generate_keypair()
        package = sender.encrypt(b"secret payload", kp.public_key)

        tampered = bytearray(package)
        tampered[0] ^= 0xFF

        with pytest.raises(DecryptionError):
            receiver.decrypt(bytes(tampered), kp.secret_key)

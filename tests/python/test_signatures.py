"""ML-DSA signatures and signed packages from Python."""

import os
import stat
from collections.abc import Iterator
from pathlib import Path

import pytest

from aegisq import (
    AegisCipher,
    AegisQError,
    DecryptionError,
    InvalidParameterError,
    KeySerializationError,
    SecurityLevel,
    SignatureError,
    SignatureLevel,
    SigningKey,
    VerifyingKey,
    load_secret_key,
    load_signing_key,
    load_verifying_key,
    save_secret_key,
    save_signing_key,
    save_verifying_key,
)

PASSWORD = b"password for tests"


@pytest.fixture(scope="module")
def key() -> SigningKey:
    return SigningKey.generate(SignatureLevel.ML_DSA_44)


def test_levels_and_sizes() -> None:
    sizes = [(1312, 2420), (1952, 3309), (2592, 4627)]
    assert len(SignatureLevel.all()) == len(sizes)
    for level, (public_size, signature_size) in zip(
        SignatureLevel.all(), sizes, strict=True
    ):
        key = SigningKey.generate(level)
        assert key.level == key.verifying_key.level == level
        assert len(key.verifying_key.to_bytes()) == public_size
        assert len(key.sign(b"message")) == signature_size
    assert SigningKey.generate().level == SignatureLevel.ML_DSA_65


def test_signature_is_valid_only_for_its_message_context_and_key(
    key: SigningKey,
) -> None:
    signature = key.sign(b"message", context=b"app/invoice")
    verifying = key.verifying_key
    assert verifying.verify(b"message", signature, context=b"app/invoice") is None

    other = SigningKey.generate(SignatureLevel.ML_DSA_44).verifying_key
    altered = bytes([signature[0] ^ 1]) + signature[1:]
    for checker, message, candidate, context in [
        (verifying, b"another", signature, b"app/invoice"),
        (verifying, b"message", signature, b""),
        (verifying, b"message", altered, b"app/invoice"),
        (verifying, b"message", b"", b"app/invoice"),
        (other, b"message", signature, b"app/invoice"),
    ]:
        with pytest.raises(SignatureError):
            checker.verify(message, candidate, context)


@pytest.mark.parametrize("size", [1, 136, 4099, 100_000])
def test_a_signature_does_not_depend_on_how_the_data_is_cut(
    size: int, key: SigningKey
) -> None:
    data = bytes(range(256)) * 40
    chunks = [data[at : at + size] for at in range(0, len(data), size)]
    verifying, context = key.verifying_key, b"app/file"

    signature = key.sign_stream(iter([*chunks, b""]), context=context)
    verifying.verify(data, signature, context)
    whole = key.sign(data, context)
    assert verifying.verify_stream(iter(chunks), whole, context=context) is None

    for other, candidate, other_context in [
        ([*chunks, b"x"], whole, context),
        (chunks[1:], whole, context),
        (chunks, whole[:-1], context),
        (chunks, whole, b""),
    ]:
        with pytest.raises(SignatureError):
            verifying.verify_stream(other, candidate, other_context)


def test_a_stream_that_fails_is_not_signed_or_verified(key: SigningKey) -> None:
    def broken() -> Iterator[bytes]:
        yield b"data"
        raise OSError("disk")

    verifying, signature = key.verifying_key, key.sign(b"data")
    with pytest.raises(OSError, match="disk"):
        key.sign_stream(broken())
    with pytest.raises(OSError, match="disk"):
        verifying.verify_stream(broken(), signature)
    # Iterating over bytes gives numbers, and over a str, text.
    for wrong in (b"data", "data", None):
        with pytest.raises(TypeError):
            key.sign_stream(wrong)  # type: ignore[arg-type]
        with pytest.raises(TypeError):
            verifying.verify_stream(wrong, signature)  # type: ignore[arg-type]


def test_signature_error_is_an_aegisq_error() -> None:
    assert SignatureError.__bases__ == (AegisQError,)


def test_context_is_limited_to_255_bytes(key: SigningKey) -> None:
    signature = key.sign(b"", b"x" * 255)
    key.verifying_key.verify(b"", signature, b"x" * 255)
    with pytest.raises(InvalidParameterError):
        key.sign(b"", b"x" * 256)
    with pytest.raises(InvalidParameterError):
        key.verifying_key.verify(b"", signature, b"x" * 256)
    with pytest.raises(InvalidParameterError):
        key.sign_stream([], b"x" * 256)
    with pytest.raises(InvalidParameterError):
        key.verifying_key.verify_stream([], signature, b"x" * 256)


def test_keys_are_saved_and_loaded(key: SigningKey, tmp_path: Path) -> None:
    secret, public = tmp_path / "sender.key", tmp_path / "sender.pem"
    save_signing_key(key, secret, password=PASSWORD)
    save_verifying_key(key.verifying_key, public)
    if os.name == "posix":
        assert stat.S_IMODE(secret.stat().st_mode) == 0o600

    loaded = load_signing_key(secret, password=PASSWORD)
    verifying = load_verifying_key(public)
    assert verifying == key.verifying_key == loaded.verifying_key
    assert len({verifying, key.verifying_key}) == 1
    assert verifying == VerifyingKey.from_bytes(verifying.to_bytes())
    verifying.verify(b"message", loaded.sign(b"message"))

    with pytest.raises(DecryptionError):
        load_signing_key(secret, password=b"other")
    with pytest.raises(InvalidParameterError):
        save_signing_key(key, secret, password=b"")
    # The failed save did not touch the file.
    load_signing_key(secret, password=PASSWORD)


def test_ml_kem_and_ml_dsa_keys_are_not_mixed_up(
    key: SigningKey, tmp_path: Path
) -> None:
    pair = AegisCipher(SecurityLevel.ML_KEM_512).generate_keypair()
    signing, decryption = tmp_path / "signing.key", tmp_path / "decryption.key"
    save_signing_key(key, signing, password=PASSWORD)
    save_secret_key(pair, decryption, password=PASSWORD)
    with pytest.raises(KeySerializationError):
        load_secret_key(signing, password=PASSWORD)
    with pytest.raises(KeySerializationError):
        load_signing_key(decryption, password=PASSWORD)
    with pytest.raises(KeySerializationError):
        VerifyingKey.from_pem(pair.public_key_pem())
    with pytest.raises(InvalidParameterError):
        VerifyingKey.from_bytes(pair.public_key)


def test_the_secret_key_does_not_reach_python(key: SigningKey) -> None:
    public = {name for name in dir(key) if not name.startswith("_")}
    assert public == {
        "from_encrypted_pem",
        "generate",
        "level",
        "sign",
        "sign_stream",
        "to_encrypted_pem",
        "verifying_key",
    }
    fingerprint = key.verifying_key.fingerprint
    assert repr(key) == f"SigningKey(level=ML-DSA-44, fp={fingerprint})"
    assert repr(key.verifying_key) == f"VerifyingKey(level=ML-DSA-44, fp={fingerprint})"


@pytest.mark.parametrize("level", SecurityLevel.all(), ids=str)
@pytest.mark.parametrize("message", [b"", b"hello", bytes(100_000)], ids=len)
def test_signed_package_round_trip(
    level: SecurityLevel, message: bytes, key: SigningKey
) -> None:
    cipher = AegisCipher(level)
    pair = cipher.generate_keypair()
    package = cipher.encrypt_signed(message, pair.public_key, key)
    assert len(package) == len(cipher.encrypt(message, pair.public_key)) + 2420
    opened = cipher.decrypt_verified(package, pair.secret_key, key.verifying_key)
    assert opened == message


def test_signed_package_is_not_taken_for_another(key: SigningKey) -> None:
    cipher = AegisCipher()
    pair, other_pair = cipher.generate_keypair(), cipher.generate_keypair()
    package = cipher.encrypt_signed(b"hello", pair.public_key, key)
    with pytest.raises(DecryptionError):
        cipher.decrypt(package, pair.secret_key)
    with pytest.raises(DecryptionError):
        cipher.decrypt_verified(
            cipher.encrypt(bytes(5000), pair.public_key),
            pair.secret_key,
            key.verifying_key,
        )
    with pytest.raises(DecryptionError):
        cipher.decrypt_verified(package, other_pair.secret_key, key.verifying_key)
    with pytest.raises(DecryptionError):
        altered = package[:-1] + bytes([package[-1] ^ 1])
        cipher.decrypt_verified(altered, pair.secret_key, key.verifying_key)
    for stranger in SignatureLevel.all():
        with pytest.raises(SignatureError):
            cipher.decrypt_verified(
                package,
                pair.secret_key,
                SigningKey.generate(stranger).verifying_key,
            )

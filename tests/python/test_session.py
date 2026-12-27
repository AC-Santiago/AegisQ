import weakref

import pytest

from aegisq import EphemeralSession, SecurityLevel
from aegisq.exceptions import DecryptionError, SessionExpiredError


class TestEphemeralSessionBasic:
    def test_default_level(self) -> None:
        session = EphemeralSession()
        assert session.level == SecurityLevel.ML_KEM_768

    def test_custom_level(self) -> None:
        session = EphemeralSession(level=SecurityLevel.ML_KEM_512)
        assert session.level == SecurityLevel.ML_KEM_512

    def test_repr_open(self) -> None:
        session = EphemeralSession(level=SecurityLevel.ML_KEM_768)
        r = repr(session)
        assert "EphemeralSession" in r
        assert "ML_KEM_768" in r
        assert "open" in r

    def test_repr_closed(self) -> None:
        session = EphemeralSession()
        session.close()
        r = repr(session)
        assert "EphemeralSession" in r
        assert "closed" in r


class TestEphemeralSessionPublicKey:
    def test_public_key_returns_bytes(self) -> None:
        session = EphemeralSession()
        assert isinstance(session.public_key, bytes)

    def test_public_key_size_mlkem_768(self) -> None:
        session = EphemeralSession(level=SecurityLevel.ML_KEM_768)
        assert len(session.public_key) == 1184

    def test_public_key_size_mlkem_512(self) -> None:
        session = EphemeralSession(level=SecurityLevel.ML_KEM_512)
        assert len(session.public_key) == 800

    def test_public_key_size_mlkem_1024(self) -> None:
        session = EphemeralSession(level=SecurityLevel.ML_KEM_1024)
        assert len(session.public_key) == 1568

    def test_public_key_immutable(self) -> None:
        session = EphemeralSession()
        pk = session.public_key
        pk_copy = bytearray(pk)
        pk_copy[0] ^= 0xFF
        assert session.public_key[0] != pk_copy[0]


class TestEphemeralSessionEncryptDecrypt:
    def test_roundtrip_same_session(self) -> None:
        session = EphemeralSession()
        plaintext = b"Forward secrecy test"

        package = session.encrypt(
            plaintext=plaintext,
            recipient_public_key=session.public_key,
        )
        recovered = session.decrypt(package)

        assert recovered == plaintext

    def test_roundtrip_all_levels(self) -> None:
        for level in [
            SecurityLevel.ML_KEM_512,
            SecurityLevel.ML_KEM_768,
            SecurityLevel.ML_KEM_1024,
        ]:
            session = EphemeralSession(level=level)
            plaintext = b"Testing level roundtrip"

            package = session.encrypt(
                plaintext=plaintext,
                recipient_public_key=session.public_key,
            )
            recovered = session.decrypt(package)

            assert recovered == plaintext, f"Roundtrip failed for {level}"

    def test_empty_plaintext(self) -> None:
        session = EphemeralSession()
        package = session.encrypt(
            plaintext=b"",
            recipient_public_key=session.public_key,
        )
        recovered = session.decrypt(package)
        assert recovered == b""

    def test_large_payload(self) -> None:
        session = EphemeralSession()
        plaintext = bytes(range(256)) * 1000

        package = session.encrypt(
            plaintext=plaintext,
            recipient_public_key=session.public_key,
        )
        recovered = session.decrypt(package)

        assert recovered == plaintext

    def test_binary_data(self) -> None:
        session = EphemeralSession()
        plaintext = b"\x00\x01\x02\xff\xfe\xfd" * 100

        package = session.encrypt(
            plaintext=plaintext,
            recipient_public_key=session.public_key,
        )
        recovered = session.decrypt(package)

        assert recovered == plaintext

    def test_different_packages_are_different(self) -> None:
        session = EphemeralSession()
        plaintext = b"Same data, different packages"

        p1 = session.encrypt(plaintext=plaintext, recipient_public_key=session.public_key)
        p2 = session.encrypt(plaintext=plaintext, recipient_public_key=session.public_key)

        assert p1 != p2


class TestEphemeralSessionCrossSession:
    def test_alice_bob_flow(self) -> None:
        bob_session = EphemeralSession()

        alice_session = EphemeralSession()
        plaintext = b"Secret message for Bob"
        package = alice_session.encrypt(
            plaintext=plaintext,
            recipient_public_key=bob_session.public_key,
        )

        recovered = bob_session.decrypt(package)

        assert recovered == plaintext

    def test_cross_session_decrypt_wrong_key(self) -> None:
        session_alice = EphemeralSession()
        session_bob = EphemeralSession()

        package = session_alice.encrypt(
            plaintext=b"Secret",
            recipient_public_key=session_alice.public_key,
        )

        with pytest.raises(DecryptionError):
            session_bob.decrypt(package)


class TestEphemeralSessionLifecycle:
    def test_context_manager(self) -> None:
        with EphemeralSession() as session:
            plaintext = b"Context manager test"
            package = session.encrypt(
                plaintext=plaintext,
                recipient_public_key=session.public_key,
            )
            recovered = session.decrypt(package)
            assert recovered == plaintext

        with pytest.raises(SessionExpiredError):
            _ = session.public_key

    def test_close_method(self) -> None:
        session = EphemeralSession()
        session.close()

        with pytest.raises(SessionExpiredError):
            session.encrypt(b"data", b"pk")

        with pytest.raises(SessionExpiredError):
            session.decrypt(b"package")

    def test_close_multiple_times(self) -> None:
        session = EphemeralSession()
        session.close()
        session.close()
        session.close()

    def test_public_key_after_close_raises(self) -> None:
        session = EphemeralSession()
        session.close()

        with pytest.raises(SessionExpiredError):
            _ = session.public_key

    def test_del_closes_session(self) -> None:
        session = EphemeralSession()

        closed_flag = False
        original_close = session.close

        def tracked_close():
            nonlocal closed_flag
            closed_flag = True
            original_close()

        session.close = tracked_close
        finalizer = weakref.finalize(session, tracked_close)

        del session
        finalizer()

        assert closed_flag, "__del__ no llamo a close()"


class TestEphemeralSessionErrors:
    def test_wrong_key_raises_decryption_error(self) -> None:
        session = EphemeralSession()
        wrong_kp = EphemeralSession()

        package = session.encrypt(
            plaintext=b"Wrong key test",
            recipient_public_key=session.public_key,
        )

        with pytest.raises(DecryptionError):
            wrong_kp.decrypt(package)

    def test_tampered_package_raises_decryption_error(self) -> None:
        session = EphemeralSession()
        package = session.encrypt(
            plaintext=b"Tamper test",
            recipient_public_key=session.public_key,
        )

        tampered = bytearray(package)
        tampered[-1] ^= 0xFF
        tampered_package = bytes(tampered)

        with pytest.raises(DecryptionError):
            session.decrypt(tampered_package)

    def test_invalid_public_key_raises(self) -> None:
        from aegisq.exceptions import InvalidParameterError

        session = EphemeralSession()
        with pytest.raises(InvalidParameterError):
            session.encrypt(plaintext=b"data", recipient_public_key=b"not_valid")

    def test_decrypt_wrong_session_key_raises(self) -> None:
        session_a = EphemeralSession()
        session_b = EphemeralSession()

        package = session_a.encrypt(
            plaintext=b"Secret",
            recipient_public_key=session_a.public_key,
        )

        with pytest.raises(DecryptionError):
            session_b.decrypt(package)

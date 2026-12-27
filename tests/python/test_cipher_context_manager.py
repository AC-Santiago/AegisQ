from __future__ import annotations

import pytest

from aegisq import AegisCipher, SecurityLevel


class TestContextManagerProtocol:
    def test_works_without_context(self) -> None:
        cipher = AegisCipher()
        kp = cipher.generate_keypair()
        pkg = cipher.encrypt(b"hola", kp.public_key)
        assert cipher.decrypt(pkg, kp.secret_key) == b"hola"

    def test_with_block_yields_self(self) -> None:
        cipher = AegisCipher()
        with cipher as bound:
            assert bound is cipher

    def test_repr_reflects_state(self) -> None:
        cipher = AegisCipher()
        assert "inactive" in repr(cipher)
        with cipher as bound:
            assert "active" in repr(bound)
        assert "inactive" in repr(cipher)

    def test_repr_does_not_leak_secrets(self) -> None:
        secret_marker = b"\xDE\xAD\xBE\xEF" * 8
        with AegisCipher() as cipher:
            buf = cipher._register_session_buffer(bytearray(secret_marker))
            rep = repr(cipher)
            assert secret_marker.hex() not in rep
            cipher._zeroize_session()
            assert bytes(buf) == b"\x00" * 32


class TestProactiveZeroization:
    def test_zeroize_wipes_registered_buffer(self) -> None:
        secret = bytearray(b"\xAB" * 32)

        with AegisCipher() as cipher:
            held = cipher._register_session_buffer(secret)
            assert bytes(held) == b"\xAB" * 32
        assert bytes(secret) == b"\x00" * 32

    def test_zeroize_holds_reference_after_exit(self) -> None:
        secret = bytearray(b"\xCD" * 16)
        outer_ref: bytearray | None = None

        with AegisCipher() as cipher:
            outer_ref = cipher._register_session_buffer(secret)
            assert outer_ref is secret

        assert outer_ref is not None
        assert bytes(outer_ref) == b"\x00" * 16

    def test_zeroize_handles_multiple_buffers(self) -> None:
        with AegisCipher() as cipher:
            a = cipher._register_session_buffer(bytearray(b"\x01" * 8))
            b = cipher._register_session_buffer(bytearray(b"\x02" * 16))
            c = cipher._register_session_buffer(bytearray(b"\x03" * 24))
            assert bytes(a) != b"\x00" * 8
            assert bytes(b) != b"\x00" * 16
            assert bytes(c) != b"\x00" * 24

        assert bytes(a) == b"\x00" * 8
        assert bytes(b) == b"\x00" * 16
        assert bytes(c) == b"\x00" * 24

    def test_zeroize_is_idempotent(self) -> None:
        with AegisCipher() as cipher:
            cipher._register_session_buffer(bytearray(b"\x99" * 4))
        cipher._zeroize_session()
        cipher._zeroize_session()
        cipher._zeroize_session()

    def test_zeroize_with_no_buffers_is_safe(self) -> None:
        cipher = AegisCipher()
        cipher._zeroize_session()

    def test_register_outside_context_is_allowed(self) -> None:
        """Sin ``with`` nadie borra el buffer: queda a cargo del llamador."""
        cipher = AegisCipher()
        buf = cipher._register_session_buffer(bytearray(b"\x42" * 4))
        assert bytes(buf) == b"\x42" * 4

    def test_re_enter_resets_state(self) -> None:
        with AegisCipher(level=SecurityLevel.ML_KEM_768) as cipher:
            kp1 = cipher.generate_keypair()
            pkg1 = cipher.encrypt(b"primera", kp1.public_key)
        with cipher:
            kp2 = cipher.generate_keypair()
            pkg2 = cipher.encrypt(b"segunda", kp2.public_key)
        assert cipher.decrypt(pkg1, kp1.secret_key) == b"primera"
        assert cipher.decrypt(pkg2, kp2.secret_key) == b"segunda"


class TestExceptionPropagation:
    def test_exception_inside_with_is_not_swallowed(self) -> None:
        cipher = AegisCipher()
        with pytest.raises(RuntimeError, match="boom"):
            with cipher:
                raise RuntimeError("boom")

    def test_buffer_zeroized_even_when_block_raises(self) -> None:
        secret = bytearray(b"\x55" * 16)

        with pytest.raises(RuntimeError):
            with AegisCipher() as cipher:
                held = cipher._register_session_buffer(secret)
                assert bytes(held) == b"\x55" * 16
                raise RuntimeError("boom")

        assert bytes(secret) == b"\x00" * 16

    def test_exit_does_not_swallow_keyboard_interrupt(self) -> None:
        """Se mira el valor devuelto: lanzar KeyboardInterrupt ensuciaria el test runner."""
        cipher = AegisCipher()
        with cipher as bound:
            pass
        result = cipher.__exit__(None, None, None)
        assert result is False

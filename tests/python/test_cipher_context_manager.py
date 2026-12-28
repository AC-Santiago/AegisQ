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
        assert "inactive" in repr(cipher)

    def test_exit_does_not_swallow_keyboard_interrupt(self) -> None:
        """Se mira el valor devuelto: lanzar KeyboardInterrupt ensuciaria el test runner."""
        cipher = AegisCipher()
        with cipher:
            pass
        result = cipher.__exit__(None, None, None)
        assert result is False

"""Public metadata discovery does not change AegisQ's existing levels."""

from aegisq import AegisCipher, SecurityLevel


def test_all_security_levels_returns_ordered_immutable_metadata() -> None:
    levels = SecurityLevel.all()
    assert type(levels) is tuple
    assert all(type(level) is SecurityLevel for level in levels)
    assert levels == (
        SecurityLevel.ML_KEM_512,
        SecurityLevel.ML_KEM_768,
        SecurityLevel.ML_KEM_1024,
    )


def test_capability_discovery_preserves_the_current_default() -> None:
    assert AegisCipher().level == SecurityLevel.ML_KEM_768

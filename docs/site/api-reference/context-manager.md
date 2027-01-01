---
title: Context Manager
description: AegisCipher as a context manager — what `with` does and what it does not.
sidebar:
  badge:
    text: v1.4.0
    variant: tip
---

[`AegisCipher`](/api-reference/aegiscipher/) implements the Python **context manager protocol** (`__enter__` / `__exit__`). The `with` block only marks the cipher as active, which `repr` shows. You do not need it to encrypt or decrypt.

The Rust core clears its secrets when it releases them, with or without `with`. Streaming generators retain native state while iterating.

:::caution[Not a secret-erasure boundary]
Leaving the block does not erase a generated `KeyPair`, caller-owned `secret_key` bytes, plaintext, or a suspended streaming generator. It does not close the cipher or prevent later calls. See [Security Model](/internals/security-model/) for cleanup limitations.
:::

## Basic Usage

```python
from aegisq import AegisCipher

with AegisCipher() as cipher:
    keypair = cipher.generate_keypair()
    package = cipher.encrypt(b"hello", keypair.public_key)
    plaintext = cipher.decrypt(package, keypair.secret_key)
# On exit, the cipher is marked inactive. Exceptions propagate normally.
```

The `with` statement:

1. Calls `__enter__()` — marks the session active and returns `self`
2. Runs the body
3. Calls `__exit__(exc_type, exc_val, exc_tb)` — marks the session inactive and lets exceptions propagate

## Behavior

| Aspect | Guarantee |
|--------|-----------|
| Exceptions | **Not suppressed** — `__exit__` returns `False`, so any error inside the block propagates to the caller |
| Idempotency | Calling `__exit__` more than once is safe |
| Nested usage | Re-entering the same instance is allowed; the inner exit marks it inactive |

## `__repr__`

`AegisCipher.__repr__` includes session state:

```python
>>> cipher = AegisCipher()
>>> repr(cipher)
'AegisCipher(level=SecurityLevel.ML_KEM_768, inactive)'

>>> with cipher:
...     repr(cipher)
...
'AegisCipher(level=SecurityLevel.ML_KEM_768, active)'
```

This makes it easy to verify in logs and `print()` statements that the cipher is currently inside a session.

## Internal Hook: `_register_session_buffer`

**Removed in 1.10**, together with `_zeroize_session`. It was an internal list of buffers to overwrite on exit, but no AegisQ method ever added one, so it did not protect anything.

If your code called it, overwrite your own `bytearray` when you finish with it:

```python
secret = bytearray(b"temporary secret")
try:
    print(len(secret))  # use it here
finally:
    secret[:] = bytes(len(secret))
```

## When Does It Matter?

### Current behavior

`with AegisCipher() as cipher:` only changes the state displayed by `repr`. It does not change the cryptographic result or erase caller-owned material. To discard a temporary secret key when a block ends, use [`EphemeralSession`](/api-reference/ephemeral-session/).

### Future session APIs

This page describes the current behavior only. It is not a promise about future sessions.

## Complete Example with Error Handling

```python
from aegisq import AegisCipher, AegisQError, DecryptionError

cipher = AegisCipher()

# Outside the with: cipher is "inactive"
print(repr(cipher))  # AegisCipher(level=..., inactive)

try:
    with cipher:  # enters session
        print(repr(cipher))  # AegisCipher(level=..., active)
        keypair = cipher.generate_keypair()
        package = cipher.encrypt(b"top secret", keypair.public_key)
        plaintext = cipher.decrypt(package, keypair.secret_key)
except DecryptionError:
    print("decryption failed — context exited")
except AegisQError:
    print("another AegisQ error — context exited")

# Outside the with: cipher is back to "inactive"
print(repr(cipher))  # AegisCipher(level=..., inactive)
```

## See Also

- [`AegisCipher`](/api-reference/aegiscipher/) — main class, now with `__enter__` / `__exit__`
- [`EphemeralSession`](/api-reference/ephemeral-session/) — closes its session and drops the keypair reference
- [Security Model](/internals/security-model/) — cleanup mechanisms and limits

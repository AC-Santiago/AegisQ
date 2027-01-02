---
title: Exceptions
description: AegisQ exception hierarchy — error types, when they are raised, and how to handle them.
---

AegisQ defines a hierarchy of exceptions that map to specific cryptographic failure modes. All exceptions can be imported from the top-level `aegisq` package.

## Exception Hierarchy

```text
AegisQError(Exception)                                Base exception
├── DecapsulationError(AegisQError)                   Exported structural decapsulation error type
├── DecryptionError(AegisQError)                      AES-GCM auth tag failed (tampered or wrong key)
├── InvalidParameterError(AegisQError)                Incorrect sizes, invalid public key or damaged secret key
├── KeySerializationError(AegisQError)                Malformed PEM / JSON / magic / version
├── RngError(AegisQError)                             OS CSPRNG unavailable
├── SessionExpiredError(AegisQError)                  Use of a closed EphemeralSession
└── SignatureError(AegisQError)                       Signature that is not valid
```

## Exception Details

### `AegisQError`

The base exception for all AegisQ errors. Catch this to handle any AegisQ-specific error.

### `DecapsulationError`

Exported for structural decapsulation failures. The current core reports incorrect key/capsule sizes as `InvalidParameterError`, not `DecapsulationError`. Neither exception is raised solely for invalid contents of a correctly sized capsule — see implicit rejection below.

### `DecryptionError`

Raised when AES-GCM authentication tag verification fails. This means either:
- The encrypted payload was **tampered with** in transit
- The **wrong secret key** was used for decryption
- The capsule was **invalid**, causing ML-KEM to return a pseudorandom key (implicit rejection), which in turn causes AES-GCM to fail

### `InvalidParameterError`

Raised when parameter sizes don't match the expected values for the security level (e.g., providing a 768-byte public key when ML-KEM-1024 expects 1568 bytes). Since 1.7, also raised when a public key of the right size has a coefficient equal to or greater than q = 3329 (FIPS 203 §7.2), or a secret key is [damaged](/api-reference/key-serialization/#load_secret_key) in its public part or the hash of that part (§7.3). Since 1.10, also raised when you save a key with an [empty password](/api-reference/key-serialization/), or encrypt more than 2^36 - 32 bytes (almost 64 GiB) with `encrypt()`. Earlier versions raised `RngError` for that size. Inherits from `AegisQError`, **not** `ValueError`. Catch it explicitly or catch `AegisQError`.

### `KeySerializationError`

Raised by the file-based key persistence helpers in [`aegisq.keys`](/api-reference/key-serialization/) when a PEM, JSON, magic, or version header is malformed or missing. Distinguished from `DecryptionError` (which fires when the password is wrong): `KeySerializationError` means the **structure** of the file is invalid, regardless of password correctness. Versions up to 1.8 also raise it for a key [saved with 1.9 or later](/api-reference/key-serialization/#save_secret_key).

### `RngError`

Raised when the operating system's CSPRNG (Cryptographically Secure Pseudo-Random Number Generator) is unavailable. This is extremely rare and typically indicates a system-level issue.

### `SessionExpiredError`

Raised by [`EphemeralSession`](/api-reference/ephemeral-session/) when `encrypt()` or `decrypt()` is called after the session has been closed (either explicitly via `close()` or implicitly via context-manager exit). The ephemeral secret key has been discarded at that point, so the operation cannot proceed.

### `SignatureError`

Since 1.12. Raised by `VerifyingKey.verify()`, `VerifyingKey.verify_stream()` and `AegisCipher.decrypt_verified()` when the signature does not match the data, the context or the key. Do not use the data. See [Signatures](/api-reference/signatures/).

### `MemoryError`

Python's own exception, not a subclass of `AegisQError`. Since 1.9, raised when there is not enough memory to open, save or export an encrypted secret key, which needs 64 MiB. Python can also raise it in any other operation. If the operating system kills the process first, as Linux does when a container exceeds its limit, there is no exception.

## Error Handling Example

```python
from aegisq import (
    AegisCipher,
    SecurityLevel,
    AegisQError,
    DecryptionError,
    InvalidParameterError,
)

cipher = AegisCipher(level=SecurityLevel.ML_KEM_768)
keypair = cipher.generate_keypair()

# Encrypt some data
package = cipher.encrypt(b"Sensitive data", keypair.public_key)

# --- Handling decryption errors ---
try:
    plaintext = cipher.decrypt(package, keypair.secret_key)
except DecryptionError:
    # AES-GCM auth tag failed: payload was tampered with or wrong key
    print("Decryption failed: data integrity check failed")
except InvalidParameterError:
    # Wrong key/package size for this security level, or invalid public key
    print("Invalid parameter: check the public key and the sizes")
except AegisQError:
    # Catch-all for any other AegisQ error
    print("An unexpected cryptographic error occurred")
```

:::note[Implicit Rejection]
ML-KEM's `decapsulate()` **never raises an exception** for invalid capsule *contents*. Instead, it silently returns a pseudorandom key (FIPS 203, Algorithm 17). When using `AegisCipher`, this pseudorandom key causes AES-GCM decryption to fail, which surfaces as a `DecryptionError`. This design prevents Chosen Ciphertext Attacks (CCA) by not revealing whether a capsule was valid or invalid.
:::

## Importing Exceptions

All exceptions are available from the top-level package:

```python
from aegisq import (
    AegisQError,
    DecapsulationError,
    DecryptionError,
    InvalidParameterError,
    KeySerializationError,
    RngError,
    SessionExpiredError,
    SignatureError,
)
```

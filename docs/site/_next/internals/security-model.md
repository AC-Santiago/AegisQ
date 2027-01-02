---
title: Security Model
description: AegisQ security mechanisms, assumptions, and known limitations.
---

## Security Mechanisms

AegisQ implements ML-KEM, AES-256-GCM and, since 1.12, ML-DSA. Their security depends on cryptographic assumptions, correct implementation, key management, and the execution environment. This page is not a certification or a proof of implementation security.

| Property | Implemented mechanism | Limit |
|----------|-----------------------|-------|
| Key encapsulation | ML-KEM with implicit rejection | No universal attack-probability bound is asserted |
| Payload confidentiality and integrity | AES-256-GCM with a 128-bit tag | Does not authenticate the sender's identity |
| Sender authentication, if you ask for it | [ML-DSA signature](/api-reference/signatures/) inside the package | Does not say whose key it is, and does not detect repeated messages |
| Timing defenses | Constant-time capsule comparison and key selection; Barrett reduction | Not an end-to-end side-channel audit |
| Memory cleanup | Rust buffers that hold ML-KEM secrets, derived keys and AES keys are cleared when released | Not complete erasure: copies in Python remain, and decrypted data is not cleared |
| Integer overflow | `overflow-checks = true` in release builds | Intentional wrapping operations remain explicit exceptions |
| Password-protected keys | Argon2id since 1.9: 64 MiB, 3 passes, 1 lane | Slows guessing; a weak password is still weak |
| One-shot nonces | Fresh random 96-bit nonce from the OS per encryption | Random sampling is not a guarantee of uniqueness |

## IND-CCA2 Security

ML-KEM is designed for **IND-CCA2** security (Indistinguishability under Adaptive Chosen Ciphertext Attack). For invalid capsule contents of the correct size, decapsulation returns `J(z || c)`, a pseudorandom 32-byte key, rather than a validity error. Here `J` is SHAKE256 with a 32-byte output. Incorrect key or capsule sizes are structural errors and raise `InvalidParameterError` in the current API.

## Timing Defenses

`mlkem/decaps.rs` uses `subtle::ConstantTimeEq` to compare capsules and `ConditionallySelectable` to select the output key without a validity-dependent branch. Field arithmetic uses Barrett reduction. These mechanisms do not establish timing immunity for the complete Rust core, FFI bridge, Python runtime, compiler, or hardware.

Signing discards attempts until one is valid, so its time varies. FIPS 204 chooses the limits so that this does not depend on the key. An automatic check looks for branches and memory addresses that depend on the signing key in the code compiled for x86-64. It allows only the ones that the [design document](https://github.com/AC-Santiago/AegisQ/blob/main/docs/adr/0005-sender-signature.md) explains, which reveal nothing about the key.

Argon2id reads memory at addresses that depend on the password during most of its work. This is part of its design, and our check for secret-dependent branches does not cover it.

## Memory Zeroization

Since 1.7, the Rust core clears the memory that holds these secrets when it releases it, on error paths too:

- **ML-KEM:** seeds, noise, the message, every polynomial, the encoded secret key, the shared secret and the rejection secret.
- **ML-DSA,** since 1.12: the seed, every polynomial, the encoded key and the values of each attempt.
- **Derived keys:** the HKDF and HMAC intermediates, the key that protects a stored secret key, and, since 1.9, the 64 MiB that Argon2id uses to derive it.
- **Hash and cipher objects:** the state of SHA3 and SHAKE, and the expanded AES keys.
- **`KeyPair` and `SigningKey`:** the native copy of the secret key, when Python destroys the object.
- **The stack**, since 1.11: the 16 KiB below each operation, where the compiler leaves copies when it moves a value. Our tests look there for keys, seeds and passwords after each operation, and find none on x86-64 or ARM64 Linux. Up to 1.10, copies of the AES keys remained.

**This is not complete erasure.** The following can remain in memory until something else overwrites it:

- **Python `bytes`:** they are immutable and cannot be cleared. This includes every value returned by `KeyPair.secret_key`, `load_secret_key` and `MlKem`, and your passwords.
- **Processor registers:** they are not cleared, and the operating system can save them to memory.
- **Plaintext:** the core does not clear the buffers that hold it.
- **Outside the process:** swap, core dumps and hibernation images.

Deleting a `bytes` object or leaving `with AegisCipher()` does not guarantee its erasure.

The cipher context manager only marks the cipher as active. It does not erase caller-owned keys, plaintext, or a suspended streaming generator's Rust state. See [Context Manager](/api-reference/context-manager/).

## Integer Overflow Protection

The Cargo release profile sets `overflow-checks = true`, retaining overflow checks for ordinary integer operations in release builds. Explicit wrapping operations bypass those checks and must be reviewed separately; this setting alone does not prove arithmetic correctness.

## Known Limitations

:::caution[No Forward Secrecy by Default]
If a secret key is compromised, **all payloads encrypted to that key are compromised**. This is inherent to any static key exchange mechanism.

**Risk reduction:** Use independent keypairs per session or message and avoid retaining obsolete keys. `EphemeralSession.close()` marks the session closed and drops its keypair reference; it does not guarantee physical erasure. Forward secrecy additionally requires an appropriate authenticated protocol and secure disposal of past keys. The session helper alone does not provide that guarantee.
:::

:::caution[Copies of a saved secret key]
Whoever copies an encrypted key file can guess its password without limit, on their own computers. Argon2id makes each guess slower, not impossible. Files saved with 1.8 or earlier use HKDF, which is very fast, and [changing the password](/api-reference/key-serialization/#change_secret_key_password) does not affect the copies that already exist.
:::

Public keys must be obtained through a trusted or authenticated channel. Anyone with a public key can encrypt to its holder; successful AES-GCM verification is not proof of sender identity. Since 1.12, [`encrypt_signed`](/api-reference/signatures/) provides it, if you got the sender's verifying key through a trusted channel. AegisQ does not provide replay protection, metadata privacy, or persistent-key storage policy.

### Error Behavior Contrast

Understanding how errors propagate through the hybrid KEM-DEM system is critical for security:

| Scenario | ML-KEM Decaps | AES-GCM Decrypt |
|----------|---------------|-----------------|
| Invalid capsule contents, correct size | Returns pseudorandom K | Tag verification is expected to fail |
| Incorrect key/capsule size or too-short package | Structural error (`InvalidParameterError`) | Not reached |
| Correct capsule, wrong AES key | N/A (key derived from capsule) | Error: `DecryptionError` |
| Auth tag mismatch (tampered payload) | N/A | Error: `DecryptionError` |
| Signed package and `decrypt`, or the opposite | Returns shared secret | Error: `DecryptionError` |
| Correct everything | Returns shared secret | Returns plaintext |

AES-GCM authentication failures surface as `DecryptionError`, without a separate capsule-validity signal. Structural errors remain distinct. These mechanisms do not replace protocol review or independent security auditing.

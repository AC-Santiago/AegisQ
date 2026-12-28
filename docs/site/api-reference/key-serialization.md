---
title: Key Serialization
description: File-based persistence for ML-KEM keys — PEM, JSON, and encrypted PEM with password-derived AES-256-GCM keys.
sidebar:
  badge:
    text: v1.3.0
    variant: tip
---

The `aegisq.keys` module provides file-oriented helpers built on top of [`KeyPair`](/api-reference/keypair/). It handles the common patterns of saving public keys to disk, loading them back, and round-tripping encrypted secret keys with a password.

The module is **v1.3.0** and lives in `aegisq/keys.py`. Every function accepts either a string path or a `pathlib.Path`.

## Quick Reference

| Function | Direction | Format | Encryption |
|---|---|---|---|
| `save_public_key` | KeyPair → file | PEM (default) or JSON | None |
| `load_public_key` | file → bytes | Auto-detect PEM/JSON | None |
| `save_secret_key` | KeyPair → file | Encrypted PEM | AES-256-GCM (Argon2id) |
| `load_secret_key` | file → bytes | Encrypted PEM | AES-256-GCM (Argon2id) |
| `change_secret_key_password` | file → file | Encrypted PEM | AES-256-GCM (Argon2id) |
| `public_key_to_pem` | KeyPair → str | PEM | None |
| `public_key_to_json` | KeyPair → str | JSON | None |
| `secret_key_to_pem` | KeyPair → str | Encrypted PEM | AES-256-GCM (Argon2id) |

:::caution[Persistence helpers encrypt; raw keys remain accessible]
`save_secret_key` and `secret_key_to_pem` encrypt exports; `load_secret_key` returns plaintext `bytes`. All require `password: bytes`, but `KeyPair.secret_key` remains available without a password.

Since 1.9, the encryption key is derived from the password with **Argon2id**, which makes each guess slow and costly in memory. **A weak password is still weak**: use a long random one, and retain it securely for recovery. The examples use `secrets.token_bytes(32)`; applications must store that secret separately from the encrypted key.

**Since 1.10**, an empty password raises `InvalidParameterError` when you save a key or change its password. Up to 1.9 it was accepted, and anyone with the file can open such a key. Those keys still open with `password=b""`: give them a real password with [`change_secret_key_password`](#change_secret_key_password).
:::

## Public-Key Persistence

### `save_public_key`

```python
def save_public_key(keypair: KeyPair, path: str | Path, *, fmt: str = "pem") -> None
```

Writes the public key to `path` in either **PEM** (default) or **JSON** format.

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `keypair` | `KeyPair` | — | Source keypair. |
| `path` | `str \| Path` | — | Destination file. Use `.pem` for PEM or `.json` for JSON. |
| `fmt` | `str` | `"pem"` | Either `"pem"` or `"json"`. |

**Raises:** `ValueError` if `fmt` is not `"pem"` or `"json"`; `OSError` on filesystem failure.

```python
from aegisq import AegisCipher
from aegisq.keys import save_public_key

cipher = AegisCipher()
keypair = cipher.generate_keypair()

# PEM (recommended for long-term storage)
save_public_key(keypair, "recipient.pem")

# JSON (self-describing, useful for interop)
save_public_key(keypair, "recipient.json", fmt="json")
```

### `load_public_key`

```python
def load_public_key(path: str | Path, *, level: SecurityLevel | None = None) -> bytes
```

Reads a public key back from disk and returns it as `bytes` (ready to pass to `AegisCipher.encrypt()`).

**Format detection** is automatic — the function inspects the first non-empty line of the file:

- `-----BEGIN ML-KEM PUBLIC KEY-----` → PEM (caller **must** supply `level=`)
- `{` → JSON (level is read from the `"level"` field and `level` argument is ignored)

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `path` | `str \| Path` | — | Source file. |
| `level` | `SecurityLevel \| None` | `None` | Required for PEM. Ignored for JSON. |

**Returns:** `bytes` — the public key.

**Raises:**
- `ValueError` — file format not recognizable, or PEM file without `level=`
- `KeySerializationError` — malformed PEM header or JSON fields
- `InvalidParameterError` — decoded size does not match the level, or a public key coefficient is out of range
- `OSError` — file not readable

```python
from aegisq import SecurityLevel
from aegisq.keys import load_public_key

# PEM file — you must know the level
pk = load_public_key("recipient.pem", level=SecurityLevel.ML_KEM_768)

# JSON file — level is read from the file
pk = load_public_key("recipient.json")
```

## Secret-Key Persistence (Encrypted)

### `save_secret_key`

```python
def save_secret_key(keypair: KeyPair, path: str | Path, *, password: bytes) -> None
```

Encrypts the secret key with **AES-256-GCM** (key derived via **Argon2id** from your `password`) and writes it as **Encrypted PEM**.

:::caution[Changed in 1.9]
- **Versions up to 1.8 cannot open the keys saved with 1.9 or later.** They raise `KeySerializationError: unsupported wrapped blob version`. Update every program that reads the file before you save or convert a key.
- **1.9 opens the keys of all earlier versions.** Opening a key does not change its file. To convert it, see [`change_secret_key_password`](#change_secret_key_password).
- **Opening or saving a key takes tenths of a second and 64 MiB of memory**: 0.17 s on the server where we measured it. On a server, open the key once at startup, not on every request: each simultaneous call needs its own 64 MiB.
:::

The file looks like:

```text
-----BEGIN ENCRYPTED ML-KEM PRIVATE KEY-----
<Base64 STANDARD of encrypted blob>
-----END ENCRYPTED ML-KEM PRIVATE KEY-----
```

The blob contains `magic || version || level_id || Argon2id cost (6 B) || salt (16 B) || nonce (12 B) || ciphertext || tag (16 B)`. Everything before the nonce is authenticated: a changed cost or level is rejected. The bridge uses `getrandom::fill` for fresh salt and nonce and propagates RNG failures; repeat exports are randomized, not guaranteed distinct.

**Raises:** `InvalidParameterError` if `password` is empty; `RngError` if the OS CSPRNG is unavailable; `MemoryError` if there is not enough memory; `OSError` on filesystem failure, or if the permissions of an existing file cannot be corrected.

If the file already exists, it is replaced without warning.

**Since 1.9.1**, the new file is written next to the old one, checked, and put in its place in a single step. **If anything fails, the old file stays as it was.** If the process is killed or the power fails, a temporary file named `.aegisq-…` can remain in the folder; it is encrypted and you can delete it. If `path` is a symbolic link, the file it points to is replaced. Other names of the same file (hard links) keep the old key and its password, and a program that already had the file open keeps seeing the old one. An empty file is written directly, because it has no key to lose.

:::caution[When the old key can still be lost]
Some files cannot be replaced: the folder does not let you create files, the file is mounted on its own, as in some containers, or, on Windows, another program has it open. Then the key is written over the old one, as in all versions up to 1.9.0, and a power failure or a full disk at that moment can lose both. Before you overwrite a key that you still need, keep a copy.
:::

:::caution[File permissions]
**Since 1.8**, on Linux and macOS only the owner can read and write the file (`0600`). Up to 1.9.0, or when the file is empty or cannot be replaced, a program that already had the old file open can also read the new key, which is encrypted. On drives without permissions, such as FAT or exFAT, the way the drive is mounted decides who can read the file.

**Up to 1.7**, the permissions depend on the `umask`, and other users of the computer can usually read the file. It is still encrypted with your password. Correct the files that you already have, and any file that you save with those versions:

```bash
chmod 600 private.key
```

On Windows, all versions create the file with the permissions of its folder. Since 1.9.1, a file that is replaced also gets them, and loses any that you had set on it.
:::

```python
from aegisq.keys import save_secret_key

import secrets
password = secrets.token_bytes(32)  # Retain securely for later recovery
save_secret_key(keypair, "private.key", password=password)
```

### `load_secret_key`

```python
def load_secret_key(path: str | Path, *, password: bytes) -> bytes
```

Reads an Encrypted PEM file, verifies the auth tag, and returns the secret key as `bytes`.

**Raises:**
- `DecryptionError` — wrong password or tampered file
- `KeySerializationError` — invalid PEM header, Base64, or magic/version
- `InvalidParameterError` — the key was already damaged when it was saved (see below)
- `MemoryError` — not enough memory to derive the key
- `OSError` — file not readable

```python
from aegisq.keys import load_secret_key

sk = load_secret_key("private.key", password=password)
plaintext = cipher.decrypt(encrypted_package, sk)
```

:::note[Wrong password vs. tampered file]
For a structurally valid blob, a wrong password or tampered authenticated ciphertext/tag surfaces as `DecryptionError`. Malformed envelopes or headers can instead raise `KeySerializationError`; not every corrupted file reaches authentication.
:::

:::caution[Damaged secret keys]
Since 1.7, loading, decrypting and decapsulating check that the public key stored inside the secret key matches its stored hash (FIPS 203 §7.3). A mismatch raises `InvalidParameterError`. When loading, this check runs after the password is verified, so a wrong password still raises `DecryptionError`.

The check **only detects damage to the public part or to its hash**. It does not detect damage to the other parts, `s` and `z`: a key with a damaged `s` loads without an error and fails later with `DecryptionError`, and `MlKem.decapsulate` returns a wrong secret without an error. To verify a stored key, load it and decrypt a test message.
:::

### `change_secret_key_password`

```python
def change_secret_key_password(path: str | Path, *, password: bytes, new_password: bytes) -> None
```

Encrypts a saved secret key again with `new_password`. Available since 1.9. The secret key itself does not change, and its plaintext never becomes a Python object.

The new file is written next to the old one, checked, and put in its place in a single step. **If anything fails, the old file stays as it was.** If the process is killed or the power fails, a temporary file named `.aegisq-…` can remain in the folder; it is encrypted and you can delete it. On Linux and macOS only the owner can read and write the result (`0600`). If `path` is a symbolic link, the file it points to is replaced.

It takes about three times as long as opening a key, because it opens the old key, encrypts it again and checks the result.

**Raises:** the same errors as [`load_secret_key`](#load_secret_key); `InvalidParameterError` if `new_password` is empty; `RngError` if the OS CSPRNG is unavailable; `OSError` if the file cannot be replaced.

```python
from aegisq.keys import change_secret_key_password

new_password = secrets.token_bytes(32)  # Retain securely for later recovery
change_secret_key_password("private.key", password=password, new_password=new_password)
```

**To convert a key saved with 1.8 or earlier**, use the same password twice:

```python
change_secret_key_password("private.key", password=new_password, new_password=new_password)
```

:::caution[If someone could copy an old key file]
Changing the password does not protect the copies that already exist, such as backups: they still open with the old password, and those saved with 1.8 or earlier allow fast guessing. If the password was not long and random, generate a new keypair, share its public key and stop using the old one. Data already encrypted for the old key stays at risk.
:::

## String-Only Convenience Functions

These three functions produce or consume `str` instead of files, which is useful when keys live in environment variables, secret managers, or database columns.

### `public_key_to_pem`

```python
def public_key_to_pem(keypair: KeyPair) -> str
```

Equivalent to `keypair.public_key_pem()` exposed as a module-level function for ergonomic imports.

### `public_key_to_json`

```python
def public_key_to_json(keypair: KeyPair) -> str
```

Equivalent to `keypair.public_key_json()` exposed as a module-level function for ergonomic imports.

### `secret_key_to_pem`

```python
def secret_key_to_pem(keypair: KeyPair, *, password: bytes) -> str
```

Equivalent to `keypair.export_secret_key_pem(password)` exposed as a module-level function for ergonomic imports.

## End-to-End Example

```python
from aegisq import AegisCipher, SecurityLevel
from aegisq.keys import (
    save_public_key, load_public_key,
    save_secret_key, load_secret_key,
)

# Receiver side: generate and persist
cipher = AegisCipher()
keypair = cipher.generate_keypair()
save_public_key(keypair, "alice.pub.pem", fmt="pem")
import secrets
password = secrets.token_bytes(32)  # Store separately in a secret manager
save_secret_key(keypair, "alice.sec.pem", password=password)

# Later (or in another process): load back
cipher = AegisCipher(level=SecurityLevel.ML_KEM_768)
pub = load_public_key("alice.pub.pem", level=SecurityLevel.ML_KEM_768)
sec = load_secret_key("alice.sec.pem", password=password)

# Use as normal
package = cipher.encrypt(b"secret message", pub)
plaintext = cipher.decrypt(package, sec)
assert plaintext == b"secret message"
```

## Format Reference

### PEM Public Key

```text
-----BEGIN ML-KEM PUBLIC KEY-----
<Base64 STANDARD of public_key bytes>
-----END ML-KEM PUBLIC KEY-----
```

### JSON Public Key

```json
{
  "algorithm": "ML-KEM",
  "level": "ML_KEM_768",
  "public_key": "<Base64 URL-safe without padding>"
}
```

### Encrypted PEM Secret Key

```text
-----BEGIN ENCRYPTED ML-KEM PRIVATE KEY-----
<Base64 STANDARD of: magic || version || level_id || cost || salt || nonce || ciphertext || tag>
-----END ENCRYPTED ML-KEM PRIVATE KEY-----
```

The internal blob format is an implementation detail — treat it as opaque. Public file-based decryption goes through `aegisq.keys.load_secret_key(path, password=...)`; callers should not import the native bridge directly.

## See Also

- [`KeyPair`](/api-reference/keypair/) — the underlying class with raw bytes and serialization methods
- [`MlKem`](/api-reference/mlkem/) — low-level KEM API with `load_public_key_b64`
- [Exceptions](/api-reference/exceptions/#keyserializationerror) — `KeySerializationError`, `DecryptionError` raised by these helpers

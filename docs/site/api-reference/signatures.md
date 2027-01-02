---
title: Signatures
description: Sign data with ML-DSA (FIPS 204), and know who sent an encrypted package.
sidebar:
  badge:
    text: v1.12.0
    variant: tip
---

Anyone with your public key can encrypt a message for you. A signature tells you **who** did. Since 1.12, AegisQ signs with **ML-DSA** (FIPS 204), the post-quantum signature of NIST.

Signing keys and encryption keys are different. To receive encrypted data you need a [`KeyPair`](/api-reference/keypair/). To sign you need a `SigningKey`.

## Know who sent a package

`encrypt_signed` signs the data and encrypts the signature with it. `decrypt_verified` decrypts and checks who signed.

```python
from aegisq import AegisCipher, SigningKey

cipher = AegisCipher()

# The recipient shares recipient.public_key, and the sender shares sender.verifying_key.
recipient = cipher.generate_keypair()
sender = SigningKey.generate()

package = cipher.encrypt_signed(b"Pay 10 to Ana", recipient.public_key, sender)

plaintext = cipher.decrypt_verified(
    package, recipient.secret_key, sender.verifying_key
)
assert plaintext == b"Pay 10 to Ana"
```

If someone else signed it, `decrypt_verified` raises `SignatureError` and returns no data.

- **Only the recipient sees the signature.** Others cannot tell who sent the package.
- **It is valid only for that recipient.** If they encrypt the same content for another person, `decrypt_verified` rejects it.
- **The two kinds of package are not mixed up.** `decrypt` raises `DecryptionError` with a signed package, and so does `decrypt_verified` with one that is not signed. Versions up to 1.11 cannot open signed packages.

## Sign data without encrypting it

```python
from aegisq import SignatureError, SigningKey

key = SigningKey.generate()
document = b"Contract, version 3"

signature = key.sign(document, context=b"my-app/contract")

# The other person has the document, the signature and your verifying key.
try:
    key.verifying_key.verify(document, signature, context=b"my-app/contract")
    print("valid")
except SignatureError:
    print("not valid")
```

The signature is separate: it does not contain the document. `verify` returns nothing. It raises an exception whenever the signature is not valid, so you cannot forget to look at the result.

`context` says what the signature is for. With a different one for each use, nobody can take a signature from one part of your application and use it in another. It can have up to 255 bytes, and it is not secret. Do not let others choose it. Contexts that start with `aegisq-` are used by this library.

## Sign files and large data

Since 1.13. `sign_stream` and `verify_stream` take the data in chunks, so it does not have to fit in memory:

```python
from aegisq import SignatureError, SigningKey

def chunks(path):
    with open(path, "rb") as file:
        while chunk := file.read(65536):
            yield chunk

key = SigningKey.generate()
signature = key.sign_stream(chunks("video.mp4"), context=b"my-app/video")

try:
    key.verifying_key.verify_stream(
        chunks("video.mp4"), signature, context=b"my-app/video"
    )
    print("valid")
except SignatureError:
    print("not valid")
```

It is the same signature as the one of `sign`: you can check it with `verify` or with `verify_stream`, and it does not matter how the data was cut. Versions 1.12 and later accept it.

:::caution[Wait until it ends]
`verify_stream` reads all the chunks before it can answer. Do not use any of them until it returns. If you read the file again afterwards, make sure that nobody can change it in between.
:::

## Save the keys

```python
from aegisq import (
    SigningKey,
    load_signing_key,
    load_verifying_key,
    save_signing_key,
    save_verifying_key,
)

key = SigningKey.generate()
save_signing_key(key, "sender.key", password=b"a long random password")
save_verifying_key(key.verifying_key, "sender.pem")

key = load_signing_key("sender.key", password=b"a long random password")
verifying_key = load_verifying_key("sender.pem")
```

The signing key is encrypted with the password in the same way as an [ML-KEM secret key](/api-reference/key-serialization/#save_secret_key), with the same file permissions and the same 64 MiB of memory. It never reaches Python as `bytes`. The Rust crate reads and writes the same files.

Loading a key of the other kind raises `KeySerializationError`.

## Levels

| `SignatureLevel` | NIST category | Verifying key | Signature |
|------------------|---------------|---------------|-----------|
| `ML_DSA_44` | 2 | 1312 B | 2420 B |
| `ML_DSA_65` (default) | 3 | 1952 B | 3309 B |
| `ML_DSA_87` | 5 | 2592 B | 4627 B |

The level of the signature does not have to match the one of the encryption. `SignatureLevel.all()` returns the three.

## Reference

### `SigningKey`

| Member | Description |
|--------|-------------|
| `SigningKey.generate(level=SignatureLevel.ML_DSA_65)` | New key |
| `sign(message, context=b"")` | Signature, as `bytes`. Signing twice gives different signatures, both valid |
| `sign_stream(chunks, context=b"")` | The same for data in chunks, an iterable of `bytes`. Since 1.13 |
| `verifying_key` | The public part, a `VerifyingKey` |
| `level` | Its `SignatureLevel` |
| `to_encrypted_pem(password)`, `SigningKey.from_encrypted_pem(pem, password)` | The saved key as text, to store it somewhere else |

### `VerifyingKey`

| Member | Description |
|--------|-------------|
| `verify(message, signature, context=b"")` | Raises `SignatureError` if the signature, the message, the context or the key does not match |
| `verify_stream(chunks, signature, context=b"")` | The same for data in chunks. Since 1.13 |
| `to_pem()`, `VerifyingKey.from_pem(pem)` | The key as text |
| `to_bytes()`, `VerifyingKey.from_bytes(data)` | The FIPS 204 public key |
| `fingerprint` | 16 hexadecimal digits that tell your keys apart. It does not prove whose key it is |
| `level` | Its `SignatureLevel` |

### `AegisCipher`

| Method | Description |
|--------|-------------|
| `encrypt_signed(plaintext, recipient_public_key, signing_key)` | Package with the signature inside. It is as large as one from `encrypt`, plus the signature |
| `decrypt_verified(encrypted_package, secret_key, verifying_key)` | The original data, if the owner of `verifying_key` signed it for this key |

## What a signature does not do

- **It does not say whose key it is.** Get the verifying key through a channel that you trust, such as in person. If an attacker gives you theirs, their signatures will be valid.
- **It does not detect repeated messages.** An old signed package is still valid. Put a date or a number in the message, and check it.
- **It does not go inside encrypted streams.** `encrypt_stream` has no signed version. Encrypt first, sign the encrypted file with `sign_stream`, and send both. The [command](/getting-started/command-line/#sign-a-file) does the same from the terminal.

AegisQ uses the ML-DSA of FIPS 204 with fresh randomness. HashML-DSA, the variant that signs a hash, is not available, and `sign_stream` does not use it.

## Format of a signed package

It has the same parts as a [package from `encrypt`](/internals/hybrid-kem-dem/). The encrypted content is the signature followed by the data, and the associated data of AES-GCM is `aegisq-signed-package-v1`. The signature covers `SHA3-256(recipient's public key)` followed by the data, with that same text as its context.

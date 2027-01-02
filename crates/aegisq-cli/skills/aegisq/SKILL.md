---
name: aegisq
description: Encrypt, decrypt and sign data and files with AegisQ, which combines ML-KEM (FIPS 203) with AES-256-GCM and signs with ML-DSA (FIPS 204), from Python (aegisq-pqc), Rust (the aegisq crate) or the aegisq command. Use when the user mentions AegisQ, when the code imports aegisq, or when a project needs post-quantum public-key encryption or signatures with AegisQ.
license: MIT
---

# AegisQ

AegisQ encrypts for the owner of a public key. ML-KEM creates a new secret for each message and
AES-256-GCM encrypts the data with it. Only the secret key opens the result.

Written for AegisQ 1.12 and version 0.4 of the command. Check the installed version before you rely on a detail.

| The user has | Use |
|---|---|
| A Python project, 3.11 or later | `pip install aegisq-pqc`, and `import aegisq` |
| A Rust project, 1.87 or later | `cargo add aegisq` |
| Files to encrypt, without code | The `aegisq` command: `cargo install aegisq-cli --locked`, or a [download](https://github.com/AC-Santiago/AegisQ/releases?q=aegisq-cli) |

Keys saved as PEM and streams are the same in the three.

## Rules

1. **Never read, print, log or commit a secret key or its password.** Do not open `*.key` files or
   password files, and keep them out of Git. You do not need their content to write the code.
2. **Let the user create the keys.** `aegisq keygen -o NAME` shows the password only once. If you
   run it, the password stays in this conversation. Ask the user to run it in their own terminal.
3. **Never use `keygen --force`, or save over a secret key, without asking.** What was encrypted for
   the old key is lost.
4. **Ask for the password when the program runs,** or read it from a secret manager. Never write it
   in the code or as an argument of a command. Make it long and random.
5. **Use the public API.** In Python, import from `aegisq`, never from `aegisq._aegisq_core`. In
   Rust, do not enable `hazmat`. Do not build your own format with `MlKem` if `AegisCipher` is enough.
6. **Use decrypted data only when decryption has finished without errors.** A stream gives data
   before it can know that the end is missing.
7. **Do not promise more than AegisQ gives.** See the [limits](#limits).

## Python

A message that fits in memory. Both sides must use the same level; ML-KEM-768 is the default.

```python
from aegisq import AegisCipher, SecurityLevel

cipher = AegisCipher(SecurityLevel.ML_KEM_768)
keypair = cipher.generate_keypair()

package = cipher.encrypt(b"hello", keypair.public_key)
assert cipher.decrypt(package, keypair.secret_key) == b"hello"
```

Save the keys. The secret key is encrypted with the password:

```python
import os

from aegisq import load_public_key, load_secret_key, save_public_key, save_secret_key

password = os.environ["KEY_PASSWORD"].encode()
save_public_key(keypair, "alice.pub")
save_secret_key(keypair, "alice.key", password=password)

public_key = load_public_key("alice.pub", level=SecurityLevel.ML_KEM_768)
secret_key = load_secret_key("alice.key", password=password)
```

`save_secret_key` replaces an existing file without warning. Opening or saving a secret key takes
64 MiB of memory and a fraction of a second: in a server, open it once at startup.

A file of any size. The result has its final name only after the whole stream is verified:

```python
from pathlib import Path


def pieces(file):
    return iter(lambda: file.read(65536), b"")


with open("video.mp4", "rb") as source, open("video.mp4.aegisq", "wb") as out:
    for piece in cipher.encrypt_stream(public_key, pieces(source)):
        out.write(piece)

partial = Path("video.partial")
try:
    with open("video.mp4.aegisq", "rb") as source, partial.open("wb") as out:
        for piece in cipher.decrypt_stream(secret_key, pieces(source)):
            out.write(piece)
    partial.replace("video-decrypted.mp4")
finally:
    partial.unlink(missing_ok=True)
```

Since 1.12, prove who sent a message. The recipient must already trust the verifying key:

```python
from aegisq import SigningKey, load_signing_key, save_signing_key, save_verifying_key

sender = SigningKey.generate()
save_signing_key(sender, "bob-signing.key", password=password)
save_verifying_key(sender.verifying_key, "bob-signing.pub")
sender = load_signing_key("bob-signing.key", password=password)

package = cipher.encrypt_signed(b"hello", public_key, sender)
assert cipher.decrypt_verified(package, secret_key, sender.verifying_key) == b"hello"
```

To sign without encrypting, use `sender.sign(data, context=b"my-app/purpose")` and
`verifying_key.verify(data, signature, context=b"my-app/purpose")`, which raises an error if the
signature is not valid and returns nothing if it is. Since 1.13, `sign_stream(chunks, context)` and
`verify_stream(chunks, signature, context)` do the same with an iterable of `bytes`, for data that
does not fit in memory. Do not use any chunk before `verify_stream` returns.

In asyncio, use `encrypt_async` and `decrypt_async` for messages. For a stream, run the whole loop
in a thread.

| Error | What it means |
|---|---|
| `DecryptionError` | Another key, a wrong password, or altered or incomplete data. AegisQ cannot tell which |
| `InvalidParameterError` | A key or package of the wrong size or level, a damaged key, or an empty password |
| `KeySerializationError` | The file is not a key that this version can read |
| `SignatureError` | Someone else signed it, or the data or the context is not what was signed |
| `RngError` | The system has no secure randomness |

They all inherit from `AegisQError`. `InvalidParameterError` is not a `ValueError`. Show the user
that decryption failed, and do not continue with the data.

## Rust

```rust
use aegisq::{AegisQError, PublicKey, SecretKey, SecurityLevel};

fn main() -> Result<(), AegisQError> {
    // The recipient generates a key, and saves it encrypted with a long random password.
    let secret_key = SecretKey::generate(SecurityLevel::default())?; // ML-KEM-768
    let public_pem = secret_key.public_key().to_pem();
    let secret_pem = secret_key.to_encrypted_pem(b"a long random password")?;

    // The sender only needs the public key.
    let package = PublicKey::from_pem(&public_pem)?.encrypt(b"hello")?;

    // The recipient loads the key and decrypts.
    let secret_key = SecretKey::from_encrypted_pem(&secret_pem, b"a long random password")?;
    assert_eq!(secret_key.decrypt(&package)?, b"hello");
    Ok(())
}
```

The password is in the code only to keep the example short: ask for it when the program runs.

For files, use `StreamEncryptor` and `StreamDecryptor`: call `update` for each piece and `finalize`
at the end. Only `finalize` proves that the stream is complete. There is an example on
[docs.rs](https://docs.rs/aegisq), and another one with `SigningKey` and `encrypt_signed`.

## Command line

```bash
aegisq encrypt -r alice.pub report.pdf
aegisq sign -k bob.sign.key --password-file password.txt report.pdf.aegisq
aegisq inspect report.pdf.aegisq
aegisq verify -s bob.sign.pub report.pdf.aegisq
aegisq decrypt -k alice.key --password-file password.txt -o report-decrypted.pdf report.pdf.aegisq
```

Without `--password-file`, `decrypt` and `sign` ask for the password in the terminal: let the user
run them.

`sign` writes `report.pdf.aegisq.sig`, and `verify` looks for it next to the file. Verify before you
decrypt, and stop if it fails. The user creates the signing keys with `aegisq keygen --sign -o bob`.
Sign the encrypted file, not the original. Version 0.4 reads the whole file into memory; since 0.5
it can be of any size. To check the same signature in Python, use `context=b"aegisq-file-v1"`.

For several people, repeat `-r`: each one gets a file, such as `alice-report.pdf.aegisq`.

`inspect` describes a file without a key and verifies nothing. No command replaces a file without
`--force`, except `passwd`, which changes the password of the key you give it.

In scripts, add `--json` and look at the exit code: 0 done, 1 file or system error, 2 wrong usage,
3 wrong password, a file that this key cannot decrypt or a signature that is not valid, 4 not a
valid key or file.

## What does not mix

- The command does not open the packages of `AegisCipher.encrypt` or of `PublicKey::encrypt`, only
  streams. Nor does it open public keys saved as JSON.
- AegisQ 1.8 or earlier does not open the secret keys saved by 1.9 or later.
- One message or file is for one public key. In code, for several people, encrypt it once for each.

## Limits

- **Beta.** No independent security audit, and no FIPS or CMVP certification. It implements
  FIPS 203, which is not the same as being certified.
- **It proves who sent the data only if it is signed,** with `encrypt_signed` or `aegisq sign`. Anyone
  with the public key can encrypt. Streams have no signature inside. Replays are never detected.
- **Check whose public key it is** before you encrypt. The fingerprint tells your own keys apart, but
  it does not prove whose key it is.
- **It does not hide** the size of the data or the name of the file.
- **It does not promise** constant time on every platform, or the complete erasure of secrets from
  memory.

Documentation: <https://docs.aegisq.dev>. Report vulnerabilities in private, as described in the
[security policy](https://github.com/AC-Santiago/AegisQ/blob/main/SECURITY.md).

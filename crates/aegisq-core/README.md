# aegisq

Post-quantum hybrid encryption for Rust. It encrypts data for the owner of a public
key: ML-KEM (FIPS 203) establishes a fresh key and AES-256-GCM encrypts with it.

Keys carry their security level, and you never choose or handle nonces or salts: the
crate generates them and stores them with the encrypted data. Shared secrets never leave
the crate. It can also sign, with ML-DSA (FIPS 204).

> **Beta.** Without an independent security audit and without FIPS or CMVP
> certification. Read the [limits](#limits) before you use it.

## Install

```toml
[dependencies]
aegisq = "1.9"
```

Cargo only picks a release candidate if you give its full version, `-rc` suffix included.

## Encrypt and decrypt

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

## Know who sent it

Since 1.12. Anyone with a public key can encrypt for its owner. With a signature
(ML-DSA, FIPS 204), the recipient knows who did.

```rust
use aegisq::{AegisQError, SecretKey, SecurityLevel, SignatureLevel, SigningKey};

fn main() -> Result<(), AegisQError> {
    let recipient = SecretKey::generate(SecurityLevel::default())?;
    let sender = SigningKey::generate(SignatureLevel::default())?; // ML-DSA-65

    // The signature goes encrypted, and is valid only for this recipient.
    let package = recipient.public_key().encrypt_signed(b"hello", &sender)?;
    let opened = recipient.decrypt_verified(&package, sender.verifying_key())?;
    assert_eq!(opened, b"hello");

    // Or sign without encrypting. The context says what the signature is for.
    let signature = sender.sign(b"document", b"my-app/contract")?;
    sender
        .verifying_key()
        .verify(b"document", &signature, b"my-app/contract")?;
    Ok(())
}
```

`SigningKey` and `VerifyingKey` are saved as PEM, like the other keys.

Since 1.13, `StreamSigner` and `StreamVerifier` take the data in pieces, so it does not have
to fit in memory. The signatures are the same.

```rust
use aegisq::{SignatureLevel, SigningKey, StreamSigner, StreamVerifier};
use std::error::Error;
use std::io::Read;

fn main() -> Result<(), Box<dyn Error>> {
    let key = SigningKey::generate(SignatureLevel::default())?;
    let file = vec![7; 100_000];

    let mut signer = StreamSigner::new(&key, b"my-app/video")?;
    let (mut from, mut buffer) = (&file[..], [0; 8192]);
    while let read @ 1.. = from.read(&mut buffer)? {
        signer.update(&buffer[..read]);
    }
    let signature = signer.sign()?;

    // Do not act on any piece until `verify` accepts all of them.
    let mut verifier = StreamVerifier::new(key.verifying_key(), b"my-app/video")?;
    file.chunks(1000).for_each(|piece| verifier.update(piece));
    verifier.verify(&signature)?;
    Ok(())
}
```

## Files and streams

`StreamEncryptor` and `StreamDecryptor` take pieces of any size, so the data does not
have to fit in memory.

```rust
use aegisq::{PublicKey, SecretKey, SecurityLevel, StreamDecryptor, StreamEncryptor};
use std::error::Error;
use std::io::{Read, Write};

fn encrypt(mut from: impl Read, mut to: impl Write, key: &PublicKey) -> Result<(), Box<dyn Error>> {
    let mut stream = StreamEncryptor::new(key)?;
    let mut buffer = [0; 8192];
    loop {
        let read = from.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        to.write_all(&stream.update(&buffer[..read])?)?;
    }
    to.write_all(&stream.finalize()?)?;
    Ok(())
}

/// Discard what was written to `to` if this returns an error: only `finalize` proves
/// that the stream is complete.
fn decrypt(mut from: impl Read, mut to: impl Write, key: &SecretKey) -> Result<(), Box<dyn Error>> {
    let mut stream = StreamDecryptor::new(key);
    let mut buffer = [0; 8192];
    loop {
        let read = from.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        to.write_all(&stream.update(&buffer[..read])?)?;
    }
    stream.finalize()?;
    Ok(())
}

fn main() -> Result<(), Box<dyn Error>> {
    let key = SecretKey::generate(SecurityLevel::default())?;
    let data = vec![7; 100_000];
    let (mut encrypted, mut decrypted) = (Vec::new(), Vec::new());

    encrypt(&data[..], &mut encrypted, &key.public_key())?;
    decrypt(&encrypted[..], &mut decrypted, &key)?;
    assert_eq!(decrypted, data);

    // A stream that was cut short is an error.
    assert!(decrypt(&encrypted[..90_000], Vec::new(), &key).is_err());
    Ok(())
}
```

## Look at data without a key

Since 1.8. These functions help to show what a file is or to choose the right key.

| To know | Use |
|---|---|
| Which key this is | `PublicKey::fingerprint` |
| The level of an encrypted secret key | `SecretKey::encrypted_pem_level` |
| Whether data is a stream, its level, its size and whether it is complete | `StreamInspector` |
| The name of a level, such as `ML-KEM-768` | `SecurityLevel::name` |

**They prove nothing.** What they read from a stream or an encrypted key is not
authenticated: anyone could have changed it. A fingerprint has 64 bits. It tells your own
keys apart, but it does not prove whose key it is.

Packages made with `PublicKey::encrypt` cannot be recognized: they look like random data.

## Compatibility

- **Python:** encrypted data, streams and PEM keys are the ones that
  [`aegisq-pqc`](https://pypi.org/project/aegisq-pqc/) reads and writes. Tested in both
  directions with version 1.6.0.
- **`no_std`:** the crate needs `alloc`, not `std`. Randomness comes from `getrandom`. A
  target without an operating system must provide a
  [custom backend](https://docs.rs/getrandom/0.4/getrandom/#custom-backend).
- **Rust:** 1.87 or later. Raising it is a minor release. The newest versions of some
  dependencies need more than that. Cargo picks compatible ones in projects on edition
  2024; on earlier editions, set `resolver = "3"` in `Cargo.toml`.
- **SemVer:** covers the items at the root of the crate, but not the text of the errors
  or the `hazmat` feature.

## Limits

- **The sender is only authenticated if you ask for it.** Anyone with the public key can
  produce valid encrypted data. Use `encrypt_signed` if you need to know who sent it, and get
  the sender's verifying key through a channel that you trust. Streams have
  no signature inside: sign the encrypted data with `StreamSigner`. Replays are not detected.
- **Passwords.** Saved keys are protected with Argon2id, which makes each guess slow, but a
  weak password is still weak. Use a long random one. Saving or reading a key takes 64 MiB
  of memory and a noticeable time: in a server, read it once at startup. Versions up to 1.8
  cannot read these keys. Keys saved by those versions can still be read, but they do not
  slow down guessing until you save them again.
- **Side channels.** We found no branches or addresses that depend on secrets in the
  x86-64 code we checked. That does not prove constant time. **On WebAssembly**, the
  compiled ML-KEM code no longer selects values according to secret data, but we have not
  checked what each engine does with it. Do not use it there with real keys.
- **Memory.** Secrets are cleared when released, and so are the 16 KiB of stack below each
  operation. This is not complete erasure: processor registers and decrypted data are not
  cleared. On a small stack, leave room for those 16 KiB.

Report vulnerabilities privately, as described in the
[security policy](https://github.com/AC-Santiago/AegisQ/blob/main/SECURITY.md).

## License

MIT

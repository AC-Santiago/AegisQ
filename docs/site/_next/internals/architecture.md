---
title: Architecture
description: AegisQ's three-layer architecture — Rust core, FFI bridge, and Python API.
---

AegisQ has a single cryptographic core, written in Rust. Python applications reach it through a thin bridge. Rust applications use it directly. This page explains what each piece does, what happens to a message, and where to find the code.

AegisQ is in Beta. It has no independent security audit and no certification.

## The Three-Layer Model

Python applications go through three layers: the Python package, the bridge and the core. Each layer only calls the next one. Rust applications only need the core.

- **The Python package**, `aegisq`: the classes and functions that Python applications import. Published on [PyPI](https://pypi.org/project/aegisq-pqc/) as `aegisq-pqc`.
- **The bridge**, `aegisq-pyo3`: a native module that connects Python and Rust. Only the Python package uses it, and it is distributed inside it.
- **The core**, `aegisq`: all the cryptography. Rust applications, the bridge and the website examples use it. Published on [crates.io](https://crates.io/crates/aegisq) as a Rust crate.
- **The website examples:** the same core, compiled to WebAssembly, for the readers of this documentation.

The core has two entrances:

- **The public API**, at the root of the crate: `PublicKey`, `SecretKey`, `StreamEncryptor`, `StreamDecryptor`, `StreamInspector`, which describes a stream without a key, since 1.12, `SigningKey` and `VerifyingKey`, and, since 1.13, `StreamSigner` and `StreamVerifier`, which sign and check data in pieces. This is the one for Rust applications, and it is documented on [docs.rs](https://docs.rs/aegisq).
- **The `hazmat` feature**, which exposes internal parts. It is off by default, is easy to misuse and has no compatibility promise. The bridge, the test vectors, the benchmarks and the website examples use it. Applications should not.

:::caution[The website examples are for learning]
Do not use the WebAssembly build with real keys. Since 1.11, the compiled ML-KEM code no longer selects values according to secret data, but we have not checked what each browser does with it.
:::

## The Path of a Message

Python and Rust applications run the same core functions and use the same format. A package encrypted from one can be decrypted from the other.

### Encrypting

1. **The application** provides the message and the recipient's public key. It must get that key from a source it trusts, because AegisQ cannot know who it belongs to.
2. **The Python package and the bridge** pass the data to the core. Meanwhile, other Python threads can run. In a Rust application this step does not exist.
3. **The core checks the public key:** its size, and that all its values are in range.
4. **ML-KEM** creates a new 32-byte secret, and a capsule that is opened with the recipient's secret key.
5. **AES-256-GCM** encrypts the message with that secret and a new random nonce. It also produces a tag, used later to detect changes.
6. **The core** joins the capsule, the nonce, the tag and the encrypted message into one package. The application receives the package, not the 32-byte secret.

[Hybrid KEM-DEM](/internals/hybrid-kem-dem/) describes the package byte by byte.

### Decrypting

The core makes these checks, in this order:

1. **Length** (`hybrid.rs`). The package must be long enough to hold the capsule, the nonce and the tag. If not: `InvalidParameterError`.
2. **Secret key** (`kem.rs`). It must have the right size, and the public key inside it must match its stored hash. If not: `InvalidParameterError`.
3. **Capsule** (`mlkem/decaps.rs`). ML-KEM opens it to recover the 32-byte secret. If the capsule was altered, the result is a different secret, and there is no error at this step.
4. **Tag** (`hybrid.rs`). AES-256-GCM verifies it with that secret. If it does not match: `DecryptionError`.

Those are the Python names. In Rust, the errors are `InvalidParameter` and `DecryptionFailed`.

Step 3 stays silent on purpose: an error there would help an attacker who sends altered capsules. The change is detected in step 4, and the application receives no part of the message.

A correct tag does not prove who sent the message, because anyone with the public key can encrypt. The [security model](/internals/security-model/) covers this and the other limits.

### Large Files

Streaming creates one capsule and one secret for the whole file, and encrypts it in pieces. Each piece has its own tag, and so does the end mark, which reveals whether the file was cut short.

The core verifies every tag. Separating the pieces as they arrive is done by `decrypt_stream` in Python and by `StreamDecryptor` in Rust. In both cases, do not use the decrypted data until the end has been verified. [Streaming](/api-reference/streaming/) explains the format and how to do it.

## Layer Responsibilities

### Layer 1: Rust Core (`crates/aegisq-core/`)

**It does** all the cryptography: ML-KEM, ML-DSA, AES-256-GCM, streaming and the encryption of stored secret keys. It also checks keys, and generates nonces and salts from the system's secure randomness.

**It does not** know about Python, read or write files, or print anything. It is `no_std`: it needs dynamic memory, but not an operating system if you provide a source of randomness.

**What its public API does not allow:** choosing a nonce or a salt, seeing the 32-byte secret, or exporting a secret key without encrypting it. Those mistakes can expose data without any error to warn you. `hazmat` does give access to secrets, and to functions with fixed randomness that only make sense in tests.

### Layer 2: FFI Bridge (`crates/aegisq-pyo3/`)

**It does** the translation: it converts types, turns Rust errors into Python exceptions, and releases the GIL (Python's global lock) during cryptographic operations. It also reads and writes public keys in JSON, a format that the Rust API does not have.

**It does not** implement cryptography. It calls the core through `hazmat`, because Python offers operations that the public Rust API leaves out, such as `MlKem`.

**Its limit:** what it returns to Python are `bytes` copies. Python cannot erase them, secret keys included.

### Layer 3: Python API (`aegisq/`)

**It does** what makes the library comfortable to use from Python: `AegisCipher`, `EphemeralSession`, `MlKem`, key files with `aegisq.keys`, `async` methods and type information for editors.

**It does not** calculate anything cryptographic. It does split streams into pieces, but the core authenticates each one.

**What it leaves in your hands:** `MlKem` returns the 32-byte secret, so protecting it is up to the application. Import from `aegisq`, not from `aegisq._aegisq_core`: that internal module also contains the test functions with fixed randomness.

<div id="layer-boundary-rules-non-negotiable"></div>

### Rules Between Layers

| Rule | Reason |
|------|--------|
| The core does not depend on Python | It can be used from Rust and compiled for other platforms |
| Cryptography is only in the core | There is a single implementation to review, test and fix |
| The core generates nonces and salts | Repeating a nonce with the same key breaks AES-GCM |
| The core does not print or log | A secret must not end up in a log by accident |

The dependencies help to keep the first two: the core does not include PyO3, and the bridge has no cryptographic library other than the core. The rest depends on code review.

## Why Three Layers?

- **A single implementation.** A fix in the core reaches Python and Rust.
- **Separate tests.** The core is tested without Python, and the Python tests cover all three layers together.
- **More platforms.** The website examples use the core unchanged, with a small WebAssembly adapter in place of the Python bridge.

It also has a cost: moving data between Rust and Python makes copies. And separating the layers makes the code easier to review, but does not make it secure by itself.

<div id="canonical-file-structure"></div>

## Where Things Are in the Repository

- `crates/aegisq-core/src/`: the core. `sdk.rs` is the public API, `mlkem/` is the FIPS 203 algorithm, `mldsa/` is the FIPS 204 one, and `hybrid.rs`, `stream.rs` and `key_wrap.rs` are the three encrypted formats.
- `crates/aegisq-core/tests/` and `benches/`: tests that use the crate from outside, and benchmarks. The rest of the Rust tests are next to the code they check.
- `crates/aegisq-pyo3/src/`: the bridge.
- `crates/aegisq-cli/`: `aegisq`, a command to encrypt files from the terminal. It is a Rust application that only uses the public API, with its own version.
- `aegisq/`: the Python package.
- `tests/python/`: the Python tests and the NIST vectors.
- `docs/site/`: the text of this documentation, in English and Spanish. The website that publishes it is a separate project.
- `docs/`: design decisions and the guide to publish the crate.
- `.github/`: the automatic checks and the release process.

## How It Is Tested and Published

**On every pull request,** the automatic checks run the Rust tests on Linux and macOS, the Python tests on Linux, macOS and Windows, and the core tests on the oldest supported Rust version. The Python tests also run on an emulated x86-64 processor without AVX2. They also look for known vulnerabilities in the dependencies. The tests of the command also run on the three systems. Before a version is published, each package is installed on its system and given a short test. Another check looks for branches and memory addresses that depend on secrets in the core compiled for x86-64. On WebAssembly, it looks for selections between two values in the ML-KEM arithmetic. It is a limited check, not a proof of constant time. One more looks for secrets left on the stack after each operation.

The tests include public NIST vectors for key generation, encapsulation, decapsulation and key checks. They provide evidence, not certification: [FIPS 203 compliance](/reference/fips203-compliance/) explains their scope.

**To publish a version,** a release candidate goes to TestPyPI first. The final version only reaches PyPI if its source matches that candidate, apart from the version number. The Rust crate is published afterwards, by hand and from the same commit.

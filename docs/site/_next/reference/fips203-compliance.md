---
title: FIPS 203 Compliance
description: Standards references, implementation boundaries, dependency requirements, and test-vector scope.
---

## Implementation Scope

AegisQ implements ML-KEM for key encapsulation, AES-256-GCM for authenticated encryption and, since 1.12, ML-DSA for [signatures](/api-reference/signatures/). Published versions are listed on [PyPI](https://pypi.org/project/aegisq-pqc/); checkout versions live in the package manifests. Release history is maintained in the repository's [CHANGELOG.md](https://github.com/AC-Santiago/AegisQ/blob/main/CHANGELOG.md).

:::caution[Implementation is not certification]
FIPS 203 specifies ML-KEM, and FIPS 204 specifies ML-DSA. Implementing them and running known-answer tests does not constitute official ACVP validation, FIPS 140 module certification, or an independent audit of AegisQ. The streaming frame format and ML-KEM PEM-like envelopes are AegisQ formats, not standardized by the references below.

**Argon2id is not a FIPS-approved algorithm.** Since 1.9, AegisQ uses it to protect saved secret keys with a password. If your rules only allow approved algorithms, do not use `save_secret_key` or the `export_secret_key_*` methods: store the key with a system that meets them.
:::

- [Mathematical foundation](/internals/mathematical-foundation/) explains the ML-KEM primitives and parameters.
- [Hybrid KEM-DEM](/internals/hybrid-kem-dem/) describes the one-shot transit package.
- [Key serialization](/api-reference/key-serialization/) and [streaming](/api-reference/streaming/) describe AegisQ-specific formats and derivation.
- [Security model](/internals/security-model/) separates implemented defenses from guarantees the library does not provide.

## Standards Compliance

| Standard | Description |
|----------|-------------|
| [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) | ML-KEM — Module-Lattice-Based Key-Encapsulation Mechanism (NIST, 2024) |
| [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) | ML-DSA — Module-Lattice-Based Digital Signature Standard (NIST, 2024). Hedged variant; HashML-DSA is not implemented |
| [NIST SP 800-38D](https://csrc.nist.gov/pubs/sp/800/38/d/final) | AES-GCM — Galois/Counter Mode specification |
| [RFC 5869](https://www.rfc-editor.org/rfc/rfc5869) | HMAC-based Extract-and-Expand Key Derivation Function (HKDF) |
| [RFC 9106](https://www.rfc-editor.org/rfc/rfc9106) | Argon2id password-based key derivation, for saved secret keys. Not FIPS-approved |
| [RFC 4648](https://www.rfc-editor.org/rfc/rfc4648) | Base16, Base32, Base64 data encodings (used for PEM bodies and Base64 URL-safe keys) |
| [RFC 7468](https://www.rfc-editor.org/rfc/rfc7468) | Textual Encodings of PKIX, PKCS, and CMS Structures (PEM format adapted for ML-KEM) |
| [PEP 561](https://peps.python.org/pep-0561/) | Distributing and Packaging Type Information (AegisQ ships `py.typed` + `.pyi` stubs) |

## Rust Dependencies

Versions are current manifest requirements, not exact lockfile resolutions or an inventory of a published release. Workspace declarations live in `Cargo.toml`; PyO3 and Criterion are declared in the bridge/core manifests. `Cargo.lock` records resolved versions.

| Crate | Version | Purpose | `no_std` |
|-------|---------|---------|----------|
| `aes-gcm` | 0.11 | AES-256-GCM authenticated encryption (hardware AES-NI) | ✅ |
| `sha3` | 0.12 | SHA3-256/512 for ML-KEM | ✅ |
| `shake` | 0.1 | XOF variants moved out of `sha3` upstream (RustCrypto/XOFs split) | ✅ |
| `argon2` | 0.6 | Argon2id for password-protected secret keys | ✅ |
| `blake2` | 0.11 | Hash used by `argon2`, declared to enable its memory cleanup | ✅ |
| `zeroize` | 1.9 | Cleanup of selected secret buffers | ✅ |
| `subtle` | 2.6 | Constant-time comparisons | ✅ |
| `getrandom` | 0.4 | OS-level randomness for nonces and keygen | ✅ |
| `base64` | 0.23 | PEM body encoding | ✅ |
| `pyo3` | 0.30 | Rust-Python FFI bindings (`abi3-py311`) | — |
| `criterion` (dev) | 0.5 | Benchmarks for NTT and KEM operations | — |

All cryptographic crates are `no_std` compatible. `pyo3` and `criterion` are excluded — they are used only at the FFI and dev-dependency layers respectively.

## NIST ACVP Test Vectors

AegisQ verifies its ML-KEM implementation against the official NIST ACVP (Automated Cryptographic Validation Program) test vectors:

- **KeyGen** — `tests/python/json-files/ML-KEM-keyGen-FIPS203/`
- **Encap/Decap** — `tests/python/json-files/ML-KEM-encapDecap-FIPS203/`

`tests/python/test_kat_vectors.py` explicitly compares expected KeyGen and encapsulation outputs byte-for-byte. `tests/python/test_nist_decapsulation.py` does the same for decapsulation, including altered capsules, which must give the expected rejection value. The vectors that check keys are in `tests/python/test_public_key_validation.py` and `tests/python/test_secret_key_validation.py`.

KeyGen and encapsulation normally use random values, but each vector fixes them. **Since 1.10**, the two functions that accept fixed values are not in the published package: keys made from predictable values can be guessed. They only exist in a test build:

```bash
uv run maturin develop --release --features test-vectors
uv run pytest tests/python/
```

The rest of the code is the same in both builds. The decapsulation and key vectors only need the public API, so they can also check the published package.

**For ML-DSA,** since 1.12, `crates/aegisq-core/tests/mldsa_vectors.rs` runs the 480 official vectors for key generation, signing and verification, without those for HashML-DSA. It also runs the 27 cases that NIST publishes for signatures that discard attempts. They do not need a test build of the Python package:

```bash
cargo test -p aegisq --features hazmat --test mldsa_vectors
```

Passing these tests is correctness evidence for the checked inputs, not a proof of security, exhaustive vector coverage, or official certification. A pass claim must refer to an actual run against the matching source and native extension.

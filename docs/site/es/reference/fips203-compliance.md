---
title: Compliance FIPS 203
description: Referencias normativas, límites de implementación, dependencias y alcance de los vectores de prueba.
---

## Alcance de la implementación

AegisQ implementa ML-KEM para encapsular claves, AES-256-GCM para cifrado autenticado y, desde la 1.12, ML-DSA para [firmas](/es/api-reference/signatures/). Las versiones publicadas están en [PyPI](https://pypi.org/project/aegisq-pqc/); los manifiestos declaran la versión del checkout. El historial se mantiene en [CHANGELOG.md](https://github.com/AC-Santiago/AegisQ/blob/main/CHANGELOG.md).

:::caution[Implementación no significa certificación]
FIPS 203 especifica ML-KEM, y FIPS 204, ML-DSA. Implementarlos y ejecutar tests de respuesta conocida no constituye una validación ACVP oficial, certificación FIPS 140 del módulo ni una auditoría independiente de AegisQ. El formato de frames de streaming y los sobres PEM-like de ML-KEM son formatos de AegisQ, no estándares definidos por las referencias siguientes.

**Argon2id no es un algoritmo aprobado por FIPS.** Desde 1.9, AegisQ lo usa para proteger con contraseña las claves secretas guardadas. Si tus normas solo permiten algoritmos aprobados, no uses `save_secret_key` ni los métodos `export_secret_key_*`: guarda la clave con un sistema que las cumpla.
:::

- [Fundamento matemático](/es/internals/mathematical-foundation/) explica las primitivas y parámetros de ML-KEM.
- [Híbrido KEM-DEM](/es/internals/hybrid-kem-dem/) describe el paquete de tránsito one-shot.
- [Serialización de claves](/es/api-reference/key-serialization/) y [streaming](/es/api-reference/streaming/) describen los formatos y derivación propios de AegisQ.
- [Modelo de seguridad](/es/internals/security-model/) distingue las defensas implementadas de las garantías que la biblioteca no ofrece.

## Cumplimiento de Estándares

| Estándar | Descripción |
|----------|-------------|
| [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) | ML-KEM — Module-Lattice-Based Key-Encapsulation Mechanism (NIST, 2024) |
| [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) | ML-DSA — Module-Lattice-Based Digital Signature Standard (NIST, 2024). Variante con azar; HashML-DSA no está implementado |
| [NIST SP 800-38D](https://csrc.nist.gov/pubs/sp/800/38/d/final) | AES-GCM — Especificación de Galois/Counter Mode |
| [RFC 5869](https://www.rfc-editor.org/rfc/rfc5869) | HMAC-based Extract-and-Expand Key Derivation Function (HKDF) |
| [RFC 9106](https://www.rfc-editor.org/rfc/rfc9106) | Argon2id, derivación de claves a partir de contraseñas, para las claves secretas guardadas. No aprobado por FIPS |
| [RFC 4648](https://www.rfc-editor.org/rfc/rfc4648) | Encodings Base16, Base32, Base64 (usado para cuerpos PEM y claves Base64 URL-safe) |
| [RFC 7468](https://www.rfc-editor.org/rfc/rfc7468) | Encodings textuales de estructuras PKIX, PKCS y CMS (formato PEM adaptado para ML-KEM) |
| [PEP 561](https://peps.python.org/pep-0561/) | Distribución y empaquetado de información de tipos (AegisQ incluye `py.typed` + stubs `.pyi`) |

## Dependencias Rust

Las versiones son requisitos de los manifiestos actuales, no resoluciones exactas del lockfile ni un inventario de una versión publicada. Las declaraciones compartidas viven en `Cargo.toml`; PyO3 y Criterion están en los manifiestos del bridge/core. `Cargo.lock` registra las versiones resueltas.

| Crate | Versión | Propósito | `no_std` |
|-------|---------|-----------|----------|
| `aes-gcm` | 0.11 | AES-256-GCM cifrado autenticado (hardware AES-NI) | ✅ |
| `sha3` | 0.12 | SHA3-256/512 para ML-KEM | ✅ |
| `shake` | 0.1 | Variantes XOF movidas fuera de `sha3` upstream (RustCrypto/XOFs split) | ✅ |
| `argon2` | 0.6 | Argon2id para claves secretas con contraseña | ✅ |
| `blake2` | 0.11 | Hash que usa `argon2`, declarado para activar su limpieza de memoria | ✅ |
| `zeroize` | 1.9 | Limpieza de buffers sensibles seleccionados | ✅ |
| `subtle` | 2.6 | Comparaciones en tiempo constante | ✅ |
| `getrandom` | 0.4 | Aleatoriedad del SO para nonces y keygen | ✅ |
| `base64` | 0.23 | Encoding del cuerpo PEM | ✅ |
| `pyo3` | 0.30 | Bindings Rust-Python FFI (`abi3-py311`) | — |
| `criterion` (dev) | 0.5 | Benchmarks para operaciones NTT y KEM | — |

Todos los crates criptográficos son compatibles con `no_std`. `pyo3` y `criterion` están excluidos — se usan solo en las capas de FFI y dev-dependency respectivamente.

## Vectores de Prueba NIST ACVP

AegisQ verifica su implementación de ML-KEM contra los vectores de prueba oficiales del NIST ACVP (Automated Cryptographic Validation Program):

- **KeyGen** — `tests/python/json-files/ML-KEM-keyGen-FIPS203/`
- **Encap/Decap** — `tests/python/json-files/ML-KEM-encapDecap-FIPS203/`

`tests/python/test_kat_vectors.py` compara explícitamente las salidas esperadas de KeyGen y encapsulación byte por byte. `tests/python/test_nist_decapsulation.py` hace lo mismo con la desencapsulación, también con capsules alteradas, que deben dar el valor de rechazo esperado. Los vectores que comprueban claves están en `tests/python/test_public_key_validation.py` y `tests/python/test_secret_key_validation.py`.

KeyGen y la encapsulación usan normalmente valores aleatorios, pero cada vector los fija. **Desde 1.10**, las dos funciones que aceptan valores fijos no están en el paquete publicado: las claves creadas con valores previsibles se pueden adivinar. Solo existen en una compilación de pruebas:

```bash
uv run maturin develop --release --features test-vectors
uv run pytest tests/python/
```

El resto del código es el mismo en las dos compilaciones. Los vectores de desencapsulación y de claves solo necesitan la API pública, así que también sirven para comprobar el paquete publicado.

**Para ML-DSA,** desde la 1.12, `crates/aegisq-core/tests/mldsa_vectors.rs` ejecuta los 480 vectores oficiales de generación de claves, firma y verificación, sin los de HashML-DSA. También ejecuta los 27 casos que publica el NIST de firmas que descartan intentos. No necesitan una compilación de pruebas del paquete de Python:

```bash
cargo test -p aegisq --features hazmat --test mldsa_vectors
```

Superar estos tests aporta evidencia de corrección para las entradas comprobadas, no una prueba de seguridad, cobertura exhaustiva ni certificación oficial. Cualquier afirmación de éxito debe referirse a una ejecución real con el código y la extensión nativa correspondientes.

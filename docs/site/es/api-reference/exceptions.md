---
title: Excepciones
description: Jerarquía de excepciones de AegisQ — tipos de error, cuándo se lanzan y cómo manejarlas.
---

AegisQ define una jerarquía de excepciones que se mapean a modos de falla criptográficos específicos. Todas las excepciones se pueden importar desde el paquete top-level `aegisq`.

## Jerarquía de Excepciones

```text
AegisQError(Exception)                                Excepción base
├── DecapsulationError(AegisQError)                   Tipo exportado para errores estructurales de desencapsulación
├── DecryptionError(AegisQError)                      Falló el auth tag de AES-GCM (manipulado o clave incorrecta)
├── InvalidParameterError(AegisQError)                Tamaños incorrectos, clave pública inválida o secreta dañada
├── KeySerializationError(AegisQError)                PEM / JSON / magic / version malformados
├── RngError(AegisQError)                             CSPRNG del OS no disponible
├── SessionExpiredError(AegisQError)                  Uso de una EphemeralSession cerrada
└── SignatureError(AegisQError)                       Firma no válida
```

## Detalle de las Excepciones

### `AegisQError`

La excepción base para todos los errores de AegisQ. Atrapala para manejar cualquier error específico de AegisQ.

### `DecapsulationError`

Se exporta para fallos estructurales de desencapsulación. El core actual informa los tamaños incorrectos de clave/capsule mediante `InvalidParameterError`, no `DecapsulationError`. Ninguna de estas excepciones se lanza solo por contenido inválido de una capsule de tamaño correcto; consulte implicit rejection más abajo.

### `DecryptionError`

Se lanza cuando falla la verificación del authentication tag de AES-GCM. Esto significa que:
- El payload cifrado fue **manipulado** en tránsito
- Se usó la **clave secreta incorrecta** para descifrar
- La capsule era **inválida**, lo que causó que ML-KEM devolviera una clave pseudoaleatoria (implicit rejection), que a su vez hace fallar a AES-GCM

### `InvalidParameterError`

Se lanza cuando los tamaños de los parámetros no coinciden con los valores esperados para el nivel de seguridad (por ejemplo, proporcionar una clave pública de 768 bytes cuando ML-KEM-1024 espera 1568 bytes). Desde 1.7, también cuando una clave pública del tamaño correcto tiene un coeficiente igual o mayor que q = 3329 (FIPS 203 §7.2), o una clave secreta está [dañada](/es/api-reference/key-serialization/#load_secret_key) en su parte pública o en el hash de esta (§7.3). Desde 1.10, también al guardar una clave con una [contraseña vacía](/es/api-reference/key-serialization/) o al cifrar más de 2^36 - 32 bytes (casi 64 GiB) con `encrypt()`. Las versiones anteriores lanzaban `RngError` con ese tamaño. Hereda de `AegisQError`, **no** de `ValueError`. Capture esta excepción explícitamente o capture `AegisQError`.

### `KeySerializationError`

Lanzada por los helpers de persistencia basados en archivos en [`aegisq.keys`](/es/api-reference/key-serialization/) cuando un PEM, JSON, magic o version header está malformado o ausente. Se distingue de `DecryptionError` (que se dispara cuando la contraseña es incorrecta): `KeySerializationError` significa que la **estructura** del archivo es inválida, independientemente de la corrección de la contraseña. Las versiones hasta 1.8 también la lanzan con una clave [guardada con 1.9 o posterior](/es/api-reference/key-serialization/#save_secret_key).

### `RngError`

Se lanza cuando el CSPRNG del sistema operativo (Cryptographically Secure Pseudo-Random Number Generator) no está disponible. Esto es extremadamente raro y típicamente indica un problema a nivel del sistema.

### `SessionExpiredError`

Lanzada por [`EphemeralSession`](/es/api-reference/ephemeral-session/) cuando se llama a `encrypt()` o `decrypt()` después de que la sesión ha sido cerrada (ya sea explícitamente vía `close()` o implícitamente al salir del context manager). La referencia al keypair ha sido descartada en ese punto, así que la operación no puede proceder.

### `SignatureError`

Desde 1.12. La lanzan `VerifyingKey.verify()`, `VerifyingKey.verify_stream()` y `AegisCipher.decrypt_verified()` cuando la firma no corresponde a los datos, al contexto o a la clave. No use los datos. Consulte [Firmas](/es/api-reference/signatures/).

### `MemoryError`

Es la excepción de Python y no hereda de `AegisQError`. Desde 1.9, se lanza cuando no hay memoria suficiente para abrir, guardar o exportar una clave secreta cifrada, que necesita 64 MiB. Python también puede lanzarla en cualquier otra operación. Si el sistema operativo mata antes el proceso, como hace Linux cuando un contenedor supera su límite, no hay excepción.

## Ejemplo de Manejo de Errores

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

# Cifrar algunos datos
package = cipher.encrypt(b"Datos sensibles", keypair.public_key)

# --- Manejo de errores de descifrado ---
try:
    plaintext = cipher.decrypt(package, keypair.secret_key)
except DecryptionError:
    # Falló el auth tag de AES-GCM: payload manipulado o clave incorrecta
    print("Falló el descifrado: el chequeo de integridad de datos falló")
except InvalidParameterError:
    # Tamaño de clave/paquete incorrecto para este nivel, o clave pública inválida
    print("Parámetro inválido: verificá la clave pública y los tamaños")
except AegisQError:
    # Catch-all para cualquier otro error de AegisQ
    print("Ocurrió un error criptográfico inesperado")
```

:::note[Implicit Rejection]
El `decapsulate()` de ML-KEM **nunca lanza una excepción** por *contenido* inválido de la capsule. En su lugar, devuelve silenciosamente una clave pseudoaleatoria (FIPS 203, Algorithm 17). Cuando se usa `AegisCipher`, esta clave pseudoaleatoria hace fallar al descifrado de AES-GCM, lo que se manifiesta como `DecryptionError`. Este diseño previene ataques de Chosen Ciphertext Attack (CCA) al no revelar si una capsule era válida o inválida.
:::

## Importar Excepciones

Todas las excepciones están disponibles desde el paquete top-level:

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

---
title: Firmas
description: Firme datos con ML-DSA (FIPS 204) y sepa quién envió un paquete cifrado.
sidebar:
  badge:
    text: v1.12.0
    variant: tip
---

Cualquiera con su clave pública puede cifrarle un mensaje. Una firma le dice **quién** lo hizo. Desde la 1.12, AegisQ firma con **ML-DSA** (FIPS 204), la firma poscuántica del NIST.

Las claves de firma y las de cifrado son distintas. Para recibir datos cifrados necesita un [`KeyPair`](/es/api-reference/keypair/). Para firmar, una `SigningKey`.

## Saber quién envió un paquete

`encrypt_signed` firma los datos y cifra la firma con ellos. `decrypt_verified` descifra y comprueba quién firmó.

```python
from aegisq import AegisCipher, SigningKey

cipher = AegisCipher()

# El receptor comparte recipient.public_key, y el emisor, sender.verifying_key.
recipient = cipher.generate_keypair()
sender = SigningKey.generate()

package = cipher.encrypt_signed(b"Pagar 10 a Ana", recipient.public_key, sender)

plaintext = cipher.decrypt_verified(
    package, recipient.secret_key, sender.verifying_key
)
assert plaintext == b"Pagar 10 a Ana"
```

Si lo firmó otra persona, `decrypt_verified` lanza `SignatureError` y no devuelve ningún dato.

- **Solo el receptor ve la firma.** Los demás no pueden saber quién envió el paquete.
- **Solo vale para ese receptor.** Si cifra el mismo contenido para otra persona, `decrypt_verified` lo rechaza.
- **Los dos tipos de paquete no se confunden.** `decrypt` lanza `DecryptionError` con un paquete firmado, y `decrypt_verified` también con uno sin firma. Las versiones hasta la 1.11 no abren paquetes firmados.

## Firmar datos sin cifrarlos

```python
from aegisq import SignatureError, SigningKey

key = SigningKey.generate()
document = "Contrato, versión 3".encode()

signature = key.sign(document, context=b"mi-app/contrato")

# La otra persona tiene el documento, la firma y su clave pública de firma.
try:
    key.verifying_key.verify(document, signature, context=b"mi-app/contrato")
    print("válida")
except SignatureError:
    print("no válida")
```

La firma va aparte: no contiene el documento. `verify` no devuelve nada. Lanza una excepción siempre que la firma no sea válida, así que no es posible olvidarse de mirar el resultado.

`context` dice para qué es la firma. Con uno distinto para cada uso, nadie puede tomar una firma de una parte de su aplicación y usarla en otra. Puede tener hasta 255 bytes y no es secreto. No deje que lo elijan otros. Los que empiezan por `aegisq-` los usa esta biblioteca.

## Firmar archivos y datos grandes

Desde la 1.13. `sign_stream` y `verify_stream` reciben los datos por trozos, así que no tienen que caber en memoria:

```python
from aegisq import SignatureError, SigningKey

def chunks(path):
    with open(path, "rb") as file:
        while chunk := file.read(65536):
            yield chunk

key = SigningKey.generate()
signature = key.sign_stream(chunks("video.mp4"), context=b"mi-app/video")

try:
    key.verifying_key.verify_stream(
        chunks("video.mp4"), signature, context=b"mi-app/video"
    )
    print("válida")
except SignatureError:
    print("no válida")
```

Es la misma firma que da `sign`: puede comprobarla con `verify` o con `verify_stream`, y da igual por dónde se cortaron los datos. La aceptan las versiones desde la 1.12.

:::caution[Espere a que termine]
`verify_stream` lee todos los trozos antes de poder responder. No use ninguno hasta que termine. Si después vuelve a leer el archivo, asegúrese de que nadie pueda cambiarlo entre tanto.
:::

## Guardar las claves

```python
from aegisq import (
    SigningKey,
    load_signing_key,
    load_verifying_key,
    save_signing_key,
    save_verifying_key,
)

key = SigningKey.generate()
save_signing_key(key, "sender.key", password=b"una clave larga al azar")
save_verifying_key(key.verifying_key, "sender.pem")

key = load_signing_key("sender.key", password=b"una clave larga al azar")
verifying_key = load_verifying_key("sender.pem")
```

La clave de firma se cifra con la contraseña igual que una [clave secreta ML-KEM](/es/api-reference/key-serialization/#save_secret_key), con los mismos permisos de archivo y los mismos 64 MiB de memoria. Nunca llega a Python como `bytes`. El crate de Rust lee y escribe los mismos archivos.

Cargar una clave del otro tipo lanza `KeySerializationError`.

## Niveles

| `SignatureLevel` | Categoría del NIST | Clave pública | Firma |
|------------------|--------------------|---------------|-------|
| `ML_DSA_44` | 2 | 1312 B | 2420 B |
| `ML_DSA_65` (por defecto) | 3 | 1952 B | 3309 B |
| `ML_DSA_87` | 5 | 2592 B | 4627 B |

El nivel de la firma no tiene que coincidir con el del cifrado. `SignatureLevel.all()` devuelve los tres.

## Referencia

### `SigningKey`

| Miembro | Descripción |
|---------|-------------|
| `SigningKey.generate(level=SignatureLevel.ML_DSA_65)` | Clave nueva |
| `sign(message, context=b"")` | La firma, como `bytes`. Firmar dos veces da firmas distintas, las dos válidas |
| `sign_stream(chunks, context=b"")` | Lo mismo para datos en trozos, un iterable de `bytes`. Desde la 1.13 |
| `verifying_key` | La parte pública, una `VerifyingKey` |
| `level` | Su `SignatureLevel` |
| `to_encrypted_pem(password)`, `SigningKey.from_encrypted_pem(pem, password)` | La clave guardada como texto, para almacenarla en otro sitio |

### `VerifyingKey`

| Miembro | Descripción |
|---------|-------------|
| `verify(message, signature, context=b"")` | Lanza `SignatureError` si la firma, el mensaje, el contexto o la clave no corresponden |
| `verify_stream(chunks, signature, context=b"")` | Lo mismo para datos en trozos. Desde la 1.13 |
| `to_pem()`, `VerifyingKey.from_pem(pem)` | La clave como texto |
| `to_bytes()`, `VerifyingKey.from_bytes(data)` | La clave pública de FIPS 204 |
| `fingerprint` | 16 dígitos hexadecimales que distinguen sus claves. No demuestra de quién es una clave |
| `level` | Su `SignatureLevel` |

### `AegisCipher`

| Método | Descripción |
|--------|-------------|
| `encrypt_signed(plaintext, recipient_public_key, signing_key)` | Paquete con la firma dentro. Ocupa lo mismo que uno de `encrypt`, más la firma |
| `decrypt_verified(encrypted_package, secret_key, verifying_key)` | Los datos originales, si el dueño de `verifying_key` los firmó para esta clave |

## Lo que una firma no hace

- **No dice de quién es la clave.** Obtenga la clave pública de firma por un canal de confianza, como en persona. Si un atacante le da la suya, sus firmas serán válidas.
- **No detecta mensajes repetidos.** Un paquete firmado antiguo sigue siendo válido. Ponga una fecha o un número en el mensaje, y compruébelo.
- **No va dentro de los streams cifrados.** `encrypt_stream` no tiene una versión firmada. Cifre primero, firme el archivo cifrado con `sign_stream` y envíe los dos. El [comando](/es/getting-started/command-line/#firmar-un-archivo) hace lo mismo desde la terminal.

AegisQ usa el ML-DSA de FIPS 204 con azar nuevo en cada firma. HashML-DSA, la variante que firma un hash, no está disponible, y `sign_stream` no la usa.

## Formato de un paquete firmado

Tiene las mismas partes que un [paquete de `encrypt`](/es/internals/hybrid-kem-dem/). El contenido cifrado es la firma seguida de los datos, y los datos asociados de AES-GCM son `aegisq-signed-package-v1`. La firma cubre `SHA3-256(clave pública del receptor)` seguido de los datos, con ese mismo texto como contexto.

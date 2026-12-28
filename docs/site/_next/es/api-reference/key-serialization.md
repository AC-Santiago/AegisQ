---
title: Serialización de Claves
description: Persistencia basada en archivos para claves ML-KEM — PEM, JSON y PEM cifrado con claves AES-256-GCM derivadas de contraseña.
sidebar:
  badge:
    text: v1.3.0
    variant: tip
---

El módulo `aegisq.keys` provee helpers de alto nivel para exportar/importar claves desde/hacia disco, variables de entorno y bytes en memoria, construidos sobre [`KeyPair`](/es/api-reference/keypair/).

El módulo es **v1.3.0** y vive en `aegisq/keys.py`. Cada función acepta tanto un string de ruta como un `pathlib.Path`.

## Referencia Rápida

| Función | Dirección | Formato | Cifrado |
|---|---|---|---|
| `save_public_key` | KeyPair → archivo | PEM (default) o JSON | Ninguno |
| `load_public_key` | archivo → bytes | Auto-detecta PEM/JSON | Ninguno |
| `save_secret_key` | KeyPair → archivo | PEM cifrado | AES-256-GCM (Argon2id) |
| `load_secret_key` | archivo → bytes | PEM cifrado | AES-256-GCM (Argon2id) |
| `change_secret_key_password` | archivo → archivo | PEM cifrado | AES-256-GCM (Argon2id) |
| `public_key_to_pem` | KeyPair → str | PEM | Ninguno |
| `public_key_to_json` | KeyPair → str | JSON | Ninguno |
| `secret_key_to_pem` | KeyPair → str | PEM cifrado | AES-256-GCM (Argon2id) |

:::caution[Los helpers cifran; las claves crudas siguen accesibles]
`save_secret_key` y `secret_key_to_pem` cifran las exportaciones; `load_secret_key` devuelve `bytes` en texto plano. Todos requieren `password: bytes`, pero `KeyPair.secret_key` sigue disponible sin contraseña.

Desde 1.9, la clave de cifrado sale de la contraseña con **Argon2id**, que hace que cada intento de adivinarla sea lento y gaste mucha memoria. **Una contraseña débil sigue siendo débil**: usa una larga y aleatoria, y guárdala de forma segura para recuperar la clave. Los ejemplos usan `secrets.token_bytes(32)`; la aplicación debe guardar ese secreto separado de la clave cifrada.

**Desde 1.10**, una contraseña vacía lanza `InvalidParameterError` al guardar una clave o cambiar su contraseña. Hasta 1.9 se aceptaba, y cualquiera que tenga el archivo puede abrir esa clave. Esas claves se siguen abriendo con `password=b""`: ponles una contraseña de verdad con [`change_secret_key_password`](#change_secret_key_password).
:::

## Persistencia de Clave Pública

### `save_public_key`

```python
def save_public_key(keypair: KeyPair, path: str | Path, *, fmt: str = "pem") -> None
```

Escribe la clave pública en `path` en formato **PEM** (default) o **JSON**.

| Parámetro | Tipo | Default | Descripción |
|-----------|------|---------|-------------|
| `keypair` | `KeyPair` | — | Keypair fuente. |
| `path` | `str \| Path` | — | Archivo destino. Se recomienda extensión `.pem` para PEM o `.json` para JSON. |
| `fmt` | `str` | `"pem"` | `"pem"` o `"json"`. |

**Lanza:** `ValueError` si `fmt` no es `"pem"` ni `"json"`; `OSError` si no se puede escribir el archivo.

```python
from aegisq import AegisCipher
from aegisq.keys import save_public_key

cipher = AegisCipher()
keypair = cipher.generate_keypair()

# PEM (recomendado para almacenamiento de largo plazo)
save_public_key(keypair, "recipient.pem")

# JSON (auto-descriptivo, útil para interoperabilidad)
save_public_key(keypair, "recipient.json", fmt="json")
```

### `load_public_key`

```python
def load_public_key(path: str | Path, *, level: SecurityLevel | None = None) -> bytes
```

Lee una clave pública desde disco y la retorna como `bytes` (lista para pasar a `AegisCipher.encrypt()`).

**La detección de formato** es automática — la función inspecciona la primera línea no vacía del archivo:

- `-----BEGIN ML-KEM PUBLIC KEY-----` → PEM (el llamador **debe** proveer `level=`)
- `{` → JSON (el nivel se lee del campo `"level"` y el argumento `level` se ignora)

| Parámetro | Tipo | Default | Descripción |
|-----------|------|---------|-------------|
| `path` | `str \| Path` | — | Archivo fuente. |
| `level` | `SecurityLevel \| None` | `None` | Obligatorio para PEM. Ignorado para JSON. |

**Retorna:** `bytes` — la clave pública.

**Lanza:**
- `ValueError` — formato de archivo no reconocible, o archivo PEM sin `level=`
- `KeySerializationError` — PEM/JSON malformado
- `InvalidParameterError` — el tamaño decodificado no coincide con el nivel, o un coeficiente de la clave pública está fuera de rango
- `OSError` — el archivo no se puede leer

```python
from aegisq import SecurityLevel
from aegisq.keys import load_public_key

# Archivo PEM — debés conocer el nivel
pk = load_public_key("recipient.pem", level=SecurityLevel.ML_KEM_768)

# Archivo JSON — el nivel se lee del archivo
pk = load_public_key("recipient.json")
```

## Persistencia de Clave Secreta (Cifrada)

### `save_secret_key`

```python
def save_secret_key(keypair: KeyPair, path: str | Path, *, password: bytes) -> None
```

Cifra la clave secreta con **AES-256-GCM** (clave derivada vía **Argon2id** desde tu `password`) y la escribe como **PEM cifrado**.

:::caution[Cambios en 1.9]
- **Las versiones hasta 1.8 no abren las claves guardadas con 1.9 o posteriores.** Lanzan `KeySerializationError: unsupported wrapped blob version`. Actualiza todos los programas que leen el archivo antes de guardar o convertir una clave.
- **1.9 abre las claves de todas las versiones anteriores.** Abrir una clave no cambia su archivo. Para convertirla, consulta [`change_secret_key_password`](#change_secret_key_password).
- **Abrir o guardar una clave tarda décimas de segundo y usa 64 MiB de memoria**: 0,17 s en el servidor donde lo medimos. En un servidor, abre la clave una vez al arrancar, no en cada petición: cada llamada simultánea necesita sus propios 64 MiB.
:::

El archivo luce así:

```text
-----BEGIN ENCRYPTED ML-KEM PRIVATE KEY-----
<Base64 STANDARD del blob cifrado>
-----END ENCRYPTED ML-KEM PRIVATE KEY-----
```

El blob contiene `magic || version || level_id || coste de Argon2id (6 B) || salt (16 B) || nonce (12 B) || ciphertext || tag (16 B)`. Todo lo anterior al nonce está autenticado: si alguien cambia el coste o el nivel, la clave no se abre. El bridge usa `getrandom::fill` para generar salt y nonce frescos y propaga los fallos del RNG; las exportaciones son aleatorias, no garantizadamente distintas.

**Lanza:** `InvalidParameterError` si `password` está vacía; `RngError` si el CSPRNG del SO no está disponible; `MemoryError` si no hay memoria suficiente; `OSError` ante un fallo del sistema de archivos, o si no se pueden corregir los permisos de un archivo que ya existe.

Si el archivo ya existe, se sustituye sin avisar.

**Desde 1.9.1**, el archivo nuevo se escribe al lado del anterior, se comprueba y ocupa su lugar en un solo paso. **Si algo falla, el archivo anterior queda como estaba.** Si el sistema mata el proceso o se va la luz, puede quedar en la carpeta un archivo temporal llamado `.aegisq-…`; está cifrado y puedes borrarlo. Si `path` es un enlace simbólico, se sustituye el archivo al que apunta. Los otros nombres del mismo archivo (enlaces duros) conservan la clave anterior y su contraseña, y un programa que ya tuviera abierto el archivo sigue viendo el anterior. En un archivo vacío se escribe directamente, porque no hay clave que perder.

:::caution[Cuándo se puede perder aún la clave anterior]
Hay archivos que no se pueden sustituir: la carpeta no deja crear archivos, el archivo está montado aparte, como en algunos contenedores, o, en Windows, otro programa lo tiene abierto. Entonces la clave se escribe encima de la anterior, como en todas las versiones hasta 1.9.0, y un corte de luz o un disco lleno en ese momento puede hacer perder las dos. Antes de sobrescribir una clave que aún necesites, guarda una copia.
:::

:::caution[Permisos del archivo]
**Desde 1.8**, en Linux y macOS solo el dueño puede leer y escribir el archivo (`0600`). Hasta 1.9.0, o cuando el archivo está vacío o no se puede sustituir, un programa que ya tuviera abierto el anterior puede leer también la clave nueva, que está cifrada. En unidades sin permisos, como FAT o exFAT, la forma en que está montada la unidad decide quién puede leer el archivo.

**Hasta 1.7**, los permisos dependen del `umask`, y otros usuarios del equipo suelen poder leer el archivo. Sigue cifrado con tu contraseña. Corrige los archivos que ya tengas y los que guardes con esas versiones:

```bash
chmod 600 private.key
```

En Windows, todas las versiones crean el archivo con los permisos de su carpeta. Desde 1.9.1, un archivo sustituido también los recibe, y pierde los que le hubieras puesto.
:::

```python
from aegisq.keys import save_secret_key

import secrets
password = secrets.token_bytes(32)  # Conservar de forma segura para recuperarla
save_secret_key(keypair, "private.key", password=password)
```

### `load_secret_key`

```python
def load_secret_key(path: str | Path, *, password: bytes) -> bytes
```

Lee un archivo PEM cifrado, verifica el auth tag y retorna la clave secreta como `bytes`.

**Lanza:**
- `DecryptionError` — contraseña incorrecta o archivo corrupto
- `KeySerializationError` — header PEM, Base64, o magic/version inválidos
- `InvalidParameterError` — la clave ya estaba dañada al guardarla (véase más abajo)
- `MemoryError` — no hay memoria suficiente para derivar la clave
- `OSError` — el archivo no se puede leer

```python
from aegisq.keys import load_secret_key

sk = load_secret_key("private.key", password=password)
plaintext = cipher.decrypt(encrypted_package, sk)
```

:::note[Contraseña incorrecta vs. archivo manipulado]
En un blob estructuralmente válido, una contraseña incorrecta o un ciphertext/tag autenticado manipulado produce `DecryptionError`. Un sobre o header malformado puede producir `KeySerializationError`; no todo archivo corrupto llega a la autenticación.
:::

:::caution[Claves secretas dañadas]
Desde 1.7, al cargar, descifrar y desencapsular se comprueba que la clave pública incluida en la secreta coincide con su hash guardado (FIPS 203 §7.3). Si no coincide, se lanza `InvalidParameterError`. Al cargar, la comprobación va después de verificar la contraseña, así que una contraseña incorrecta sigue lanzando `DecryptionError`.

La comprobación **solo detecta daños en la parte pública o en su hash**. No detecta daños en las otras partes, `s` y `z`: una clave con `s` dañada se carga sin error y falla después con `DecryptionError`, y `MlKem.decapsulate` devuelve un secreto incorrecto sin avisar. Para verificar una clave guardada, cárguela y descifre un mensaje de prueba.
:::

### `change_secret_key_password`

```python
def change_secret_key_password(path: str | Path, *, password: bytes, new_password: bytes) -> None
```

Cifra de nuevo una clave secreta guardada, con `new_password`. Disponible desde 1.9. La clave secreta es la misma, y descifrada nunca pasa a un objeto de Python.

El archivo nuevo se escribe al lado del anterior, se comprueba y ocupa su lugar en un solo paso. **Si algo falla, el archivo anterior queda como estaba.** Si el sistema mata el proceso o se va la luz, puede quedar en la carpeta un archivo temporal llamado `.aegisq-…`; está cifrado y puedes borrarlo. En Linux y macOS solo el dueño puede leer y escribir el resultado (`0600`). Si `path` es un enlace simbólico, se sustituye el archivo al que apunta.

Tarda unas tres veces lo que abrir una clave, porque abre la anterior, la cifra de nuevo y comprueba el resultado.

**Lanza:** los mismos errores que [`load_secret_key`](#load_secret_key); `InvalidParameterError` si `new_password` está vacía; `RngError` si el CSPRNG del SO no está disponible; `OSError` si no se puede sustituir el archivo.

```python
from aegisq.keys import change_secret_key_password

new_password = secrets.token_bytes(32)  # Conservar de forma segura para recuperarla
change_secret_key_password("private.key", password=password, new_password=new_password)
```

**Para convertir una clave guardada con 1.8 o antes**, usa la misma contraseña dos veces:

```python
change_secret_key_password("private.key", password=new_password, new_password=new_password)
```

:::caution[Si alguien pudo copiar una clave antigua]
Cambiar la contraseña no protege las copias que ya existen, como las de seguridad: se siguen abriendo con la contraseña anterior, y en las guardadas con 1.8 o antes se pueden probar contraseñas muy rápido. Si la contraseña no era larga y aleatoria, genera un par de claves nuevo, comparte su clave pública y deja de usar el anterior. Los datos ya cifrados para la clave antigua siguen en riesgo.
:::

## Funciones de Conveniencia Solo-String

Estas tres funciones producen o consumen `str` en lugar de archivos, lo cual es útil cuando las claves viven en variables de entorno, secret managers o columnas de bases de datos.

### `public_key_to_pem`

```python
def public_key_to_pem(keypair: KeyPair) -> str
```

Equivalente a `keypair.public_key_pem()`, expuesto aquí para comodidad de import.

### `public_key_to_json`

```python
def public_key_to_json(keypair: KeyPair) -> str
```

Equivalente a `keypair.public_key_json()`, expuesto aquí para comodidad de import.

### `secret_key_to_pem`

```python
def secret_key_to_pem(keypair: KeyPair, *, password: bytes) -> str
```

Equivalente a `keypair.export_secret_key_pem(password)`, expuesto aquí para comodidad de import.

## Ejemplo End-to-End

```python
from aegisq import AegisCipher, SecurityLevel
from aegisq.keys import (
    save_public_key, load_public_key,
    save_secret_key, load_secret_key,
)

# Lado del receptor: generar y persistir
cipher = AegisCipher()
keypair = cipher.generate_keypair()
save_public_key(keypair, "alice.pub.pem", fmt="pem")
import secrets
password = secrets.token_bytes(32)  # Guardar por separado en un gestor de secretos
save_secret_key(keypair, "alice.sec.pem", password=password)

# Más tarde (o en otro proceso): cargar de vuelta
cipher = AegisCipher(level=SecurityLevel.ML_KEM_768)
pub = load_public_key("alice.pub.pem", level=SecurityLevel.ML_KEM_768)
sec = load_secret_key("alice.sec.pem", password=password)

# Usar normalmente
package = cipher.encrypt(b"mensaje secreto", pub)
plaintext = cipher.decrypt(package, sec)
assert plaintext == b"mensaje secreto"
```

## Referencia de Formatos

### PEM de Clave Pública

```text
-----BEGIN ML-KEM PUBLIC KEY-----
<Base64 STANDARD de los bytes de public_key>
-----END ML-KEM PUBLIC KEY-----
```

### JSON de Clave Pública

```json
{
  "algorithm": "ML-KEM",
  "level": "ML_KEM_768",
  "public_key": "<Base64 URL-safe sin padding>"
}
```

### PEM Cifrado de Clave Secreta

```text
-----BEGIN ENCRYPTED ML-KEM PRIVATE KEY-----
<Base64 STANDARD de: magic || version || level_id || coste || salt || nonce || ciphertext || tag>
-----END ENCRYPTED ML-KEM PRIVATE KEY-----
```

El formato interno del blob es un detalle de implementación; trátelo como opaco. El descifrado público desde archivos usa `aegisq.keys.load_secret_key(path, password=...)`; el usuario no debe importar el bridge nativo directamente.

## Ver También

- [`KeyPair`](/es/api-reference/keypair/) — la clase subyacente con bytes crudos y métodos de serialización
- [`MlKem`](/es/api-reference/mlkem/) — API KEM de bajo nivel con `load_public_key_b64`
- [Excepciones](/es/api-reference/exceptions/#keyserializationerror) — `KeySerializationError`, `DecryptionError` lanzadas por estos helpers

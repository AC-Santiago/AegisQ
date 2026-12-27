---
title: Línea de Comandos
description: Cómo cifrar y descifrar archivos desde la terminal con el comando aegisq, sin escribir código.
---

`aegisq` es un comando para cifrar archivos desde la terminal, sin escribir código. Usa el mismo núcleo y los mismos formatos que el paquete de Python y el crate de Rust: ML-KEM y AES-256-GCM.

Funciona en Linux, macOS y Windows.

:::caution[Software en Beta]
No ha pasado una auditoría de seguridad independiente ni tiene certificación FIPS. Lea los [límites](#límites) antes de usarlo con datos importantes.
:::

## Instalar

Necesita Rust 1.87 o posterior. Si no lo tiene, instálelo desde [rustup.rs](https://rustup.rs/). Después:

```bash
cargo install aegisq-cli --locked
aegisq --version
```

El paquete se llama `aegisq-cli` y el comando, `aegisq`. No hace falta tener Python. Para actualizarlo, ejecute otra vez la primera línea.

## Cifrar su Primer Archivo

Ana quiere recibir archivos que solo ella pueda abrir. Necesita dos claves: una pública, que reparte, y una secreta, que guarda.

### 1. Ana crea sus claves

```bash
aegisq keygen -o ana
```

```text
Password for ana.key, shown only once:

    •••••-•••••-•••••-•••••-•••••-•••••

Without it the key is useless. Save it in a password manager.
ana.key and ana.pub: ML-KEM-768, fingerprint 190d2884ffa5668a
```

| Archivo | Qué es | Qué hacer con él |
|---|---|---|
| `ana.pub` | La clave pública | Entregarla a quien vaya a enviarle archivos |
| `ana.key` | La clave secreta, protegida con la contraseña | No compartirla. Guardar una copia |

:::danger[La contraseña se muestra una sola vez]
Guárdela en un gestor de contraseñas, con los guiones incluidos. Si pierde la contraseña o `ana.key`, nadie podrá recuperar los archivos cifrados para esa clave.
:::

### 2. Otra persona cifra un archivo para Ana

Solo necesita `ana.pub`:

```bash
aegisq encrypt -r ana.pub informe.pdf
```

```text
informe.pdf.aegisq: encrypted for 190d2884ffa5668a
```

El resultado es `informe.pdf.aegisq`. Se puede enviar por correo o subir a la nube. El archivo original sigue en su sitio, sin cifrar.

:::caution[Compruebe de quién es la clave]
Obtenga `ana.pub` por un medio de confianza. Si alguien la cambia por la suya, el archivo quedará cifrado para esa persona, y el comando no puede saberlo.
:::

### 3. Ana lo descifra

```bash
aegisq decrypt -k ana.key informe.pdf.aegisq
```

```text
Password for ana.key:
informe.pdf: decrypted and verified, 26 bytes
```

Al escribir la contraseña no se ve nada en la pantalla. Espere a que aparezca la pregunta antes de escribirla o pegarla: lo que llegue antes podría verse.

`informe.pdf` solo aparece cuando se ha comprobado el archivo completo. Si está dañado, incompleto o modificado, el comando da un error y no lo crea.

## Ver Qué Es un Archivo

`inspect` describe una clave o un archivo cifrado con el comando, sin necesitar la clave ni la contraseña:

```bash
aegisq inspect informe.pdf.aegisq
```

```text
informe.pdf.aegisq: encrypted stream for an ML-KEM-768 key, 26 bytes of data, complete. Not verified: that needs the key
```

Es una descripción, no una comprobación: alguien pudo modificar el archivo. Solo `decrypt` lo verifica. Si a un archivo le falta el final, `inspect` dice `INCOMPLETE`.

## Opciones

| Opción | Se usa con | Qué hace |
|---|---|---|
| `-o` | `keygen`, `encrypt`, `decrypt` | Elige el nombre del resultado. En `keygen` es obligatoria y va sin extensión. En `decrypt` también es obligatoria si el archivo no termina en `.aegisq` |
| `-r` | `encrypt` | La clave pública de quien recibirá el archivo |
| `-k` | `decrypt` | La clave secreta que abre el archivo |
| `--level` | `keygen` | `512`, `768` o `1024`. Sin ella, `768`. Vea los [niveles de seguridad](/es/api-reference/security-levels/) |
| `--password-file` | `keygen`, `decrypt` | Lee la contraseña de un archivo |
| `--force` | `keygen`, `encrypt`, `decrypt` | Reemplaza archivos que ya existen |
| `--json` | Todos | Escribe el resultado como un objeto JSON |

Sin `--force`, el comando nunca reemplaza un archivo.

:::danger[Cuidado con `keygen --force`]
Reemplaza la clave secreta anterior. Lo que se cifró para ella ya no se podrá abrir.
:::

### Carpetas y varias personas

El comando cifra un archivo para una sola clave. Para una carpeta, haga antes un archivo con ella:

```bash
tar -czf fotos.tar.gz fotos/
aegisq encrypt -r ana.pub fotos.tar.gz
```

Para enviarlo a varias personas, cífrelo una vez por cada clave, con un nombre distinto en `-o`.

## Usarlo en Scripts

En un script no hay nadie que escriba la contraseña: indíquela con `--password-file`. Con `--json`, el resultado sale en una línea que otro programa puede leer:

```bash
aegisq decrypt -k ana.key --password-file clave.txt --json informe.pdf.aegisq
```

```json
{"type":"decrypted-file","bytes":26}
```

Proteja ese archivo para que solo pueda leerlo la cuenta que ejecuta el script. No hay una opción para escribir la contraseña en el propio comando, porque quedaría en el historial de la terminal.

Si usa una contraseña propia, que sea larga y aleatoria. El formato no frena a quien prueba muchas contraseñas, así que una fácil de recordar protege poco.

El código de salida indica qué pasó. Los errores se escriben en la salida de error, nunca mezclados con el resultado. `inspect` también termina con `0` si a un archivo le falta el final: mire `complete` en su JSON.

| Código | Significado |
|---|---|
| `0` | Terminó bien |
| `1` | Error del sistema o de un archivo, también si el resultado ya existe |
| `2` | El comando está mal escrito, o falta la contraseña |
| `3` | `decrypt` no pudo abrir el archivo: contraseña o clave incorrecta, datos modificados o incompletos, o no es un archivo de AegisQ |
| `4` | La clave no es válida o está dañada, o `inspect` no reconoce el archivo |

## Junto con Python

Las claves y los archivos `.aegisq` son los mismos que usa el [streaming](/es/api-reference/streaming/) de Python. Este código abre el archivo que cifró el comando:

```python
from getpass import getpass

from aegisq import AegisCipher, SecurityLevel
from aegisq.keys import load_secret_key

password = getpass("Contraseña de ana.key: ").encode()
secret_key = load_secret_key("ana.key", password=password)
cipher = AegisCipher(SecurityLevel.ML_KEM_768)

with open("informe.pdf.aegisq", "rb") as src, open("informe.partial", "wb") as out:
    for piece in cipher.decrypt_stream(secret_key, iter(lambda: src.read(65536), b"")):
        out.write(piece)
```

Use `informe.partial` solo si el código termina sin errores: hasta entonces no se ha comprobado que esté completo. A diferencia del comando, este código no limita quién puede leer ese archivo y, si falla, lo deja ahí: bórrelo.

Hay dos excepciones. El comando no lee las claves públicas guardadas en JSON, que solo abre Python. Tampoco los paquetes de `AegisCipher.encrypt`, que se abren desde Python o con el crate de Rust.

## Límites

- **No prueba quién envió un archivo.** Cualquiera que tenga su clave pública puede cifrar para usted.
- **No oculta el nombre ni el tamaño del archivo.** `inspect` muestra el tamaño exacto sin necesitar la clave.
- **La huella (*fingerprint*) no prueba de quién es una clave.** Sirve para distinguir las suyas.
- **Si interrumpe un descifrado,** por ejemplo con Ctrl-C, puede quedar un archivo `.aegisq-incomplete-…` con parte de los datos ya descifrados. Bórrelo.
- **Los permisos dependen del sistema.** En Linux y macOS, solo su cuenta puede leer la clave secreta y los archivos descifrados. En Windows tienen los permisos de la carpeta. En unidades como FAT o exFAT depende de cómo estén montadas.
- **No borra el archivo original,** ni garantiza que los secretos desaparezcan por completo de la memoria.

El [modelo de seguridad](/es/internals/security-model/) explica qué protege AegisQ y qué queda en manos de quien lo usa.

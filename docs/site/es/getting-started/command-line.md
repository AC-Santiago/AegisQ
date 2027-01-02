---
title: Línea de Comandos
description: Cómo cifrar, descifrar y firmar archivos desde la terminal con el comando aegisq, sin escribir código.
---

`aegisq` es un comando para cifrar archivos desde la terminal, sin escribir código. Usa el mismo núcleo y los mismos formatos que el paquete de Python y el crate de Rust: ML-KEM y AES-256-GCM para cifrar, y ML-DSA para firmar.

Funciona en Linux, macOS y Windows.

:::caution[Software en Beta]
No ha pasado una auditoría de seguridad independiente ni tiene certificación FIPS. Lea los [límites](#límites) antes de usarlo con datos importantes.
:::

## Instalar

No hace falta tener Python, ni Rust si lo descarga.

### Descargarlo

Busque el archivo de su sistema en las [versiones de GitHub](https://github.com/AC-Santiago/AegisQ/releases?q=aegisq-cli), descomprímalo y ponga `aegisq` en una carpeta de su `PATH`:

| Sistema | El nombre termina en |
|---|---|
| Linux | `x86_64-unknown-linux-musl.tar.gz`, o `aarch64-…` para ARM |
| macOS | `aarch64-apple-darwin.tar.gz`, o `x86_64-…` para Intel |
| Windows | `x86_64-pc-windows-msvc.zip` |

macOS y Windows pueden mostrar un aviso, porque los archivos no llevan firma de Apple ni de Microsoft. Antes de permitirlos, compruebe con la [CLI de GitHub](https://cli.github.com/) que salen de este proyecto:

```bash
gh attestation verify EL-ARCHIVO -R AC-Santiago/AegisQ
```

### Compilarlo con Rust

Con Rust 1.87 o posterior, desde [rustup.rs](https://rustup.rs/):

```bash
cargo install aegisq-cli --locked
aegisq --version
```

El paquete se llama `aegisq-cli` y el comando, `aegisq`. Para actualizarlo, ejecute otra vez la primera línea.

## Cifrar su Primer Archivo

Ana quiere recibir archivos que solo ella pueda abrir. Necesita dos claves: una pública, que reparte, y una secreta, que guarda.

### 1. Ana crea sus claves

```bash
aegisq keygen -o ana
```

```text
New password for ana.key, shown only once:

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

## Firmar un Archivo

Cualquiera que tenga `ana.pub` puede cifrar para Ana. Una firma le dice quién lo hizo. Necesita la versión 0.4 del comando.

### 1. Beto crea sus claves de firma

```bash
aegisq keygen --sign -o beto
```

Muestra una contraseña una sola vez, como al crear las de cifrar, y escribe dos archivos:

| Archivo | Qué es | Qué hacer con él |
|---|---|---|
| `beto.sign.pub` | La clave pública de firma | Entregarla a quien vaya a comprobar sus firmas |
| `beto.sign.key` | La clave de firma, protegida con la contraseña | No compartirla. Quien la use firma como si fuera Beto |

Son distintas de las de cifrar: unas no sirven en lugar de las otras.

### 2. Beto cifra el archivo y lo firma

```bash
aegisq encrypt -r ana.pub informe.pdf
aegisq sign -k beto.sign.key informe.pdf.aegisq
```

```text
Password for beto.sign.key:
informe.pdf.aegisq.sig: signed by 6031c431ba875586
```

Envía los dos archivos. La firma, `informe.pdf.aegisq.sig`, va aparte y no cambia el otro.

### 3. Ana comprueba la firma antes de abrirlo

```bash
aegisq verify -s beto.sign.pub informe.pdf.aegisq
```

```text
informe.pdf.aegisq: valid signature by 6031c431ba875586
```

Busca la firma al lado del archivo. Si está en otro sitio, indíquelo con `--signature`. Si el archivo se modificó o lo firmó otra persona, dice `NOT VALID` y termina con el código `3`.

:::caution[Compruebe de quién es la clave]
Obtenga `beto.sign.pub` por un medio de confianza. Si alguien la cambia por la suya, sus firmas serán válidas.
:::

También puede firmar un archivo sin cifrarlo, por ejemplo una descarga pública. Si lo cifra, firme el `.aegisq` y no el original: una firma del original a la vista permite a otros comprobar si han adivinado su contenido.

- **La firma no lleva la fecha ni el nombre del archivo.** Uno antiguo sigue siendo válido aunque se lo envíen otra vez o con otro nombre.
- **El archivo puede tener cualquier tamaño.** Desde la 0.5 se lee por partes. La 0.4 necesita tanta memoria como ocupa el archivo. Las firmas son las mismas.

## Ver Qué Es un Archivo

`inspect` describe una clave o un archivo cifrado con el comando, sin necesitar la clave ni la contraseña:

```bash
aegisq inspect informe.pdf.aegisq
```

```text
informe.pdf.aegisq: encrypted stream for an ML-KEM-768 key, 26 bytes of data,
complete. Not verified: that needs the key
```

Es una descripción, no una comprobación: alguien pudo modificar el archivo. Solo `decrypt` lo verifica. Si al archivo le falta el final, `inspect` dice `INCOMPLETE`, o no lo reconoce cuando queda muy poco.

## Cambiar la Contraseña

`passwd` protege la misma clave secreta, de cifrar o de firmar, con otra contraseña. La clave pública no cambia, y Ana puede seguir abriendo lo que se cifró para ella:

```bash
aegisq passwd -k ana.key
```

```text
Password for ana.key:
New password for ana.key, shown only once:

    •••••-•••••-•••••-•••••-•••••-•••••

Without it the key is useless. Save it in a password manager.
ana.key: password changed, fingerprint 190d2884ffa5668a. Older copies keep the old password
```

Crea la contraseña nueva, igual que `keygen`. Para usar una propia, añada `--new-password-file`. Si algo falla, `ana.key` queda como estaba.

:::caution[Las copias conservan la contraseña anterior]
Quien tenga una copia del archivo y la contraseña anterior podrá seguir abriéndolo. Si eso pudo ocurrir, cree claves nuevas.
:::

### Claves Guardadas con Versiones Anteriores

El comando 0.2 y AegisQ 1.9 guardan las claves secretas en un formato que hace lento cada intento de adivinar la contraseña. Siguen abriendo las antiguas, e `inspect` indica cuáles son. `passwd` las actualiza. Importa sobre todo si eligió usted la contraseña: las que crea `keygen` no se pueden adivinar.

Al revés no funciona: **el comando 0.1 y AegisQ 1.8 o anterior no abren las claves guardadas en el formato nuevo.** Actualícelos antes.

## Enseñar AegisQ a su Agente

Si programa con un agente, como Claude Code o Codex, instale la skill de AegisQ. Es un texto que enseña al agente a usar AegisQ desde Python, Rust o la terminal, y a no dejar sus claves ni sus contraseñas en la conversación. Necesita la versión 0.3 del comando.

Ejecute esto en la carpeta raíz de su proyecto:

```bash
aegisq skills add
```

```text
  1  claude-code
  2  codex
  3  cursor
  4  github-copilot
  5  gemini-cli
  6  opencode
  7  pi
  8  antigravity
Which agents? Write one or more numbers: 1
For you, in all your projects (u), or only in this folder (p)? p
.claude/skills/aegisq/SKILL.md: installed for claude-code. Start a new session to use it
```

Primero se eligen los agentes, por su número. Después, `u` la instala para usted, en todos sus proyectos, y `p`, solo en esa carpeta. En un script, dé las respuestas como opciones:

```bash
aegisq skills add --agent claude-code --agent codex --user
```

La mayoría de los agentes lee la misma carpeta, `.agents/skills`, así que instalarla para uno vale para los demás. El comando dice para cuáles. Pi y Gemini CLI solo leen las skills de un proyecto si usted confía en ese proyecto.

`aegisq skills list` muestra dónde está la skill, y `aegisq skills remove` la quita. Después de actualizar el comando, ejecute `aegisq skills add --force` para cambiar el texto por el nuevo. Sin `--force`, una skill que no es la de su versión se queda como está, por si usted la cambió.

:::caution[Es una guía, no una garantía]
El agente se puede equivocar. Revise su código, y cree las claves usted, en su propia terminal: si el agente ejecuta `keygen`, la contraseña queda en la conversación.
:::

## Opciones

| Opción | Qué hace |
|---|---|
| `-o` | Nombre del resultado. En `keygen` es obligatoria y va sin extensión. En `decrypt` también, si el archivo no termina en `.aegisq` |
| `-r` | En `encrypt`, la clave pública de quien recibirá el archivo. Se puede repetir |
| `-k` | En `decrypt`, `sign` y `passwd`, la clave secreta |
| `-s` | En `verify`, la clave pública de quien firmó |
| `--signature` | En `verify`, la firma. Sin ella, la que está al lado del archivo y termina en `.sig` |
| `--sign` | En `keygen`, crea claves de firma |
| `--level` | En `keygen`, `512`, `768` o `1024`. Sin ella, `768`. Vea los [niveles de seguridad](/es/api-reference/security-levels/). Con `--sign`, `44`, `65` u `87`, y sin ella, `65` |
| `--password-file` | En `keygen`, `decrypt`, `sign` y `passwd`, lee la contraseña de un archivo |
| `--new-password-file` | En `passwd`, lee la contraseña nueva de un archivo |
| `--agent` | En `skills`, el agente. Se puede repetir |
| `--user`, `--project` | En `skills`, para todos sus proyectos o solo para la carpeta actual |
| `--force` | Reemplaza archivos que ya existen. En `skills remove`, borra una skill modificada |
| `--json` | Escribe el resultado como un objeto JSON. `skills` no la tiene |

Sin `--force`, el comando nunca reemplaza un archivo, salvo `passwd`, que cambia la clave que usted le indique.

:::danger[Cuidado con `keygen --force`]
Reemplaza la clave secreta anterior. Lo que se cifró para ella ya no se podrá abrir.
:::

### Carpetas y varias personas

El comando cifra archivos, no carpetas. Para una carpeta, haga antes un archivo con ella:

```bash
tar -czf fotos.tar.gz fotos/
aegisq encrypt -r ana.pub fotos.tar.gz
```

Para enviarlo a varias personas, repita `-r`:

```bash
aegisq encrypt -r ana.pub -r luis.pub informe.pdf
```

```text
ana-informe.pdf.aegisq: encrypted for 190d2884ffa5668a
luis-informe.pdf.aegisq: encrypted for 171ac1ffa2661c17
```

Hace un archivo para cada clave, con el nombre de la clave delante. Cada persona abre solo el suyo, y en él no se ve quién recibió los demás. Necesita la versión 0.4 del comando. Con las anteriores, cífrelo una vez por cada clave, con un nombre distinto en `-o`.

## Usarlo en Scripts

En un script no hay nadie que escriba la contraseña: indíquela con `--password-file`. Con `--json`, el resultado sale en una línea que otro programa puede leer:

```bash
aegisq decrypt -k ana.key --password-file clave.txt --json informe.pdf.aegisq
```

```json
{"type":"decrypted-file","bytes":26}
```

Proteja ese archivo para que solo pueda leerlo la cuenta que ejecuta el script. No hay una opción para escribir la contraseña en el propio comando, porque quedaría en el historial de la terminal.

Si usa una contraseña propia, que sea larga y aleatoria. El formato frena a quien prueba muchas contraseñas, pero una fácil de adivinar sigue protegiendo poco. Por eso abrir o guardar una clave secreta usa 64 MiB de memoria y tarda una fracción de segundo.

El código de salida indica qué pasó. Los errores se escriben en la salida de error, nunca mezclados con el resultado. `inspect` puede terminar con `0` aunque al archivo le falte el final: mire `complete` en su JSON.

| Código | Significado |
|---|---|
| `0` | Terminó bien |
| `1` | Error del sistema o de un archivo, también si el resultado ya existe |
| `2` | El comando está mal escrito, o falta la contraseña |
| `3` | La contraseña es incorrecta, o `decrypt` no pudo abrir el archivo: es para otra clave, está modificado o incompleto, o no es de AegisQ. En `verify`, la firma no es válida |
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
    chunks = iter(lambda: src.read(65536), b"")
    for piece in cipher.decrypt_stream(secret_key, chunks):
        out.write(piece)
```

Use `informe.partial` solo si el código termina sin errores: hasta entonces no se ha comprobado que esté completo. A diferencia del comando, este código no limita quién puede leer ese archivo y, si falla, lo deja ahí: bórrelo.

Las [firmas](/es/api-reference/signatures/) también son las mismas, con el contexto `aegisq-file-v1`. Así se comprueba en Python una que hizo el comando:

```python
from pathlib import Path

from aegisq import load_verifying_key

load_verifying_key("beto.sign.pub").verify(
    Path("informe.pdf.aegisq").read_bytes(),
    Path("informe.pdf.aegisq.sig").read_bytes(),
    context=b"aegisq-file-v1",
)
```

Si no es válida, lanza `SignatureError`.

Hay dos excepciones. El comando no lee las claves públicas guardadas en JSON, que solo abre Python. Tampoco los paquetes de `AegisCipher.encrypt`, que se abren desde Python o con el crate de Rust.

## Versiones

El comando tiene su propio número de versión, distinto del que llevan el paquete de Python y el crate de Rust. `aegisq --version` muestra la suya.

| Versión | Fecha | AegisQ que lleva | Qué cambió |
|---|---|---|---|
| 0.5.0 | 2 de enero de 2027 | 1.13.0 | `sign` y `verify` admiten archivos que no caben en memoria |
| 0.4.0 | 2 de enero de 2027 | 1.12.0 | [`sign` y `verify`](#firmar-un-archivo), para saber quién envió un archivo, y [`encrypt` para varias personas](#carpetas-y-varias-personas) |
| 0.3.0 | 1 de enero de 2027 | 1.10.0 | [`skills`](#enseñar-aegisq-a-su-agente), para enseñar AegisQ a un agente de programación |
| 0.2.0 | 27 de diciembre de 2026 | 1.9.0 | `passwd`, claves secretas que frenan a quien prueba contraseñas y descargas que no necesitan Rust |
| 0.1.0 | 27 de diciembre de 2026 | 1.8.0 | Primera versión: `keygen`, `encrypt`, `decrypt` e `inspect` |

Todas leen y escriben los mismos archivos `.aegisq`. Las claves secretas tienen una excepción: la 0.1 [no abre](#claves-guardadas-con-versiones-anteriores) las que guardan la 0.2 y las siguientes.

Para instalar una versión concreta, indíquela: `cargo install aegisq-cli --version 0.2.0 --locked`. Las descargas de cada una están en las [versiones de GitHub](https://github.com/AC-Santiago/AegisQ/releases?q=aegisq-cli), desde la 0.2.0.

## Límites

- **Sin una [firma](#firmar-un-archivo), no prueba quién envió un archivo.** Cualquiera que tenga su clave pública puede cifrar para usted.
- **No oculta el nombre ni el tamaño del archivo.** `inspect` muestra el tamaño exacto sin necesitar la clave.
- **La huella (*fingerprint*) no prueba de quién es una clave.** Sirve para distinguir las suyas.
- **Si interrumpe un descifrado,** por ejemplo con Ctrl-C, puede quedar un archivo `.aegisq-incomplete-…` con parte de los datos ya descifrados. Bórrelo. Con `passwd` también puede quedar uno, pero cifrado.
- **Los permisos dependen del sistema.** En Linux y macOS, solo su cuenta puede leer la clave secreta y los archivos descifrados. En Windows tienen los permisos de la carpeta. En unidades como FAT o exFAT depende de cómo estén montadas.
- **No borra el archivo original,** ni garantiza que los secretos desaparezcan por completo de la memoria.

El [modelo de seguridad](/es/internals/security-model/) explica qué protege AegisQ y qué queda en manos de quien lo usa.

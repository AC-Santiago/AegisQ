---
title: Arquitectura
description: La arquitectura de tres capas de AegisQ — núcleo en Rust, bridge FFI y API Python.
---

AegisQ tiene un solo núcleo criptográfico, escrito en Rust. Las aplicaciones de Python llegan a él a través de un puente (*bridge*). Las de Rust lo usan directamente. Esta página explica qué hace cada pieza, qué le ocurre a un mensaje y dónde está el código.

AegisQ está en Beta. No tiene auditoría de seguridad independiente ni certificación.

## El Modelo de Tres Capas

Una aplicación de Python pasa por tres capas: el paquete de Python, el puente y el núcleo. Cada capa solo llama a la siguiente. A una aplicación de Rust le basta con el núcleo.

- **El paquete de Python**, `aegisq`: las clases y funciones que importan las aplicaciones de Python. Publicado en [PyPI](https://pypi.org/project/aegisq-pqc/) como `aegisq-pqc`.
- **El puente**, `aegisq-pyo3`: un módulo nativo que conecta Python y Rust. Solo lo usa el paquete de Python, y se distribuye dentro de él.
- **El núcleo**, `aegisq`: toda la criptografía. Lo usan las aplicaciones de Rust, el puente y los ejemplos de la web. Publicado en [crates.io](https://crates.io/crates/aegisq) como crate de Rust.
- **Los ejemplos de la web:** el mismo núcleo, compilado a WebAssembly, para quien lee esta documentación.

El núcleo tiene dos entradas:

- **La API pública**, en la raíz del crate: `PublicKey`, `SecretKey`, `StreamEncryptor`, `StreamDecryptor`, `StreamInspector`, que describe un stream sin necesitar la clave, desde la 1.12, `SigningKey` y `VerifyingKey`, y, desde la 1.13, `StreamSigner` y `StreamVerifier`, que firman y comprueban datos por partes. Es la que corresponde a las aplicaciones de Rust y está documentada en [docs.rs](https://docs.rs/aegisq).
- **La opción `hazmat`**, que da acceso a partes internas. Está desactivada por defecto, es fácil usarla mal y no promete compatibilidad. La usan el puente, los vectores de prueba, las mediciones de rendimiento y los ejemplos de la web. Las aplicaciones no deberían usarla.

:::caution[Los ejemplos de la web son para aprender]
No use la versión de WebAssembly con claves reales. Desde la 1.11, el código compilado de ML-KEM ya no elige valores según datos secretos, pero no hemos comprobado qué hace cada navegador con él.
:::

## El Recorrido de un Mensaje

Las aplicaciones de Python y las de Rust ejecutan las mismas funciones del núcleo y usan el mismo formato. Un paquete cifrado desde una se puede descifrar desde la otra.

### Al Cifrar

1. **La aplicación** aporta el mensaje y la clave pública de quien lo recibirá. Debe obtener esa clave de una fuente de confianza, porque AegisQ no puede saber de quién es.
2. **El paquete de Python y el puente** pasan los datos al núcleo. Mientras tanto, otros hilos de Python pueden avanzar. En una aplicación de Rust este paso no existe.
3. **El núcleo comprueba la clave pública:** su tamaño y que todos sus valores estén dentro del rango.
4. **ML-KEM** crea un secreto nuevo de 32 bytes y una cápsula que se abre con la clave secreta de quien recibe.
5. **AES-256-GCM** cifra el mensaje con ese secreto y un nonce aleatorio nuevo. También produce una etiqueta (*tag*), que sirve después para detectar cambios.
6. **El núcleo** une la cápsula, el nonce, la etiqueta y el mensaje cifrado en un solo paquete. La aplicación recibe el paquete, no el secreto de 32 bytes.

[Hybrid KEM-DEM](/es/internals/hybrid-kem-dem/) describe el paquete byte a byte.

### Al Descifrar

El núcleo hace estas comprobaciones, en este orden:

1. **Longitud** (`hybrid.rs`). El paquete debe ser lo bastante largo para contener la cápsula, el nonce y la etiqueta. Si no: `InvalidParameterError`.
2. **Clave secreta** (`kem.rs`). Debe tener el tamaño correcto, y la clave pública que lleva dentro debe coincidir con su hash guardado. Si no: `InvalidParameterError`.
3. **Cápsula** (`mlkem/decaps.rs`). ML-KEM la abre para recuperar el secreto de 32 bytes. Si la cápsula fue alterada, el resultado es otro secreto, y este paso no da error.
4. **Etiqueta** (`hybrid.rs`). AES-256-GCM la verifica con ese secreto. Si no coincide: `DecryptionError`.

Son los nombres de Python. En Rust, los errores son `InvalidParameter` y `DecryptionFailed`.

El paso 3 calla a propósito: un error ahí ayudaría a un atacante que envíe cápsulas alteradas. El cambio se detecta en el paso 4, y la aplicación no recibe ninguna parte del mensaje.

Una etiqueta correcta no demuestra quién envió el mensaje, porque cualquiera que tenga la clave pública puede cifrar. El [modelo de seguridad](/es/internals/security-model/) explica este límite y los demás.

### Archivos Grandes

El streaming crea una sola cápsula y un solo secreto para todo el archivo, y lo cifra por partes. Cada parte tiene su propia etiqueta. También la tiene la marca de final, que permite saber si el archivo está cortado.

El núcleo verifica todas las etiquetas. De separar las partes según llegan se encargan `decrypt_stream` en Python y `StreamDecryptor` en Rust. En ambos casos, no use los datos descifrados hasta que se haya verificado el final. [Cifrado en streaming](/es/api-reference/streaming/) explica el formato y cómo hacerlo.

## Responsabilidades por Capa

### Capa 1: Núcleo en Rust (`crates/aegisq-core/`)

**Se encarga** de toda la criptografía: ML-KEM, ML-DSA, AES-256-GCM, el streaming y el cifrado de las claves secretas que se guardan. También comprueba las claves, y genera los nonces y las sales (*salts*) con la aleatoriedad segura del sistema.

**No conoce** Python, no lee ni escribe archivos y no imprime nada. Es `no_std`: necesita memoria dinámica, pero no un sistema operativo si se le proporciona una fuente de aleatoriedad.

**Lo que su API pública no permite:** elegir un nonce o una sal, ver el secreto de 32 bytes ni exportar una clave secreta sin cifrarla. Esos errores pueden exponer datos sin que ningún aviso lo indique. `hazmat` sí da acceso a secretos, y a funciones con aleatoriedad fija que solo tienen sentido en pruebas.

### Capa 2: Bridge FFI (`crates/aegisq-pyo3/`)

**Se encarga** de traducir: convierte los tipos, transforma los errores de Rust en excepciones de Python y libera el GIL (el bloqueo global de Python) durante las operaciones criptográficas. También lee y escribe claves públicas en JSON, un formato que la API de Rust no tiene.

**No implementa** criptografía. Llama al núcleo mediante `hazmat`, porque Python ofrece operaciones que la API pública de Rust deja fuera, como `MlKem`.

**Su límite:** lo que devuelve a Python son copias en `bytes`. Python no puede borrarlas, tampoco las de las claves secretas.

### Capa 3: API Python (`aegisq/`)

**Se encarga** de que la biblioteca sea cómoda desde Python: `AegisCipher`, `EphemeralSession`, `MlKem`, los archivos de claves con `aegisq.keys`, los métodos `async` y la información de tipos para los editores.

**No calcula** nada criptográfico. Sí separa los streams en partes, pero es el núcleo quien autentica cada una.

**Lo que deja en sus manos:** `MlKem` devuelve el secreto de 32 bytes, así que protegerlo corresponde a la aplicación. Importe desde `aegisq`, no desde `aegisq._aegisq_core`: ese módulo interno contiene también las funciones de prueba con aleatoriedad fija.

<div id="reglas-de-boundary-entre-capas-no-negociables"></div>

### Reglas entre Capas

| Regla | Motivo |
|-------|--------|
| El núcleo no depende de Python | Se puede usar desde Rust y compilar para otras plataformas |
| La criptografía está solo en el núcleo | Hay una única implementación que revisar, probar y corregir |
| El núcleo genera los nonces y las sales | Repetir un nonce con la misma clave rompe AES-GCM |
| El núcleo no imprime ni registra nada | Un secreto no debe acabar en un registro por accidente |

Las dependencias ayudan a cumplir las dos primeras: el núcleo no incluye PyO3, y el puente no tiene más biblioteca criptográfica que el núcleo. Las demás dependen de la revisión del código.

## ¿Por qué Tres Capas?

- **Una sola implementación.** Una corrección en el núcleo llega a Python y a Rust.
- **Pruebas por separado.** El núcleo se prueba sin Python, y las pruebas de Python recorren las tres capas juntas.
- **Más plataformas.** Los ejemplos de la web usan el núcleo sin cambios, con un pequeño adaptador de WebAssembly en lugar del puente de Python.

También tiene un coste: pasar datos entre Rust y Python crea copias. Y separar las capas facilita la revisión del código, pero no lo hace seguro por sí solo.

<div id="estructura-canónica-de-archivos"></div>

## Dónde Está Cada Cosa en el Repositorio

- `crates/aegisq-core/src/`: el núcleo. `sdk.rs` es la API pública, `mlkem/` es el algoritmo de FIPS 203, `mldsa/` es el de FIPS 204, y `hybrid.rs`, `stream.rs` y `key_wrap.rs` son los tres formatos cifrados.
- `crates/aegisq-core/tests/` y `benches/`: pruebas que usan el crate desde fuera y mediciones de rendimiento. Las demás pruebas de Rust están junto al código que comprueban.
- `crates/aegisq-pyo3/src/`: el puente.
- `crates/aegisq-cli/`: `aegisq`, un comando para cifrar archivos desde la terminal. Es una aplicación de Rust que solo usa la API pública, con versión propia.
- `aegisq/`: el paquete de Python.
- `tests/python/`: las pruebas de Python y los vectores del NIST.
- `docs/site/`: el texto de esta documentación, en inglés y español. La web que lo publica es un proyecto aparte.
- `docs/`: decisiones de diseño y la guía para publicar el crate.
- `.github/`: las comprobaciones automáticas y el proceso de publicación.

## Cómo se Prueba y se Publica

**En cada pull request,** las comprobaciones automáticas ejecutan las pruebas de Rust en Linux y macOS, las de Python en Linux, macOS y Windows, y las del núcleo en la versión de Rust más antigua admitida. Las de Python se ejecutan también en un procesador x86-64 emulado sin AVX2. También buscan vulnerabilidades conocidas en las dependencias. Las del comando también se ejecutan en los tres sistemas. Antes de publicar una versión, cada paquete se instala en su sistema y pasa una prueba corta. Otra comprobación busca decisiones (*branches*) y direcciones de memoria que dependan de secretos en el núcleo compilado para x86-64. En WebAssembly, busca elecciones entre dos valores en la aritmética de ML-KEM. Es limitada: no demuestra tiempo constante. Otra más busca secretos que hayan quedado en la pila después de cada operación.

Las pruebas incluyen vectores públicos del NIST para la generación de claves, la encapsulación, la desencapsulación y la comprobación de claves. Aportan evidencia, no una certificación: [Cumplimiento FIPS 203](/es/reference/fips203-compliance/) explica su alcance.

**Para publicar una versión,** primero se sube una candidata a TestPyPI. La versión final solo llega a PyPI si su código fuente coincide con el de esa candidata, salvo el número de versión. El crate de Rust se publica después, a mano y desde el mismo commit.

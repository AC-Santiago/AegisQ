# ADR 0003 · Claves con contraseña y Argon2

- **Estado:** aceptado por Santiago el 27 dic 2026, con las cinco decisiones del final. Publicar sigue necesitando otro permiso.
- **Fecha:** 2026-12-27. Base: `c22f941` (1.9.0-rc1).

## Contexto

La clave secreta se guarda cifrada con AES-256-GCM. La clave de ese cifrado sale de la contraseña con HKDF-SHA3-256, que es rápido. Quien robe el archivo puede probar contraseñas sin límite, y con una contraseña corta acierta.

Este documento distingue tres cosas: lo **medido** con un prototipo desechable, lo **leído** en fuentes, con enlace, y lo que es **opinión**.

## Decisiones

| Tema | Recomendación | Alternativa | Coste de la recomendación |
|---|---|---|---|
| Función | Argon2id, versión 0x13 | scrypt o PBKDF2 | Una dependencia nueva en el core. No es una función aprobada por NIST |
| Formato | El propio, versión 2 | PKCS#8 con PBES2 | Solo lo abre AegisQ, como hasta ahora |
| Dependencia | `argon2` 0.6.0, de RustCrypto | `rust-argon2`, o escribirlo | Tres paquetes más |
| Parámetros | 64 MiB, 3 pasadas, 1 carril | 19 MiB y 2 pasadas, el mínimo de OWASP | 0,17 s y 66 MiB cada vez que se abre o guarda una clave |
| Al guardar | 1.9 escribe siempre v2 | Leer v2 en 1.9 y escribirla en 1.10 | Las versiones ≤ 1.8 no abren las claves nuevas |
| Al leer | v1 y v2, siempre | Retirar v1 más adelante | Mantener dos caminos |
| Etiqueta PEM | La misma | Una nueva | Ninguno |

### 1. Función y formato

- **Leído.** OWASP pide [Argon2id como primera opción](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html), scrypt si no está disponible y PBKDF2 solo si se exige FIPS-140. AegisQ no afirma cumplir FIPS-140.
- **Leído.** PBES2 ([RFC 8018](https://www.rfc-editor.org/rfc/rfc8018)) permitiría que OpenSSL abriera la clave. No encontré un identificador publicado para usar Argon2 en PBES2, y el crate `pkcs5` 0.8.1 solo ofrece PBKDF2 y scrypt.
- **Medido.** OpenSSL 3.5.5 no admite AES-GCM en PKCS#8: `AEAD ciphers not supported`. Habría que usar AES-CBC, que no detecta cambios en el archivo.
- **Opinión.** Abrir claves en OpenSSL es otra necesidad. Si se pide, conviene un formato de exportación aparte, según [RFC 9935](https://www.rfc-editor.org/rfc/rfc9935.html). Ese RFC recomienda guardar la semilla de 64 bytes, que AegisQ no conserva.

### 2. Dependencia

`argon2 = { version = "0.6.0", default-features = false, features = ["alloc", "zeroize"] }`

- **Leído.** Publicado el 27 ago 2026. MIT o Apache-2.0, `no_std`, Rust 1.85 o posterior. Es del mismo grupo que `aes-gcm` y `sha3`. RustSec no tiene avisos de `argon2`. El único de `blake2` es de 2019 y afecta a versiones antiguas.
- **Medido.** Añade `argon2`, `blake2` y `base64ct`. El `Cargo.lock` gana también `password-hash` y `phc`, que no se compilan. El core compila con Rust 1.87, y `argon2`, además, para `thumbv7em` sin sistema operativo. Pasan `cargo audit` y `cargo deny`.
- **Borrado de memoria.** `hash_password_into` no borra los 64 MiB que reserva. Hay que usar `hash_password_into_with_memory` con memoria propia dentro de `Zeroizing`. Además, `argon2` no activa el borrado de `blake2`, por donde pasa la contraseña: hay que declarar `blake2` con la feature `zeroize`. Aun así, no es un borrado completo.

### 3. Parámetros

**Medido** en un AMD EPYC 9354P virtual con 4 núcleos, usando uno. Mediana de 3 a 5 repeticiones. Los tiempos varían cerca de un 20 % entre ejecuciones.

| Función | Tiempo | Pico de memoria | En WebAssembly (Node 24) |
|---|---|---|---|
| Actual (v1), un intento completo | 0,0037 ms | 2,5 MiB | |
| PBKDF2-SHA256, 600.000 | 80 ms | 2,3 MiB | |
| scrypt N=2^17, r=8, p=1 | 319 ms | 130 MiB | |
| Argon2id 19 MiB, t=2, p=1 (OWASP) | 19 ms | 21 MiB | 42 ms |
| **Argon2id 64 MiB, t=3, p=1** | **169 ms** | **66 MiB** | **237 ms** |
| Argon2id 64 MiB, t=3, p=4 (RFC 9106, 2.ª opción) | 172 ms | 66 MiB | 233 ms |
| Argon2id 256 MiB, t=4, p=1 (límite al leer) | 901 ms | 258 MiB | 1.369 ms |
| Argon2id 2 GiB, t=1, p=4 (RFC 9106, 1.ª opción) | 3.457 ms | 2.050 MiB | |

- En este equipo, cada intento cuesta unas 45.000 veces más que hoy. Con GPU no se ha medido.
- **Por qué 64 MiB y 3 pasadas.** Es la memoria y las pasadas de la segunda opción de [RFC 9106](https://www.rfc-editor.org/rfc/rfc9106.html#section-4), pensada para equipos con poca memoria. La primera, de 2 GiB, no cabe en muchos contenedores y móviles.
- **Por qué 1 carril y no 4 (opinión).** Sin hilos, 4 carriles tardan lo mismo aquí. En cambio, un atacante sí puede repartirlos y ocupar la memoria menos tiempo por intento. Usar hilos exige `rayon` y `std`. Las configuraciones mínimas de OWASP también usan 1 carril.
- **Contenedores.** Con un límite de 128 MiB funciona. Con 64 MiB, Linux mata el proceso, y ningún error lo puede evitar.
- **Sin opción para elegir parámetros.** Van en el archivo, así que se pueden subir en otra versión sin cambiar el formato.

### 4. Formato v2

| Bytes | Campo | Valor |
|---|---|---|
| 0–3 | Marca | `AQPK` |
| 4 | Versión | `2` |
| 5 | Nivel | `0`, `1` o `2`, como en v1 |
| 6–9 | Memoria en KiB | `65536`, entero de 32 bits, big-endian |
| 10 | Pasadas | `3` |
| 11 | Carriles | `1` |
| 12–27 | Sal | 16 bytes al azar |
| 28–39 | Nonce | 12 bytes al azar |
| 40–fin | Clave cifrada y etiqueta | Tamaño de la clave + 16 |

- La salida de Argon2id, de 32 bytes, es la clave de AES-256-GCM. Sal y nonce son nuevos cada vez que se guarda.
- Los bytes 0–27 son datos asociados de AES-GCM: si alguien los cambia, la clave no se abre. En el prototipo se cambiaron dos bits de cada byte del archivo, uno por prueba, en los tres niveles. Todos los cambios se rechazaron. Una clave v2 del prototipo se abrió también con `argon2-cffi` y `cryptography`, siguiendo solo esta tabla.
- **Límites al leer**, comprobados antes de reservar memoria: tamaño exacto para su nivel, de 1 a 4 carriles, al menos 8 KiB por carril, 256 MiB como máximo, al menos una pasada, y memoria × pasadas de 1 GiB como máximo. Un archivo manipulado cuesta como mucho unos 0,9 s y 258 MiB aquí.
- No hace falta un mínimo de seguridad: rebajar los parámetros solo consigue que el archivo no se abra.

### 5. Compatibilidad

**Medido** con una clave v2 y las versiones publicadas:

| Versión | Con la misma etiqueta PEM | Con una etiqueta nueva |
|---|---|---|
| `aegisq-pqc` 1.5.1, 1.6.0, 1.7.0 y 1.8.0 | `KeySerializationError: unsupported wrapped blob version` | `KeySerializationError: PEM header not found` |
| `aegisq-cli` 0.1.0 | Código 4, `not a valid secret key` | Lo mismo |

- La misma etiqueta da un error más claro. Los blobs sin PEM (`load_secret_key_raw`) fallan igual, por la versión.
- Paquetes, streams y claves públicas no cambian.
- **Por qué v2 por defecto (opinión).** Una opción que casi nadie activa no protege a casi nadie. Tampoco conviene una opción para escribir v1: quien necesite compartir claves con ≤ 1.8 puede crearlas con esa versión. El changelog debe avisarlo de forma visible.
- **Convertir una clave v1.** No se hace al abrirla: leer un archivo no debe modificarlo. En Rust basta con `from_encrypted_pem` y `to_encrypted_pem`. En Python hoy no se puede, porque `save_secret_key` pide un `KeyPair` y `load_secret_key` devuelve bytes.

### 6. Qué cambia en cada parte

| Parte | Cambio |
|---|---|
| Rust | Ninguna firma. `to_encrypted_pem` escribe v2. `from_encrypted_pem` y `encrypted_pem_level` leen las dos |
| Bridge | Ya libera el GIL al abrir y al exportar. Una función nueva para cambiar la contraseña de un PEM |
| Python | `save_secret_key`, `secret_key_to_pem` y las exportaciones PEM y raw escriben v2. Función nueva `change_secret_key_password(path, password=…, new_password=…)`, que también convierte y sustituye el archivo de una vez. El JSON solo lleva claves públicas y no cambia |
| CLI 0.2.0 | Orden nueva `passwd -k ana.key`, para lo mismo. `inspect` indica si la clave es v1 |
| WebAssembly de la web | Nada. No usa claves con contraseña. Si algún día las usa, los 64 MiB quedan reservados hasta cerrar la instancia, y conviene un *worker* |

### 7. Contraseña generada por la CLI

**No necesita Argon2:** con 150 bits al azar, probarlas todas es inviable también con HKDF. Aun así, conviene escribir v2 siempre. Un solo formato es más simple, y la CLI no tiene que decidir si una contraseña es fuerte. Las claves v1 con contraseña generada no hay que convertirlas.

### 8. Errores

| Caso | Rust | Python | CLI |
|---|---|---|---|
| Marca, versión, nivel o tamaño incorrectos | `KeySerializationError` | Igual | 4 |
| Parámetros fuera de los límites | `KeySerializationError` | Igual | 4 |
| Contraseña incorrecta o archivo alterado | `DecryptionFailed` | `DecryptionError` | 3 |
| Clave ya dañada al guardarla | `InvalidParameter` | `InvalidParameterError` | 4 |
| **No hay memoria (nuevo)** | `OutOfMemory` | `MemoryError`, el de Python | 1 |

**El último es nuevo.** En Rust no rompe nada, porque `AegisQError` es `non_exhaustive`. En Python no hereda de `AegisQError`. El prototipo lo devuelve sin abortar con `ulimit` y en WebAssembly. No sirve cuando Linux mata el proceso.

### 9. Pruebas

1. Vector de Argon2id de RFC 9106 §5.3. El prototipo ya lo pasa.
2. Una clave v2 fija por nivel, creada fuera de AegisQ con otra implementación de Argon2, y claves v1 de 1.5 a 1.8 guardadas como archivos de prueba.
3. Cruces entre Python, Rust y la CLI en los dos sentidos. Las versiones ≤ 1.8 deben dar el error de la tabla.
4. Cada byte alterado, cada longitud recortada y cada límite, por dentro y por fuera, comprobando que no se reserva memoria.
5. Memoria insuficiente, cambio de contraseña interrumpido y GIL liberado.

## Riesgos y lo que no resuelve

- **Una contraseña muy débil sigue siendo débil.** Probar las 10.000 más comunes cuesta media hora con un solo núcleo de este equipo.
- **Las copias antiguas en v1 siguen existiendo**, por ejemplo en copias de seguridad. Si alguien pudo llevarse una, convertirla no basta: hay que crear claves nuevas.
- **Servidores.** Abrir la clave en cada petición pasa a costar 0,17 s y 66 MiB por hilo. Hay que abrirla una vez al arrancar.
- **Dispositivos con menos de 64 MiB** no podrán abrir claves v2. Las v1 sí.
- **Compilar sin optimizar.** En modo debug, abrir una clave tarda 2,8 s aquí. En este repo basta con optimizar `argon2` y `blake2` en el perfil de desarrollo. Quien use el crate tendrá que hacer lo mismo.
- **Canales laterales.** Argon2id accede a la memoria según la contraseña después de la primera mitad de la primera pasada. Es así por diseño, y nuestra comprobación de ramas no lo cubre.
- **Sin medir:** móviles, ARM, macOS, Windows, navegadores y ataques con GPU.

## Decisiones aprobadas

1. Añadir `argon2` y `blake2` como dependencias del core.
2. Aprobar el formato v2, con 64 MiB, 3 pasadas y 1 carril.
3. Que 1.9 escriba v2 siempre, sin opción de escribir v1, aunque ≤ 1.8 no abra esas claves.
4. Añadir el error de falta de memoria: `OutOfMemory` en Rust y `MemoryError` en Python.
5. Añadir el cambio de contraseña en Python y en la CLI.

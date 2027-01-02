# Changelog

Todos los cambios notables de este proyecto se documentan en este archivo.

El formato sigue [Keep a Changelog](https://keepachangelog.com/es-ES/1.1.0/),
y este proyecto adhiere a [Semantic Versioning](https://semver.org/lang/es/).

---

## [Unreleased]

### Added
- **CLI 0.5.0: `sign` y `verify` ya no leen el archivo entero en memoria** — comprobar 1 GiB
  necesita 3 MB, y no 1,1 GB. La 0.4 y la 0.5 aceptan las firmas de la otra.

---

## [1.13.0] - 2027-01-02

**Ahora se pueden firmar y verificar archivos de cualquier tamaño.** No cambian los formatos ni la
API que ya existía: las claves, los paquetes, los streams y las firmas de la 1.12 siguen valiendo, y
la 1.12 acepta los de esta.

### Added
- **Firmar y verificar datos que no caben en memoria** — `SigningKey.sign_stream` y
  `VerifyingKey.verify_stream` reciben los datos por trozos. En Rust, `StreamSigner` y
  `StreamVerifier`. Las firmas son las de siempre: da igual con cuál de las dos formas se hagan o se
  comprueben, y la 1.12 también las acepta. No uses ningún trozo antes de que termine la
  comprobación.
- **CLI 0.4.0: firmar, verificar y cifrar para varias personas** — `aegisq sign` firma un archivo y
  `aegisq verify` dice si la firma es válida. Python y Rust comprueban las mismas firmas, con el
  contexto `aegisq-file-v1`. `keygen --sign` crea las claves, e `inspect` y `passwd` las aceptan.
  `encrypt` admite varios `-r` y hace un archivo para cada persona. Los formatos no cambian. Diseño
  en `docs/adr/0006-cli-signatures-and-recipients.md`.

---

## [1.12.0] - 2027-01-02

**Ahora se puede saber quién envió un paquete.** Las claves, los paquetes y los streams que ya
existían no cambian: los de versiones anteriores se siguen abriendo, y las anteriores abren los de
esta. Las versiones hasta la 1.11 no abren paquetes firmados.

### Added
- **Firma del remitente con ML-DSA (FIPS 204)** — `AegisCipher.encrypt_signed` firma los datos y
  cifra la firma con ellos. `decrypt_verified` los abre solo si los firmó quien se espera. La firma
  solo la ve el destinatario y solo vale para él. En Rust, `PublicKey::encrypt_signed` y
  `SecretKey::decrypt_verified`.
- **Firmar sin cifrar** — `SigningKey` y `VerifyingKey`, con ML-DSA-44, 65 (por defecto) y 87. Un
  contexto impide usar una firma en otro sitio. Una firma no válida es siempre un error:
  `SignatureError`, o `InvalidSignature` en Rust.
- **Claves de firma guardadas** — `save_signing_key` y `load_signing_key` las cifran con contraseña,
  como las de ML-KEM, y `save_verifying_key` y `load_verifying_key` guardan la parte pública. Python
  y Rust leen los mismos archivos.

El diseño está en el [ADR 0005](docs/adr/0005-sender-signature.md).

---

## [1.11.0] - 2027-01-02

**Los secretos ya no se quedan en la pila después de usarlos.** No cambian la API, los formatos ni
los resultados: las claves, los paquetes y los streams de versiones anteriores se siguen abriendo,
y las anteriores abren los de esta.

### Security
- **La pila se limpia después de cada operación con secretos.** Hasta la 1.10 podían quedar allí
  claves de AES, partes de la clave secreta y el mensaje de ML-KEM. Una prueba nueva busca todos
  esos valores después de cada operación, en x86-64 y ARM64, y no encuentra ninguno. Cada
  operación usa ahora al menos 16 KiB de pila. El tiempo no cambia de forma apreciable: cerca de
  0,2 µs por trozo en streaming. Los registros y el texto descifrado siguen sin limpiarse.
- **WebAssembly: la aritmética de ML-KEM ya no elige entre dos valores según un secreto.** El
  compilador convertía una máscara en la instrucción `select`, que un motor puede ejecutar como
  un salto. Evitarlo cuesta entre un 15 y un 29 % en Node. Las demás plataformas no cambian.

---

## [1.10.1] - 2027-01-01

**El paquete de PyPI funciona en procesadores x86-64 sin AVX2.** No cambia ninguna función,
formato ni resultado. El crate de Rust no cambia, así que esta versión no se publica en crates.io.

### Added
- **CLI 0.3.0: `aegisq skills`** — Instala una skill que enseña a un agente de programación a
  usar AegisQ desde Python, Rust o la terminal, y a no exponer claves ni contraseñas. Pregunta
  para qué agentes, y si es para la persona o solo para el proyecto. Sirve para Claude Code,
  Codex, Cursor, GitHub Copilot, Gemini CLI, OpenCode, Pi y Antigravity. Diseño en
  `docs/adr/0004-cli-skills.md`.

### Fixed
- **El paquete de PyPI funciona en cualquier procesador x86-64.** Hasta la 1.10.0, los de Linux,
  Windows y macOS Intel exigían AVX2. En un procesador sin esas instrucciones, Python se cerraba
  al importar `aegisq`, con «Illegal instruction». AES sigue usando las instrucciones del
  procesador cuando existen. En nuestras medidas, cifrar y descifrar tarda entre un 3 y un 7 %
  más, y las operaciones de ML-KEM entre un 2 y un 21 %. El crate de Rust y la CLI ya se
  publicaban así.

---

## [1.10.0] - 2026-12-28

**Guardar una clave con la contraseña vacía da error desde Python.** Es el único cambio que
puede afectar a un programa normal. Los demás solo afectan a mensajes de casi 64 GiB o a quien
usara piezas internas. No cambian los formatos: las claves, los paquetes y los streams de
versiones anteriores se siguen abriendo, y la 1.9 abre los de la 1.10.

### Added
- PyPI indica que el paquete funciona con Python 3.14. Es el mismo archivo para todas las
  versiones desde la 3.11.

### Changed
- **Guardar una clave con la contraseña vacía da error en Python** — `save_secret_key`,
  `secret_key_to_pem`, `change_secret_key_password` y las dos funciones `export_secret_key_*`
  lanzan `InvalidParameterError`, como ya hacían el crate y la CLI. Las claves guardadas así
  hasta 1.9 se siguen abriendo; conviene ponerles una contraseña con
  `change_secret_key_password`.
- **Cifrar un mensaje de más de 2^36 - 32 bytes (casi 64 GiB) da `InvalidParameterError`** —
  Es el límite de AES-GCM. Hasta 1.9 daba `RngError`, como si hubiera fallado el generador de
  números aleatorios, y solo después de copiar el mensaje entero. En el crate es
  `InvalidParameter`.

### Removed
- **`AegisCipher` ya no tiene `_register_session_buffer` ni `_zeroize_session`** — Eran
  internos: una lista de buffers que se borraban al salir del `with`, pero ningún método de
  AegisQ añadía ninguno. `with AegisCipher()` sigue funcionando igual.
- **El paquete publicado ya no lleva `generate_keypair_deterministic` ni
  `encapsulate_deterministic`** — Estaban en el módulo interno `aegisq._aegisq_core`, solo
  para comprobar AegisQ con los vectores del NIST. Con valores previsibles, las claves se
  pueden adivinar. Los vectores se siguen comprobando en cada cambio con una compilación de
  pruebas: `maturin develop --features test-vectors`.

### Tests
- Se comprueban también los vectores de desencapsulación del NIST, con capsules alteradas, y
  que no falte ninguno de los 240.

---

## [1.9.1] - 2026-12-27

Corrige el guardado de claves privadas en Python. No cambian los formatos ni la API. El código
de Rust es el mismo de la 1.9.0.

### Fixed
- **`save_secret_key` ya no pierde la clave anterior si falla al guardar** — Hasta 1.9.0
  vaciaba el archivo antes de escribir: un corte de luz o un disco lleno en ese momento
  perdía la clave que había. Ahora escribe la nueva al lado, la comprueba y sustituye el
  archivo de una vez. Si no se puede sustituir, porque la carpeta no deja crear archivos,
  está montado aparte o en Windows lo tiene abierto otro programa, escribe encima como
  antes. Un archivo de solo lectura se sigue rechazando.
- **`change_secret_key_password` respeta los enlaces que el sistema prohíbe abrir** — En
  carpetas compartidas como `/tmp`, la 1.9.0 seguía un enlace puesto por otro usuario.

---

## [1.9.0] - 2026-12-27

**Las claves privadas que se guarden con 1.9 no se abren con 1.8 ni versiones
anteriores**, que dan `KeySerializationError: unsupported wrapped blob version`. Las
guardadas con versiones anteriores se siguen abriendo. Los paquetes, los streams y las
claves públicas no cambian.

### Added
- **Cambiar la contraseña de una clave guardada** — `change_secret_key_password` en Python.
  También convierte una clave de 1.8 o anterior al formato nuevo, con la misma contraseña si
  se quiere. Si algo falla, el archivo queda como estaba. Tarda unas tres veces lo que abrir
  una clave.
- **Error por falta de memoria** — `AegisQError::OutOfMemory` en Rust y `MemoryError` en
  Python, si no hay memoria para abrir o guardar una clave privada. Si el sistema mata el
  proceso antes, como hace Linux al pasar el límite de un contenedor, no hay error.
- **CLI 0.2.0: `aegisq passwd` y descargas sin tener Rust** — `passwd` cambia la contraseña
  de una clave y pasa las antiguas al formato nuevo. `inspect` dice cuáles son, con el campo
  `format` en su JSON. Hay descargas para Linux, macOS y Windows. La ayuda explica mejor los
  códigos de salida 3 y 4, que no cambian.

### Security
- **Las claves privadas guardadas frenan a quien prueba contraseñas** — La clave que las
  cifra sale ahora de la contraseña con Argon2id (64 MiB, 3 pasadas), y no con HKDF, que
  es muy rápido. Una contraseña débil sigue siendo débil. Diseño y medidas en
  `docs/adr/0003-password-key-format.md`.
  - **Coste:** abrir o guardar una clave tarda unas décimas de segundo, 0,17 s en el
    servidor donde se midió, y usa 64 MiB. **En un servidor, abre la clave una vez al
    arrancar**, no en cada petición: cada apertura simultánea necesita su propia memoria.
  - **Las claves que ya tengas no cambian solas:** siguen en el formato anterior hasta que
    las conviertas con `change_secret_key_password`. Si alguien pudo copiar una, crea claves
    nuevas.

### Changed
- **Los paquetes de PyPI se construyen con maturin 1.17.0** — Antes, con 1.12.6. No
  cambian el código ni las dependencias.
- **Versión de Rust fija al publicar** — Los paquetes de PyPI se construyen con Rust
  1.101.0, y la versión final usa siempre el mismo Rust y maturin que su candidata.

---

## [1.8.0] - 2026-12-27

Compatible con 1.7.x: los paquetes, streams y claves se leen en ambos sentidos.

### Added
- **Comando `aegisq` para cifrar archivos** — Crea claves, cifra, descifra e inspecciona
  desde la terminal. Va en un crate aparte con versión propia, `aegisq-cli`; el paquete de
  Python no lo incluye. Diseño en `docs/adr/0002-rust-cli.md`.
- **Crate de Rust `aegisq` en crates.io** — Publicado desde 1.7.0: `cargo add aegisq`.
- **Consultas sin clave en el crate de Rust** — `PublicKey::fingerprint`,
  `SecretKey::encrypted_pem_level`, `StreamInspector` y `SecurityLevel::name`. Lo que se
  lee de un stream o de una clave cifrada no está autenticado, y la huella, de 64 bits,
  no prueba de quién es una clave. Los formatos no cambian.

### Security
- **Permisos de la llave privada en disco** — En Linux y macOS, `save_secret_key` crea
  el archivo con permisos `0600`. Si ya existe, los corrige antes de escribir la llave,
  y lanza `OSError` sin tocar el contenido si no puede. En unidades sin permisos, como
  FAT o exFAT, decide cómo está montada la unidad. Hasta 1.7 dependían del `umask`,
  y otros usuarios del equipo solían poder leer el archivo, que va cifrado con la
  contraseña. **Corrige los que ya tengas con `chmod 600`.** En Windows no cambia nada.

---

## [1.7.0] - 2026-12-27

Versión compatible con 1.6.x en formatos: los paquetes, streams y claves íntegras se
leen en ambos sentidos. **Cambian algunos errores**: ver «Changed».

### Added
- **Crate de Rust `aegisq`, sin publicar todavía** — Ofrece `PublicKey`,
  `SecretKey`, `StreamEncryptor` y `StreamDecryptor`. Lee y escribe los mismos
  paquetes, streams y claves PEM que Python; no lee claves en JSON. El paquete se llamaba
  `aegisq-core` y nunca se publicó con ese nombre. Tiene su propio README. Diseño en
  `docs/adr/0001-rust-sdk.md`.

### Changed
- **Módulos internos de Rust** — `kem`, `hybrid`, `stream`, `key_wrap` y `mlkem`
  solo son accesibles con la feature `hazmat`.
- **Datos después del final de un stream** — `decrypt_stream` lanza
  `DecryptionError` si en el bloque donde termina el stream hay más datos.
  Hasta 1.6 los omitía sin error. **Si juntas varios streams en un archivo,
  revisa tu código**: leyéndolo por bloques solo se obtenía el primero, y lo
  descifrado con versiones anteriores puede estar incompleto.
  - **No detecta todos los casos.** Si el corte entre bloques cae justo en el
    final del stream, termina sin error y el resto queda sin leer. Para exigir
    un solo stream por archivo, comprueba al terminar que `file.read(1)` esté
    vacío.
  - Los archivos ya unidos siguen siendo válidos. La guía de streaming incluye
    una función para separarlos.
  - Leer varios streams seguidos del mismo iterador sigue funcionando si cada
    uno termina en su propio bloque. No se pide nada después del final.
- **Paquete fuente de PyPI** — El sdist ya no lleva las pruebas, los benches ni el
  ejemplo de Rust.
- **Claves públicas no válidas** — Al cifrar, encapsular o cargar una clave
  pública se rechazan los coeficientes iguales o mayores que q (FIPS 203 §7.2)
  con `InvalidParameterError`, como ya ocurría con un tamaño incorrecto. Las
  claves generadas por AegisQ no se ven afectadas.
- **Claves privadas dañadas** — Al cargar una clave privada, descifrar o
  desencapsular se comprueba que su parte pública coincide con el hash guardado
  (FIPS 203 §7.3). Si no coincide, el error es `InvalidParameterError`. Antes,
  descifrar daba `DecryptionError` y `decapsulate` devolvía un secreto incorrecto
  sin avisar. **Si capturas solo `DecryptionError` al descifrar, revisa tu
  código.** No detecta daños en el resto de la clave (`s` y `z`). Las claves
  íntegras de versiones anteriores siguen cargando.

### Fixed
- **Bloque vacío en el core** — `encrypt_chunk` lo rechaza en vez de emitir un
  final de stream válido. `encrypt_stream` de Python ya los omitía desde 1.5.1.
- **Límite de bloques** — Un stream admite 2^32 - 1 bloques de datos. Al llegar
  al límite devuelve un error en vez de abortar.
- **Final de stream en el módulo nativo** — `finalize()` del descifrador de
  `_aegisq_core` da `DecryptionError` con un stream cortado. Antes terminaba sin
  error. `decrypt_stream` no la usa y ya detectaba el corte.

### Security
- **Divisiones por q sobre datos secretos** — `compress`, `FieldElement::new` y
  la decodificación de polinomios usan multiplicación y desplazamiento. Los
  resultados no cambian. La extensión x86-64 examinada no contenía esas
  divisiones, pero sí las compilaciones a WebAssembly y las optimizadas para
  tamaño. No equivale a una garantía de tiempo constante.
- **Condiciones sobre datos secretos** — `encode_d` y `field_sub_small` ya no
  eligen un camino según bits secretos. Los binarios x86-64 examinados sí
  conservaban esos saltos. Los resultados no cambian. Tampoco equivale a una
  garantía de tiempo constante.
- **Limpieza de memoria** — El core limpia al liberarlos los secretos de ML-KEM
  (semillas, ruido, mensaje, polinomios y secreto compartido), las claves
  derivadas, el estado de SHA3 y SHAKE y las claves expandidas de AES, también en
  las rutas de error. `KeyPair` limpia su copia nativa de la clave privada.
  **No es un borrado completo**: no alcanza a los `bytes` de Python, al texto
  descifrado ni a las copias que el compilador deja en la pila. Las claves de AES
  siguen dejando copias en ella. Generar claves cuesta entre un 3 y un 6 % más en
  la máquina de pruebas, y encapsular y desencapsular, hasta un 3 %.
- **Dependencias** — `aes-gcm` 0.11.1, `getrandom` 0.4.4 y `zeroize` 1.9.2. En
  macOS, `getrandom` usa ahora `CCRandomGenerateBytes`. Se retira `thiserror`,
  que no se usaba. El módulo nativo usa PyO3 0.30.1, sin cambios en la API de
  Python.

---

## [1.6.0] - 2026-12-27

Versión compatible con 1.5.x. No cambia los parámetros ni los formatos de cifrado.
Con ella, la línea 1.5.x deja de recibir parches.

### Added
- **Consulta de niveles de seguridad** — `SecurityLevel::all()` en Rust define
  el catálogo de niveles admitidos. `SecurityLevel.all()` en Python devuelve
  una tupla inmutable en el mismo orden (512, 768, 1024). El nivel predeterminado
  sigue siendo ML-KEM-768.

### Changed
- **Publicación** — Toda versión valida sus cinco wheels y el sdist en su
  plataforma antes de subirse. Una final exige que la última RC de TestPyPI
  tenga el mismo contenido.

---

## [1.5.1] - 2026-12-27

Versión de mantenimiento. No cambia la API, los parámetros ni los formatos de
cifrado.

### Security
- **Dependencias actualizadas** — `ctutils` pasa de 0.4.2 a 0.4.4 por el aviso
  público RUSTSEC-2026-0385. Llega a través de `aes-gcm` y está incluida en
  los paquetes de 1.5.0. Se recomienda actualizar.

### Fixed
- **Datos truncados al cifrar en streaming** — `encrypt_stream` cifraba un bloque
  vacío como si fuera el final del stream. `decrypt_stream` paraba ahí y omitía,
  sin ningún error, todo lo que venía después. Ahora los bloques vacíos se
  omiten al cifrar. Afecta a 1.5.0 y solo a iterables que producen bloques
  vacíos. El patrón documentado, `iter(lambda: f.read(65536), b"")`, no los
  produce. **No borres los archivos afectados:** los datos siguen cifrados en
  ellos y se pueden recuperar con la clave secreta. Si conservas el original,
  compara y vuelve a cifrar.
- **Tipos de excepciones en Python** — El stub ya no declara
  `InvalidParameterError` como subclase de `ValueError`. En ejecución siempre
  ha heredado solo de `AegisQError`. El código tipado que lo capturaba con
  `except ValueError` debe usar `except InvalidParameterError` o
  `except AegisQError`.
- **Compilación en ARM** — `target-cpu=x86-64-v3` se limita a destinos x86-64.
  Con versiones recientes de Rust, ese valor impedía compilar en macOS con
  Apple Silicon.

### Changed
- PyO3 pasa de 0.29.2 a 0.29.3.
- **README y docstrings** — Describen con precisión los límites de seguridad: la
  limpieza de memoria no cubre todas las claves ni las copias de Python, y
  `EphemeralSession` no garantiza forward secrecy. También corrigen el ejemplo
  de `aegisq.keys` y los errores que lanzan las funciones deterministas. Estas
  aclaraciones no cambian el comportamiento.

## [1.5.0] - 2026-08-21

### Added
- **`AegisCipher.encrypt_stream` / `AegisCipher.decrypt_stream`** —
  API streaming para cifrar/descifrar archivos grandes (GB+) sin
  cargarlos en memoria. Usa generadores de Python; el caller
  controla el chunking de I/O.

  Formato del Transit Package (modo stream):

  * Header: `[capsule | base_nonce (12B) | chunk_size (4B BE u32)]`
  * Per-chunk frame: `[len (4B BE u32) | ciphertext (len B) | tag (16B)]`
  * EOF marker: `[len = 0 | tag (16B sobre plaintext vacio)]`

  Nonce derivation: `nonce_i = chunk_index.to_be_bytes() ||
  base_nonce[4..12]`. AAD: `chunk_index.to_be_bytes()` (4 bytes).
  Cap: 2^32 chunks por stream, chunk_size <= 16 MiB.

  Capa 1 (`aegisq-core/src/stream.rs`): structs `StreamEncryptor` /
  `StreamDecryptor` con 8 tests unitarios.
  Capa 2 (`aegisq-pyo3/src/stream_bindings.rs`): bindings PyO3 que
  liberan el GIL durante AES-GCM.
  Capa 3 (`aegisq/cipher.py`): generadores `encrypt_stream` y
  `decrypt_stream`, helper `_frame_iter` para reensamblar frames
  desde reads no alineados.

- **Benchmarks Criterion** — Capa 1 mide NTT forward/inverse/multiply
  y KeyGen/Encaps/Decaps en los 3 niveles de ML-KEM. Comando:
  `cargo bench`. Numeros de referencia: NTT forward ~3.8 us,
  KeyGen ML-KEM-768 ~84 us.

  Archivos:
  * `crates/aegisq-core/benches/ntt.rs`
  * `crates/aegisq-core/benches/kem.rs`

  Dev-dependency: `criterion = "0.5"` con
  `default-features = false, features = ["cargo_bench_support"]`
  para mantener `aegisq-core` no_std.

### Changed
- **`deny.toml` modernizado para cargo-deny 0.20.2** — El header del
  archivo decia 0.19; el runtime ya estaba en 0.20.2. Cambios:
  - Documentacion de todas las nuevas secciones opcionales.
  - `[sources.allow-org]` agregada (vacia; documenta que AegisQ no
    usa git deps de organizacion alguna).
  - `[advisories] db-urls` y `git-fetch-with-cli` declarados
    explicitamente con comentarios (defaults, pero futuros mirrors
    corporativos son un one-line swap).
  - `[licenses]` comentario explicando que `Unicode-3.0`,
    `Unicode-DFS-2016` y `Zlib` son entradas future-proof
    intencionales (warning `license-not-encountered` es esperado).
  - `[sources] unknown-registry = "deny"` y `unknown-git = "deny"`
    documentados (el default de 0.20 es `"warn"`, lo subimos por
    seguridad).

---

## [1.4.0] - 2026-08-19

### Added
- **`AegisCipher` como context manager** — Implementa `__enter__` /
  `__exit__` con zeroización proactiva de cualquier buffer Python-side
  registrado durante la sesión. Hook interno
  `_register_session_buffer(buf)` disponible para futuras APIs que
  retengan material criptográfico Python-side (binding de sesión,
  streaming). `__repr__` ahora muestra estado `active` / `inactive`.
- **`KeyPair.__repr__` seguro** — Muestra solo el nivel de seguridad
  y un fingerprint público de la clave (primeros 8 bytes de
  `SHA3-256(public_key)` en hex). Nunca expone bytes crudos ni
  tamaños de claves (los tamaños facilitaban ataques de correlación
  entre instancias).
- **`public_key_fingerprint(public_key)` en `aegisq_core::kem`** —
  Nueva función pública Capa 1 que computa `SHA3-256(pk)[:8]`. Útil
  para logging y debugging sin filtrar material criptográfico.

### Tests
- **Cobertura explícita de Implicit Rejection (FIPS 203 §7.3)** —
  `tests/python/test_implicit_rejection.py` agrega 25 nuevas
  aserciones cubriendo: nunca lanza al flipar cualquier byte del
  capsule (3 niveles), independencia estadística de 64 tamperings
  distintos, determinismo (mismo input → mismo output), wrong secret
  key, y el path vía `AegisCipher` (Transit Package manipulado solo
  levanta `DecryptionError` del tag AES-GCM, nunca `DecapsulationError`).
- **Cobertura de `KeyPair.__repr__`** —
  `tests/python/test_keypair_repr.py` agrega 25 nuevas aserciones
  verificando formato, fingerprint determinístico, no-leaks de bytes
  crudos del secret_key ni del public_key, no-leaks de Base64 ni de
  las formas serializadas (PEM, JSON), y tamaño del repr acotado.

---

## [1.3.1] - 2026-08-19

### Changed
- **Dependencias Rust actualizadas (rust-crypto group)**:
  - `pyo3` 0.29.0 → 0.29.2 (fix de regresión PyPy 3.11 + leaks de refcount).
  - `zeroize` 1.8.2 → 1.9.0.
  - `sha3` 0.11.0 → 0.12.0. **Breaking interno:** SHAKE-128/256 se
    separaron del crate `sha3` al nuevo crate `shake` 0.1.0 mantenido
    bajo [RustCrypto/XOFs](https://github.com/RustCrypto/XOFs). El
    código AegisQ de `mlkem/sampling.rs` se migró a
    `use shake::{Shake128, Shake256}`; la API de `.default()` /
    `.update()` / `.finalize_xof()` / `.read()` no cambia.
  - `aes-gcm` 0.10.3 → 0.11.0. `Nonce::from_slice` deprecado en favor
    de `Nonce::try_from(...).map_err(...)?`; los 4 sitios en
    `hybrid.rs` y `key_wrap.rs` se actualizaron.
  - `thiserror` 2.0.18 → 2.0.19 (bump transitivo de `syn`).
  - `base64` 0.22.1 → 0.23.1. Sin cambios de código: `simd-unsafe`
    queda off porque seguimos con `default-features = false` +
    `features = ["alloc"]`.

### Fixed
- **SIGILL del runner Ubuntu en `clippy-driver`** — `target-cpu=native`
  causaba que rustc 1.96 emitiera instrucciones que el microcode del
  nuevo image `ubuntu-24.04 / 20260810.271` rechaza. Reemplazado por
  `target-cpu=x86-64-v3`, nivel estable de microarquitectura que
  incluye exactamente AES-NI, PCLMULQDQ, AVX2, BMI2 y SSE4.2 (lo que
  AegisQ necesita). El crate `aes` sigue acelerando AES-GCM en runtime
  via `cpufeatures`, así que no se pierde rendimiento por hardware.
- **Governance de CI** — `.github/workflows/ci.yml` ahora también
  dispara en PRs contra `develop` (antes solo contra `main`). Cierra
  el hueco que dejó pasar 24 diffs de `rustfmt` en `develop` desde
  v1.3.0 sin que CI se enterara.
- **`cargo fmt --all -- --check`** vuelve a estar limpio en `develop`
  (los archivos de v1.3.0 fueron re-formateados al estilo de
  `rustfmt` 1.9.0; sin cambios de semántica).

---

## [1.3.0] - 2026-06-26

### Added
- **Serializacion de llaves** — Exportar/importar llaves en formatos estandar:
  - Llave publica: PEM-like (`-----BEGIN ML-KEM PUBLIC KEY-----`) y JSON
    (con campos `algorithm`/`level`/`public_key`).
  - Llave privada: blob binario cifrado con contrasena, opcionalmente envuelto en
    PEM ENCRYPTED (`-----BEGIN ENCRYPTED ML-KEM PRIVATE KEY-----`).
- **Cifrado de llaves secretas**: AES-256-GCM con clave derivada via HKDF-SHA3-256
  (HMAC-SHA3-256 manual, block size 136 bytes per NIST SP 800-185).
- **Modulo `aegisq.keys`** — API de alto nivel para persistencia:
  `save_public_key`, `load_public_key`, `save_secret_key`, `load_secret_key`,
  `public_key_to_pem/json`, `secret_key_to_pem`.
- **Excepcion `KeySerializationError`** — Para PEM/JSON/blob malformados.
- **Tests pytest**: 19 nuevos tests en `tests/python/test_key_serialization.py`
  cubriendo roundtrip en los 3 niveles, deteccion de formato, errores de
  parsing, y verificacion critica de seguridad (secret_key raw NO aparece en PEM).
- **`deny.toml`** — Configuracion de `cargo-deny` (gate de licencias, bans,
  sources, advisories en CI).

### Changed
- **`pyo3` 0.28.3 → 0.29.0** — Fix de RUSTSEC-2026-0177 (missing `Sync` bound
  en `PyCFunction::new_closure`).
- **`aegisq-pyo3` agrega `getrandom` y `base64` como deps directas** —
  necesarias para generar salt/nonce (Capa 2) y codificar Base64 STANDARD
  (formato PEM).

### Security
- **Llaves secretas NUNCA se exportan en texto plano** — siempre cifradas
  con AES-256-GCM (clave derivada via HKDF-SHA3-256).
- **HMAC-SHA3-256 implementado manualmente** — block size correcto = 136 bytes
  (rate del sponge Keccak), verificado contra Python `hashlib.sha3_256` stdlib.
- **Wrong password en `unwrap_secret_key`** retorna `DecryptionFailed`
  (indistinguible de blob corrupto — anti side-channel).
- **`cargo-deny` como gate en CI** — bloquea licenses no aprobadas (GPL/LGPL/AGPL),
  crates prohibidos (`ring`, `openssl`, `openssl-sys`), y sources fuera de crates.io.

---

## [1.2.0] - 2026-05-21

### Added
- **`deny.toml`** — Configuración de `cargo-deny` para auditoria continua de dependencias:
  - Lista explícita de licencias permitidas
  - Baneo de crates problemáticos (openssl, native-tls, unknown-registry)
  - Skip entries para dependencias WASM transitivas inevitables
- **`MlKem.load_public_key_b64(b64, level=None)`** — Carga de llave pública desde string Base64 URL-safe
- **`KeyPair.public_key_b64()`** — Método que serializa la llave pública a Base64 URL-safe (sin padding)
- Serialización Base64 URL-safe (RFC 4648 §5) para llaves públicas ML-KEM en los tres niveles de seguridad

### Changed
- **`cargo-audit`** → `actions-rust-lang/audit@v1` en CI (mejora rendimiento macOS)
- **GitHub Actions** actualizadas:
  - `actions/checkout`: v5 → v6
  - `actions/upload-artifact`: v4 → v7
  - `actions/download-artifact`: v4 → v8
- **Dependencias Rust** actualizadas:
  - `sha3`: 0.10 → 0.11
  - `pyo3`: 0.28.2 → 0.28.3
  - Dependencias transitivas menores actualizadas

### Security
- Auditoría de dependencias via `cargo-deny` en CI (bans, licenses, sources)
- Configuración de `publish = false` y `license = "MIT"` explícitas en ambos crates Rust

---

## [1.1.0] - 2026-04-29

### Added
- `EphemeralSession` — Clase de sesiones efímeras con forward secrecy integrado.
  Genera un keypair internamente, expone solo `public_key`, y destruye la clave
  privada al cerrar la sesión (via context manager o `close()`).
- `encrypt_async()` / `decrypt_async()` — Métodos asíncronos en `AegisCipher`
  que ejecutan operaciones de cifrado/descifrado en un ThreadPoolExecutor sin
  bloquear el event loop.
- Sistema de skills locales en `.agents/skills/` con skills para Rust, Python,
  FFI, y auditoría de seguridad.
- `SessionExpiredError` — Nueva excepción para operaciones sobre sesiones cerradas.

### Changed
- `rand_core` eliminado; migrado a `getrandom` 0.4 (mejoras de seguridad y rendimiento).
- `getrandom` actualizado 0.3 → 0.4 (mejor soporte para plataformas).
- Classifier de PyPI: "Development Status :: 3 - Alpha" → "Development Status :: 4 - Beta".

---

## [1.0.0] - 2026-04-11

### Added
- Implementación completa de ML-KEM (FIPS 203) en los tres niveles de seguridad:
  - `ML_KEM_512`  (AES-128 equivalente)
  - `ML_KEM_768`  (AES-192 equivalente) — nivel por defecto
  - `ML_KEM_1024` (AES-256 equivalente)
- `MlKem` — API de bajo nivel para operaciones KEM crudas (`generate_keypair`, `encapsulate`, `decapsulate`)
- `AegisCipher` — API de alto nivel con cifrado híbrido ML-KEM + AES-256-GCM (FIPS 197)
- `KeyPair` — Tipo que encapsula clave pública y secreta con zeroización automática al salir de scope (via `zeroize`)
- `SecurityLevel` — Enum con los tres niveles FIPS 203: `ML_KEM_512`, `ML_KEM_768`, `ML_KEM_1024`
- Jerarquía de excepciones Python con mapeo 1:1 a errores Rust:
  - `AegisQError` (base)
  - `DecapsulationError`
  - `DecryptionError`
  - `InvalidParameterError`
  - `RngError`
- Bindings Python/Rust via PyO3 0.28 con ABI estable (`abi3-py311`)
- Soporte de wheels para Linux (x86_64, aarch64), Windows (x86_64) y macOS (x86_64, aarch64)
- CI/CD con GitHub Actions: build multiplataforma + publicación OIDC a TestPyPI y PyPI
- Vectores KAT (Known Answer Tests) de NIST para validación de correctitud
- Tipado estático completo (`py.typed`, PEP 561)

### Security
- Implementación de `implicit rejection` (FIPS 203 §7.3) en decapsulación: ante un ciphertext
  inválido se devuelve un shared secret derivado de material interno en lugar de lanzar error,
  previniendo ataques de oráculo (CCA2)
- Zeroización de material criptográfico sensible en memoria al liberar estructuras Rust
- Sin dependencias de red en tiempo de ejecución

---

## Tipos de cambio

| Tipo | Descripción |
|---|---|
| `Added` | Funcionalidades nuevas |
| `Changed` | Cambios en funcionalidad existente |
| `Deprecated` | Funcionalidad que será eliminada en versiones futuras |
| `Removed` | Funcionalidad eliminada |
| `Fixed` | Corrección de bugs |
| `Security` | Correcciones de seguridad o cambios relevantes para la seguridad |

[Unreleased]: https://github.com/AC-Santiago/AegisQ/compare/v1.10.0...HEAD
[1.10.0]: https://github.com/AC-Santiago/AegisQ/compare/v1.9.1...v1.10.0
[1.9.1]: https://github.com/AC-Santiago/AegisQ/compare/v1.9.0...v1.9.1
[1.9.0]: https://github.com/AC-Santiago/AegisQ/compare/v1.8.0...v1.9.0
[1.8.0]: https://github.com/AC-Santiago/AegisQ/compare/v1.7.0...v1.8.0
[1.7.0]: https://github.com/AC-Santiago/AegisQ/compare/v1.6.0...v1.7.0
[1.6.0]: https://github.com/AC-Santiago/AegisQ/compare/v1.5.1...v1.6.0
[1.5.1]: https://github.com/AC-Santiago/AegisQ/compare/v1.5.0...v1.5.1
[1.5.0]: https://github.com/AC-Santiago/AegisQ/compare/v1.4.0...v1.5.0
[1.4.0]: https://github.com/AC-Santiago/AegisQ/compare/v1.3.1...v1.4.0
[1.3.1]: https://github.com/AC-Santiago/AegisQ/compare/v1.3.0...v1.3.1
[1.2.0]: https://github.com/AC-Santiago/AegisQ/compare/v1.1.0...v1.2.0
[1.1.0]: https://github.com/AC-Santiago/AegisQ/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/AC-Santiago/AegisQ/releases/tag/v1.0.0

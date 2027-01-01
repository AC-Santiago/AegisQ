# ADR 0001 · SDK de Rust

- **Estado:** aceptado el 27 dic 2026. Santiago aprobó el SDK, el nombre `aegisq` y no publicarlo hasta quitar las divisiones por q y tener una revisión independiente, empezando por una candidata. La versión compartida la fijó el PM.
- **Fecha:** 2026-12-27. Base: `c515551` (1.7.0-rc1).

## Contexto

Un consumidor externo que cifra, descifra, guarda claves y procesa archivos solo con la API de 1.6.0 encontró esto:

1. `StreamEncryptor::new` pide clave y nonce base. Un nonce fijo compila, y repetirlo con la misma clave rompe AES-GCM.
2. Un bloque vacío en `encrypt_chunk` produce un final válido. El descifrador lo acepta y se pierde el resto.
3. Para cifrar un archivo hay que copiar unas 40 líneas del bridge: cabecera, secreto y lectura de frames.
4. `wrap_secret_key` pide sal y nonce. El PEM que escribe Python solo se podía leer desde el bridge.
5. Claves y paquetes son `&[u8]`: intercambiar argumentos o equivocar el nivel compila.
6. La clave secreta es un `Vec<u8>` público que no se borra al soltarlo.
7. `AegisQError` no implementa `Error`, así que `?` no lo convierte en `Box<dyn Error>`.

## Superficie pública

```text
SecurityLevel   all · default · tamaños
PublicKey       from_bytes · as_bytes · from_pem · to_pem · level · encrypt
SecretKey       generate · public_key · level · decrypt · to_encrypted_pem · from_encrypted_pem
StreamEncryptor new(&PublicKey) · update · finalize
StreamDecryptor new(&SecretKey) · update · finalize
AegisQError     non_exhaustive, implementa core::error::Error
```

La clave lleva su nivel. Quien usa la API no elige ni maneja nonces ni sales: el crate los genera y los guarda junto a los datos cifrados. Los secretos compartidos no salen del crate. `SecretKey` se borra al soltarla, no tiene `Clone` y su `Debug` omite la clave. Los streams admiten trozos de cualquier tamaño, también vacíos. `finalize` detecta el truncamiento, y los datos tras el final son un error. No cambian los formatos ni los parámetros.

## Decisiones

| Tema | Recomendación | Alternativa | Coste de la recomendación |
|---|---|---|---|
| Estructura | Un solo crate, con la API en la raíz. La carpeta sigue siendo `crates/aegisq-core` | Crate `aegisq` que envuelva al core. Obliga a publicar los dos y el core seguiría expuesto | La API pública y el código interno comparten crate |
| Internos | Dejan de ser públicos `kem`, `hybrid`, `stream`, `key_wrap`, `mlkem` y `error`. Los usan el bridge, los vectores y los benches con la feature `hazmat`, sin promesa de compatibilidad | `#[doc(hidden)]`. Siguen siendo accesibles sin pedirlo | Hay que probar con y sin la feature. El prototipo de navegador debe activarla |
| Nombre | `aegisq`, libre en crates.io el 27 dic 2026. El paquete y la biblioteca se llaman así desde 1.7 | `aegisq-core` o `aegisq-pqc`, igual que en PyPI | Tocar bridge, benches y documentación una vez |
| Versión | Compartida con Python, como fija D-CORE-006. Primero una `-rc` | Versión propia desde 0.1. Permite romper la API, pero exige una tabla de equivalencias | Nace en 1.x: una ruptura en Rust exige MAJOR para todos |
| Features | `default` vacía y `hazmat` | Feature `std` con funciones sobre `Read` y `Write` | El usuario escribe el bucle de lectura |
| `no_std` | `no_std` con `alloc` | Exigir `std` | Sin sistema operativo hay que aportar un backend de `getrandom` |
| MSRV | 1.87, el mínimo que declara `ctutils`. Subirlo es MINOR y se anota en el changelog | Solo la última estable | Un job de CI más, que prueba el core con esa versión |
| Compatibilidad | SemVer sobre la raíz del crate. Los formatos de 1.x se siguen leyendo. Los textos de error no son contrato | Prometer también `hazmat` | Congela los nombres de la tabla anterior |
| Clave pública | `from_bytes` exige coeficientes menores que q (FIPS 203 §7.2) | Validar solo el tamaño | Ninguno. Python hace la misma comprobación desde 1.7 |
| Datos tras el final | Error en `update`, lleguen en el mismo bloque o en otro posterior | Ignorarlos | Difiere de Python, que lee de un iterador y solo rechaza lo que ya leyó en el bloque del final. Ninguno ve los datos que la aplicación no le entrega |
| Contraseña vacía | Error al guardar. Se siguen leyendo archivos antiguos | Aceptarla, como Python | Diferencia menor con Python |

## Queda fuera

Encapsulado KEM directo, exportar la clave secreta sin cifrar, JSON, tamaño de bloque configurable, `async`, `serde`, firma del emisor y datos asociados. Todo se puede añadir después sin romper la API.

## Límites conocidos

- **Contraseñas.** La clave que protege el archivo sale de HKDF, que no frena los intentos por fuerza bruta. La documentación pide una contraseña larga y aleatoria. Arreglarlo exige otro formato y una dependencia como Argon2.
- **Limpieza de memoria.** Los secretos de ML-KEM, las claves derivadas, el estado de SHA3 y SHAKE y las claves de AES se limpian al soltarlos, mediante `Drop` o `Zeroizing`. Desde la 1.11 también se limpia la pila después de cada operación (`src/stack.rs`), donde quedaban las claves expandidas de AES. No es un borrado completo: el texto descifrado y los registros no se limpian.
- **Clave privada dañada.** Al cargarla y al desencapsular se comprueba H(ek) (FIPS 203 §7.3), y si falla da `InvalidParameter`. Un daño en `s` o en `z` no se detecta: con `s` dañada, descifrar da `DecryptionFailed`.
- **Canales laterales.** Ya no hay divisiones por q ni ramas sobre secretos en las funciones revisadas del core. En WebAssembly, hasta la 1.10, el compilador convertía la máscara de `ct_reduce_once` en un `select` que dependía de un valor secreto. Desde la 1.11 una barrera lo evita, pero no se ha comprobado qué hace cada motor con el resultado. Nada de esto demuestra tiempo constante.
- **Dependencias.** Quien instale el crate no usa nuestro `Cargo.lock` y recibe las versiones compatibles más recientes. `latest-dependencies.yml` las prueba cada semana. Con Rust 1.87, las últimas de `aes` y `keccak` ya piden 1.89: Cargo elige otras compatibles solo con el resolver 3, el de la edición 2024.

## Publicación

El crate se publicó en [crates.io](https://crates.io/crates/aegisq) el 27 de diciembre de 2026, con permiso de Santiago: primero 1.7.0-rc1 y después 1.7.0. La revisión independiente de 1.7 no había encontrado fallos de seguridad que corregir. Cada versión nueva necesita el permiso de Santiago y sigue el [runbook](../publicar-crate-rust.md).

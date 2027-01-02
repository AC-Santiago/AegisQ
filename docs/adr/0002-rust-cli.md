# ADR 0002 · CLI de Rust

- **Estado:** aceptado por Santiago el 27 dic 2026. Publicar en crates.io sigue necesitando otro permiso.
- **Fecha:** 2026-12-27. Base: `dd8fb91` (1.8.0-rc1).

## Contexto

Quien quiere cifrar un archivo con AegisQ tiene que escribir un programa. Un prototipo desechable, hecho solo con `aegisq` 1.7.0 de crates.io, genera claves, cifra y descifra archivos por partes y dice qué es cada archivo. Se probó en Linux x86-64 contra `aegisq-pqc` 1.7.0, en los dos sentidos y con los tres niveles. No se probó en macOS ni Windows.

## Órdenes

```text
aegisq keygen  -o ana [--level 768]     ana.key (protegida con contraseña) y ana.pub
aegisq encrypt -r ana.pub video.mp4     video.mp4.aegisq
aegisq decrypt -k ana.key video.mp4.aegisq
aegisq inspect ARCHIVO                  tipo, nivel, tamaño y si está completo
aegisq passwd  -k ana.key               desde 0.2, otra contraseña y el formato del ADR 0003
aegisq skills   add|list|remove         desde 0.3, la skill para agentes del ADR 0004
aegisq sign, verify                     desde 0.4, firmas. También varios -r en encrypt: ADR 0006
```

Opciones comunes: `-o`, `--force`, `--json` y `--password-file`. `inspect` no pide clave, así que avisa de que lo que muestra no está verificado.

## Decisiones

| Tema | Recomendación | Alternativa | Coste de la recomendación |
|---|---|---|---|
| Contraseña al crear la clave | La CLI genera una de 150 bits y la muestra una vez en el terminal. Para usar otra, `--password-file` | Que la escriba la persona. El formato actual no frena los intentos, así que una contraseña corta se adivina | Hay que guardarla en un gestor. Si se pierde, la clave no sirve |
| Contraseña al descifrar | Se pide sin mostrarla, o `--password-file` | Argumento o variable de entorno. Quedan en el historial o a la vista de otros procesos | Sin terminal hace falta un archivo |
| Archivos existentes | Error. `--force` los sustituye de una vez, al terminar bien | Preguntar. Bloquea los scripts | Ninguno |
| Permisos en Linux y macOS | `0600` para la clave privada y lo descifrado. El resto, según el `umask` | Todo según el `umask`, como Python | En Windows se heredan los de la carpeta |
| Descifrado a medias | Se escribe en `.aegisq-incomplete-…`, en la carpeta de destino, y solo toma su nombre tras verificar el final | Escribir directamente en el destino | Hace falta espacio para el archivo completo |
| Ubicación | `crates/aegisq-cli` en este repo, con su propio `[workspace]` y `Cargo.lock` | Miembro del workspace, u otro repo | CI, auditoría y Dependabot tienen que cubrir un segundo lockfile |
| Nombre | Crate `aegisq-cli`, libre el 27 dic 2026. El comando es `aegisq` | Un binario dentro del crate `aegisq`. Añadiría sus dependencias al SDK | Otro nombre definitivo en crates.io |
| Versión | Propia, desde 0.1.0 | La de Python y el SDK. Cambiar una opción exigiría una 2.0 para todos | Hay que indicar qué SDK usa cada versión |
| Distribución | `cargo install aegisq-cli` y, desde 0.2, descargas en GitHub Releases | Solo crates.io, como en 0.1. Obliga a tener Rust | macOS y Windows pueden mostrar un aviso |

**Por qué no como miembro del workspace.** Se probó con una copia del repo. El `Cargo.lock` que va en el paquete fuente de PyPI pasa a llevar las dependencias de la CLI, y ese paquete deja de compilar con `--locked`. Además, `--workspace` compila la CLI con `hazmat`. Con un lockfile propio no ocurre nada de eso, y un cambio en la CLI no obliga a repetir la candidata de PyPI.

## Fallos

| Código | Significado |
|---|---|
| 0 | Terminado y, al descifrar, verificado |
| 1 | Error de archivo o del sistema. Incluye que el destino ya exista |
| 2 | Uso incorrecto |
| 3 | Contraseña o clave equivocada, o datos alterados o incompletos |
| 4 | El archivo no es de un tipo que la CLI pueda usar, o la clave está dañada |

Los errores van a stderr. Con `--json`, stdout lleva un solo objeto si termina bien. Son contrato las órdenes, las opciones, los códigos y los campos JSON. Los textos no.

Si el descifrado falla, el temporal se borra y lo que hubiera en el destino sigue igual. **Si se interrumpe el proceso, también con Ctrl-C, queda el temporal**, con permisos `0600` y parte del contenido descifrado. Su nombre indica que está incompleto. Borrarlo con Ctrl-C exige otra dependencia, y con un corte de luz no hay forma.

## Compatibilidad con Python

Los archivos `.pub`, `.key` y los streams son los mismos en los dos sentidos. Quedan fuera las claves en JSON y los paquetes de `AegisCipher.encrypt`, que no se distinguen de datos aleatorios. Ambos se siguen abriendo con Python.

## Dependencias y privilegios

- **Nuevas y directas:** `lexopt` (argumentos), `rpassword` (contraseña sin eco) y `tempfile` (temporal y cambio de nombre sin sobrescribir). `getrandom` ya la usa el SDK. En Linux suman 9 paquetes. Pasan `cargo audit`, `cargo deny` y Rust 1.87. El SDK, el core y el paquete de Python no cambian de dependencias.
- **Privilegios:** ninguno especial. No usa red ni configuración.
- **Publicar en crates.io** requiere otro permiso y otro token, limitado a `aegisq-cli`.
- **Descargas:** `cli-release.yml` las compila y prueba en cinco plataformas, y GitHub atestigua de qué commit salen. No llevan firma de Apple ni de Microsoft, que es de pago: el sistema puede mostrar un aviso.

## Lo que le falta al SDK

1. `PublicKey::fingerprint()`. Hoy la huella solo sale en el texto de `Debug`. Tiene 64 bits y sirve para distinguir claves, no para comprobar de quién son.
2. Reconocer un stream y leer su nivel. No empieza con ninguna marca, y el prototipo tuvo que copiar el formato para recorrerlo.
3. Leer el nivel de una clave privada sin contraseña. Está en claro en el archivo, pero la API no lo da.
4. Número o nombre estable en `SecurityLevel`.

Las cuatro se añaden en 1.8 sin romper nada ni cambiar formatos. Sin ellas, la CLI duplicaría código del SDK.

## Queda fuera

- **Tuberías.** Al descifrar, el siguiente programa recibiría datos antes de comprobar el final. Al cifrar no hay ese riesgo y se puede añadir después.
- Carpetas, varios destinatarios, firma del emisor, cambio de contraseña, borrado del original, configuración, almacén de claves y traducciones.

## Recomendación

Hacer las cuatro órdenes tal como están arriba, después de añadir al SDK lo que falta. Primero se publica el SDK 1.8.0 y luego `aegisq-cli` 0.1.0.

**Alternativa más pequeña:** `keygen`, `encrypt` y `decrypt`, sin `inspect` ni `--json`. No necesita cambios en el SDK. A cambio, un error de descifrado no puede decir si el archivo está cortado o es para otra clave de otro nivel.

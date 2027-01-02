---
title: Modelo de Seguridad
description: Mecanismos de seguridad de AegisQ, supuestos y limitaciones conocidas.
---

## Mecanismos de Seguridad

AegisQ implementa ML-KEM, AES-256-GCM y, desde la 1.12, ML-DSA. Su seguridad depende de los supuestos criptográficos, la implementación correcta, la gestión de claves y el entorno de ejecución. Esta página no es una certificación ni una prueba de seguridad de la implementación.

| Propiedad | Mecanismo implementado | Límite |
|-----------|-----------------------|--------|
| Encapsulación de claves | ML-KEM con implicit rejection | No se afirma una probabilidad universal de ataque |
| Confidencialidad e integridad del payload | AES-256-GCM con tag de 128 bits | No autentica la identidad del emisor |
| Autenticación del emisor, si se pide | [Firma ML-DSA](/es/api-reference/signatures/) dentro del paquete | No dice de quién es la clave ni detecta mensajes repetidos |
| Defensas de timing | Comparación de capsules y selección de clave en tiempo constante; reducción Barrett | No constituye una auditoría integral de canales laterales |
| Limpieza de memoria | Los buffers de Rust con secretos de ML-KEM, claves derivadas y claves de AES se limpian al liberarse | No es un borrado completo: quedan copias en Python y no se limpian los datos descifrados |
| Overflow de enteros | `overflow-checks = true` en release | Las operaciones wrapping intencionales son excepciones explícitas |
| Claves protegidas con contraseña | Argon2id desde 1.9: 64 MiB, 3 pasadas, 1 carril | Frena los intentos; una contraseña débil sigue siendo débil |
| Nonces one-shot | Nonce aleatorio fresco de 96 bits del SO por cifrado | El muestreo aleatorio no garantiza unicidad |

## Seguridad IND-CCA2

ML-KEM está diseñado para seguridad **IND-CCA2** (Indistinguishability under Adaptive Chosen Ciphertext Attack). Si el contenido de una capsule de tamaño correcto es inválido, la desencapsulación devuelve `J(z || c)`, una clave pseudoaleatoria de 32 bytes, en lugar de un error de validez. `J` es SHAKE256 con salida de 32 bytes. Los tamaños incorrectos de clave o capsule son errores estructurales y lanzan `InvalidParameterError` en la API actual.

## Defensas de Timing

`mlkem/decaps.rs` usa `subtle::ConstantTimeEq` para comparar capsules y `ConditionallySelectable` para seleccionar la clave sin una rama dependiente de su validez. La aritmética de campo usa reducción Barrett. Estos mecanismos no demuestran inmunidad de timing para todo el core Rust, el bridge FFI, Python, el compilador o el hardware.

Al firmar se descartan intentos hasta que uno es válido, así que el tiempo varía. FIPS 204 elige los límites para que esto no dependa de la clave. Una comprobación automática busca saltos y direcciones de memoria que dependan de la clave de firma en el código compilado para x86-64. Solo permite los que explica el [documento de diseño](https://github.com/AC-Santiago/AegisQ/blob/main/docs/adr/0005-sender-signature.md), que no revelan nada de la clave.

Durante la mayor parte de su trabajo, Argon2id lee la memoria en direcciones que dependen de la contraseña. Es parte de su diseño, y nuestra comprobación de saltos según secretos no lo cubre.

## Zeroización de Memoria

Desde 1.7, el core de Rust limpia la memoria que contiene estos secretos al liberarla, también en las rutas de error:

- **ML-KEM:** semillas, ruido, el mensaje, todos los polinomios, la clave secreta codificada, el shared secret y el secreto de rechazo.
- **ML-DSA,** desde 1.12: la semilla, todos los polinomios, la clave codificada y los valores de cada intento.
- **Claves derivadas:** los intermedios de HKDF y HMAC, la clave que protege una clave secreta guardada y, desde 1.9, los 64 MiB que Argon2id usa para derivarla.
- **Objetos de hash y cifrado:** el estado de SHA3 y SHAKE, y las claves expandidas de AES.
- **`KeyPair` y `SigningKey`:** la copia nativa de la clave secreta, cuando Python destruye el objeto.
- **La pila**, desde 1.11: los 16 KiB que quedan por debajo de cada operación, donde el compilador deja copias al mover un valor. Nuestras pruebas buscan allí claves, semillas y contraseñas después de cada operación, y no encuentran ninguna en Linux x86-64 ni ARM64. Hasta la 1.10 quedaban copias de las claves de AES.

**No es un borrado completo.** Esto puede seguir en memoria hasta que otra cosa lo sobrescriba:

- **`bytes` de Python:** son inmutables y no se pueden limpiar. Incluye lo que devuelven `KeyPair.secret_key`, `load_secret_key` y `MlKem`, y sus contraseñas.
- **Registros del procesador:** no se limpian, y el sistema operativo puede guardarlos en memoria.
- **Plaintext:** el core no limpia los buffers que lo contienen.
- **Fuera del proceso:** swap, volcados de memoria e imágenes de hibernación.

Eliminar un objeto `bytes` o salir de `with AegisCipher()` no garantiza su borrado.

El context manager del cipher solo lo marca como activo. No borra claves del llamador, plaintext ni el estado Rust de un generador de streaming suspendido. Consulte [Context Manager](/es/api-reference/context-manager/).

## Protección contra Overflow de Enteros

El perfil release de Cargo establece `overflow-checks = true`, conservando las comprobaciones de overflow para operaciones ordinarias de enteros. Las operaciones wrapping explícitas evitan esas comprobaciones y deben revisarse por separado; esta opción no demuestra por sí sola la corrección aritmética.

## Limitaciones Conocidas

:::caution[Sin Forward Secrecy por Default]
Si una clave secreta es comprometida, **todos los payloads cifrados con esa clave quedan comprometidos**. Esto es inherente a cualquier mecanismo de intercambio de claves estático.

**Reducción de riesgo:** Use claves independientes por sesión o mensaje y evite conservar claves obsoletas. `EphemeralSession.close()` marca la sesión como cerrada y descarta su referencia al keypair; no garantiza su borrado físico. Forward secrecy requiere además un protocolo autenticado adecuado y la eliminación segura de claves anteriores. El helper de sesión por sí solo no ofrece esa garantía.
:::

:::caution[Copias de una clave secreta guardada]
Quien copie el archivo de una clave cifrada puede probar contraseñas sin límite en sus propios equipos. Argon2id hace cada intento más lento, no imposible. Los archivos guardados con 1.8 o antes usan HKDF, que es muy rápido, y [cambiar la contraseña](/es/api-reference/key-serialization/#change_secret_key_password) no afecta a las copias que ya existen.
:::

Las claves públicas deben obtenerse mediante un canal confiable o autenticado. Cualquiera con una clave pública puede cifrar para su titular; verificar AES-GCM no demuestra la identidad del emisor. Desde la 1.12 lo hace [`encrypt_signed`](/es/api-reference/signatures/), si obtuvo la clave pública de firma del emisor por un canal de confianza. AegisQ no proporciona protección contra replay, privacidad de metadatos ni una política de almacenamiento de claves persistentes.

### Contraste del Comportamiento de Errores

Entender cómo se propagan los errores a través del sistema híbrido KEM-DEM es crítico para la seguridad:

| Escenario | ML-KEM Decaps | AES-GCM Decrypt |
|-----------|---------------|-----------------|
| Contenido de capsule inválido, tamaño correcto | Retorna K pseudoaleatoria | Se espera que falle la verificación del tag |
| Tamaño incorrecto de clave/capsule o paquete demasiado corto | Error estructural (`InvalidParameterError`) | No se alcanza |
| Capsule correcta, clave AES incorrecta | N/A (la clave se deriva de la capsule) | Error: `DecryptionError` |
| Auth tag no coincide (payload manipulado) | N/A | Error: `DecryptionError` |
| Paquete firmado y `decrypt`, o al revés | Retorna shared secret | Error: `DecryptionError` |
| Todo correcto | Retorna shared secret | Retorna plaintext |

Los fallos de autenticación de AES-GCM se manifiestan como `DecryptionError`, sin una señal independiente de validez de la capsule. Los errores estructurales siguen siendo distintos. Estos mecanismos no sustituyen la revisión del protocolo ni una auditoría de seguridad independiente.

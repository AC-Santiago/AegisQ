# ADR 0005 · Firma del remitente con ML-DSA

- **Estado:** Santiago aprobó el hito y su publicación el 1 ene 2027 (OWNER-DEC-058). El diseño es el de este documento.
- **Fecha:** 2027-01-02. Base: `c628fb1` (1.12.0-rc1).

## Contexto

Cualquiera que tenga la clave pública de una persona puede cifrarle un mensaje. El paquete no dice quién lo envió, y hasta la 1.11 la documentación pide resolverlo fuera de AegisQ.

ML-DSA (FIPS 204) es la firma poscuántica del NIST. Sirve para dos cosas: firmar datos que no se cifran, y saber quién envió un paquete cifrado.

## Decisiones

| Tema | Decisión | Alternativa | Coste de la decisión |
|---|---|---|---|
| Código | Propio, en `mldsa/`, sin dependencias nuevas | El crate `ml-dsa`. Tampoco tiene auditoría, y sería una dependencia nueva del core | Lo mantenemos y lo revisamos nosotros |
| Claves | De un tipo distinto a las de ML-KEM | Un solo tipo para firmar y descifrar. Mezclaría dos usos | La persona guarda dos claves |
| Nivel por defecto | ML-DSA-65, la pareja de ML-KEM-768 | ML-DSA-44: firmas de 2420 bytes y no de 3309 | 889 bytes más por firma |
| Azar al firmar | Siempre, 32 bytes nuevos del sistema | La variante determinista. Ayuda a quien provoca fallos en el procesador | Firmar dos veces lo mismo da firmas distintas |
| Firma no válida | Error `InvalidSignature` (`SignatureError` en Python) | Devolver `false`. Es fácil no mirarlo | Un error nuevo |
| Lo que se guarda | La semilla de 32 bytes | La clave completa, entre 2560 y 4896 bytes | Hay que generarla otra vez al abrirla: menos de 0,3 ms |
| HashML-DSA | No está | Añadirlo. Su uso es firmar sin tener el mensaje | El mensaje se firma entero, en memoria |

## Clave guardada

El formato v2 del [ADR 0003](0003-password-key-format.md), con la semilla en lugar de la clave. Los identificadores de nivel nuevos son 3 (ML-DSA-44), 4 (65) y 5 (87). Las etiquetas del texto son `ENCRYPTED ML-DSA PRIVATE KEY` y `ML-DSA PUBLIC KEY`.

Una clave de un tipo no se abre como si fuera del otro, aunque alguien cambie la etiqueta. Las versiones hasta la 1.11 rechazan las de firma.

## Paquete firmado

Tiene la forma del paquete de siempre. Cambian dos cosas:

```text
contenido cifrado   firma | mensaje
datos asociados     "aegisq-signed-package-v1"

firma = ML-DSA.Sign(clave del remitente,
                    SHA3-256(clave pública del destinatario) | mensaje,
                    contexto "aegisq-signed-package-v1")
```

- **La firma va cifrada.** Solo el destinatario sabe quién envió el paquete.
- **Cubre la clave del destinatario.** Sin eso, quien recibe un mensaje firmado podría cifrarlo para otra persona, que lo creería escrito para ella.
- **Los datos asociados son distintos.** Así `decrypt` falla en lugar de devolver la firma como parte del mensaje, y `decrypt_verified` no acepta un paquete sin firma.

El paquete de siempre y el stream no cambian.

## Saltos que dependen de secretos

`secret-branches.yml` los busca en el código compilado. Al firmar quedan estos, que la especificación de Dilithium (3.1, sección 5.5) permite:

- **Descartar un intento.** FIPS 204 elige los límites para que la probabilidad no dependa de la clave.
- **El reto `c`.** Si el intento vale, está en la firma. Si se descarta, es el hash de un valor que nadie puede adivinar.
- **Los valores que se descartan al generar la clave.** No dicen nada de los que se usan.

La prueba encontró uno que no se permite: con ML-DSA-44, rustc 1.101 convertía una máscara de `decompose` en un salto. Se corrigió antes de publicar.

## Comprobaciones

- Los 480 vectores del NIST sin HashML-DSA, y los 27 casos en los que firmar descarta intentos por cada motivo o más de 64 veces.
- El redondeo, comparado con la norma para los 8 380 417 valores posibles.
- 600 firmas en cada sentido con OpenSSL 4.1.1, a mano.
- Claves y semillas no quedan en la pila ni en la memoria liberada.

## Queda fuera

- Streams firmados. Una firma al final no evita que se use antes lo ya descifrado.
- Detectar mensajes repetidos. La aplicación debe poner una fecha o un número.
- Saber de quién es una clave. Debe llegar por un canal de confianza.
- La CLI. Irá en su siguiente versión.

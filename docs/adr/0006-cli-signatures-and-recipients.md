# ADR 0006 · La CLI firma, verifica y cifra para varias personas

- **Estado:** Santiago pidió la CLI 0.4 el 2 ene 2027. El diseño es el de este documento. Publicarla necesita otro permiso.
- **Fecha:** 2027-01-02. Base: `00e0286` (1.13.0-rc1).

## Contexto

La 1.12 trajo las firmas ML-DSA ([ADR 0005](0005-sender-signature.md)), pero no a la CLI, que cifra con streams y no con paquetes. Además, para enviar un archivo a tres personas hay que ejecutar `encrypt` tres veces.

## Órdenes

```text
aegisq keygen --sign -o beto [--level 65]       beto.sign.key y beto.sign.pub
aegisq sign   -k beto.sign.key ARCHIVO          ARCHIVO.sig
aegisq verify -s beto.sign.pub ARCHIVO          código 0 si es válida, 3 si no
aegisq encrypt -r ana.pub -r luis.pub ARCHIVO   ana-ARCHIVO.aegisq y luis-ARCHIVO.aegisq
```

`inspect` y `passwd` aceptan también las claves de firma.

## Decisiones

| Tema | Decisión | Alternativa | Coste de la decisión |
|---|---|---|---|
| Dónde va la firma | En un archivo aparte, con los bytes que da `sign` en Python | Dentro del stream. Sería un formato nuevo, y una firma al final no evita que se use antes lo ya descifrado | Hay que enviar dos archivos |
| Qué se firma | El archivo que indique la persona. La guía recomienda el `.aegisq` | Firmar siempre el original. Una firma a la vista permite comprobar si alguien ha adivinado el contenido | Quien intercepta el archivo puede quitar la firma y poner la suya |
| Contexto | `aegisq-file-v1`, fijo | Vacío. Una firma hecha para otra cosa, como un inicio de sesión, valdría para un archivo | En Python hay que indicarlo |
| Archivos grandes | Se leen enteros en memoria | Firmar un hash, que da otra firma, o esperar a que el SDK acepte partes | Hace falta tanta memoria como ocupa el archivo. Cuando el SDK acepte partes, las firmas serán las mismas |
| Nombre de las claves de firma | `.sign.key` y `.sign.pub` | `.key` y `.pub`. `keygen --sign --force` podría borrar la clave que descifra | Un nombre más largo |
| Varias personas | Un archivo por clave, con el formato de siempre | Un solo archivo con varias claves dentro. Ocupa menos, pero es un formato nuevo para Python, Rust y la CLI, y otra cosa que revisar | El espacio se multiplica por el número de personas |
| Si falla una persona | No se crea ningún archivo | Crear los demás. Obliga a mirar cuáles faltan | Ninguno |

Ningún formato cambia, y todo lo que escriben las versiones anteriores se abre igual. Con un solo `-r`, el nombre, la salida y el JSON son los de siempre.

## JSON nuevo

```text
keygen --sign       {"type":"signing-key-pair","level":65,"fingerprint":"…"}
sign                {"type":"signature","bytes":3309,"signer":"…"}
verify              {"type":"verified-signature","signer":"…"}
encrypt, varios -r  {"type":"encrypted-streams","files":[{"bytes":…,"recipient":"…"},…]}
inspect             {"type":"verifying-key","level":65,"fingerprint":"…"}
                    {"type":"encrypted-signing-key","verified":false}
```

`files` sigue el orden de las opciones `-r`. El SDK no dice el nivel de una clave de firma cifrada sin su contraseña, así que `inspect` no lo muestra.

## Queda fuera

- Elegir el contexto, y que `decrypt` compruebe la firma.
- Un archivo para varias personas a la vez.
- Firmar un archivo que no cabe en memoria.

---
title: Context Manager
description: AegisCipher como context manager — qué hace `with` y qué no hace.
sidebar:
  badge:
    text: v1.4.0
    variant: tip
---

[`AegisCipher`](/es/api-reference/aegiscipher/) implementa el **protocolo de context manager** de Python (`__enter__` / `__exit__`). El bloque `with` solo marca el cipher como activo, y `repr` lo muestra. No es necesario para cifrar ni descifrar.

El core de Rust limpia sus secretos al liberarlos, con `with` o sin él. Los generadores de streaming conservan estado nativo durante la iteración.

:::caution[No es un límite de borrado de secretos]
Salir del bloque no borra el `KeyPair` generado, los bytes `secret_key` del llamador, el plaintext ni un generador de streaming suspendido. Tampoco cierra el cipher ni impide nuevas llamadas. Consulte los límites de limpieza en el [modelo de seguridad](/es/internals/security-model/).
:::

## Uso Básico

```python
from aegisq import AegisCipher

with AegisCipher() as cipher:
    keypair = cipher.generate_keypair()
    package = cipher.encrypt(b"hola", keypair.public_key)
    plaintext = cipher.decrypt(package, keypair.secret_key)
# Al salir, el cipher queda inactivo. Las excepciones se propagan normalmente.
```

La sentencia `with`:

1. Llama a `__enter__()` — marca la sesión como activa y retorna `self`
2. Ejecuta el cuerpo
3. Llama a `__exit__(exc_type, exc_val, exc_tb)` — marca la sesión como inactiva y deja que las excepciones se propaguen

## Comportamiento

| Aspecto | Garantía |
|---------|----------|
| Excepciones | **No se suprimen** — `__exit__` retorna `False`, así que cualquier error dentro del bloque se propaga al llamador |
| Idempotencia | Llamar a `__exit__` más de una vez es seguro |
| Uso anidado | Se puede reentrar en la misma instancia; la salida interior la marca como inactiva |

## `__repr__`

`AegisCipher.__repr__` incluye el estado de la sesión:

```python
>>> cipher = AegisCipher()
>>> repr(cipher)
'AegisCipher(level=SecurityLevel.ML_KEM_768, inactive)'

>>> with cipher:
...     repr(cipher)
...
'AegisCipher(level=SecurityLevel.ML_KEM_768, active)'
```

Esto facilita verificar en logs y `print()` que el cipher está actualmente dentro de una sesión.

## Hook Interno: `_register_session_buffer`

**Retirado en 1.10**, junto con `_zeroize_session`. Era una lista interna de buffers que se sobrescribían al salir, pero ningún método de AegisQ añadía ninguno, así que no protegía nada.

Si su código lo llamaba, sobrescriba su propio `bytearray` cuando termine de usarlo:

```python
secret = bytearray(b"secreto temporal")
try:
    print(len(secret))  # úselo aquí
finally:
    secret[:] = bytes(len(secret))
```

## ¿Cuándo Importa?

### Comportamiento actual

`with AegisCipher() as cipher:` solo cambia el estado que muestra `repr`. No cambia el resultado criptográfico ni borra material del llamador. Para descartar una clave secreta temporal al terminar un bloque, use [`EphemeralSession`](/es/api-reference/ephemeral-session/).

### APIs de Sesión Futuras

Esta página solo describe el comportamiento actual. No es una promesa sobre sesiones futuras.

## Ejemplo Completo con Manejo de Errores

```python
from aegisq import AegisCipher, AegisQError, DecryptionError

cipher = AegisCipher()

# Fuera del with: cipher está "inactive"
print(repr(cipher))  # AegisCipher(level=..., inactive)

try:
    with cipher:  # entra a la sesión
        print(repr(cipher))  # AegisCipher(level=..., active)
        keypair = cipher.generate_keypair()
        package = cipher.encrypt(b"ultra secreto", keypair.public_key)
        plaintext = cipher.decrypt(package, keypair.secret_key)
except DecryptionError:
    print("falló el descifrado — contexto finalizado")
except AegisQError:
    print("otro error de AegisQ — contexto finalizado")

# Fuera del with: cipher vuelve a "inactive"
print(repr(cipher))  # AegisCipher(level=..., inactive)
```

## Ver También

- [`AegisCipher`](/es/api-reference/aegiscipher/) — clase principal, ahora con `__enter__` / `__exit__`
- [`EphemeralSession`](/es/api-reference/ephemeral-session/) — cierra la sesión y descarta la referencia al keypair
- [Modelo de Seguridad](/es/internals/security-model/) — mecanismos y límites de limpieza

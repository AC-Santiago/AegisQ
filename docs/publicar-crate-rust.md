# Publicar el crate `aegisq`

Publicar en crates.io requiere el permiso de Santiago para esa versión. Una versión
publicada **no se puede borrar ni sustituir**: solo retirar con `cargo yank`. Eso impide
que proyectos nuevos la elijan, pero quien ya la tiene en su `Cargo.lock` la sigue
descargando, y su código sigue siendo público.

El nombre también es definitivo: quedó reservado con la primera publicación, 1.7.0-rc1.

## Orden

El crate va **después** de PyPI y desde el mismo commit etiquetado, porque es el paso
que no admite corrección. crates.io no tiene un sitio de pruebas como TestPyPI: la
candidata se publica en el registro real. Cargo no la elige si no se pide con su sufijo
`-rc`.

| | Candidata | Final |
|---|---|---|
| Antes | El tag `vX.Y.ZrcN` terminó bien en TestPyPI | El tag `vX.Y.Z` terminó bien en PyPI y en GitHub |
| Se publica desde | El commit de ese tag | El commit de ese tag |
| Versión del crate | `X.Y.Z-rcN` | `X.Y.Z` |
| Después | Probarla antes de etiquetar la final | Anunciarla |

Si cambia algo del crate después de la candidata, hace falta otra candidata.

1.8.0 salió sin candidata en crates.io: se probó el archivo `.crate` ya empaquetado, igual
que el código del tag, y el paquete fuente de Python coincidía con el de la candidata.

La CLI, `aegisq-cli`, tiene su propia versión y va **después** del crate, porque necesita
esa versión en crates.io. Se publica desde `crates/aegisq-cli`, con `cargo publish --locked`
y, antes, con `--dry-run`. Después, la etiqueta `cli-vX.Y.Z` en la punta de `main` crea las
descargas para Linux, macOS y Windows.

## Comprobar

Desde un checkout limpio del tag, en la raíz del repositorio:

```bash
git status --porcelain            # sin salida
git describe --exact-match        # el tag que toca
cargo package -p aegisq --locked  # empaqueta y compila lo empaquetado
cargo package -p aegisq --list    # solo src, README, LICENSE y archivos de Cargo
cargo publish -p aegisq --locked --dry-run  # además consulta crates.io
```

La CI de ese commit debe estar en verde, incluidos `Rust (MSRV)`, `memcheck` y una
ejecución manual reciente de `Latest compatible dependencies`.

## Publicar

La cuenta de crates.io necesita un correo verificado, en `Account Settings`. Sin él, la
subida falla con un error 400.

Lo hace Santiago, o alguien con su permiso expreso. El token se crea en crates.io con
caducidad corta, limitado al crate `aegisq` y con alcance `publish-update` (la primera
publicación usó `publish-new`). Si ya caducó, se crea otro. No se escribe en el chat, en
el repositorio ni en la línea de comandos: `cargo login` lo pide por la entrada estándar.

```bash
cargo login
cargo publish -p aegisq --locked
cargo logout
```

Después se revoca el token en crates.io. `aegisq-pyo3` tiene `publish = false` y no se
publica nunca.

## Verificar

1. La página de crates.io muestra la versión, el README y la licencia.
2. docs.rs termina de generar la documentación y no muestra `hazmat`. Tarda entre uno y
   dos minutos. Mientras tanto responde 404, o `"doc_status": false` en
   `https://docs.rs/crate/aegisq/X.Y.Z/status.json`: no es un fallo, hay que esperar.
3. En un proyecto nuevo, `cargo add aegisq@X.Y.Z` y el primer ejemplo del README
   compilan y funcionan. Para una candidata, con el sufijo `-rcN`.
4. Un archivo cifrado con ese proyecto se descifra con el paquete de PyPI de la misma
   versión, y al revés.

## Si algo falla

- **Antes de que `cargo publish` suba el paquete:** no se ha publicado nada. Corregir y
  repetir.
- **La subida da un error 400:** comprobar que el correo de la cuenta está verificado, y
  repetir.
- **`cargo publish` se corta o agota la espera:** mirar en crates.io si la versión
  existe antes de repetir. Si existe, seguir con la verificación.
- **La versión publicada tiene un fallo:** retirarla con
  `cargo yank --version X.Y.Z aegisq` y publicar otra. No se puede reutilizar el número.
  Si es de seguridad, seguir `SECURITY.md`; un yank no avisa a quien ya la usa.
- **Falla solo docs.rs:** el crate funciona. Se corrige en la siguiente versión.
- **Se publicó un token o un secreto:** revocarlo de inmediato. Un yank no lo borra.
- **PyPI falló y el crate no se ha publicado:** no publicar el crate hasta resolverlo.

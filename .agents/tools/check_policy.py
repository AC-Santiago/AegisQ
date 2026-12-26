"""Verifica enlaces, frontmatter e inventario local v2 (SHA-256) sin red."""

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path
from urllib.parse import unquote, urlsplit

INDEX = Path(".agents/skills/index.md")
LOCK = Path("skills-lock.json")
ID = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")
LINK = re.compile(r"(?<!!)\[[^\]\n]+\]\(([^)\s]+)\)")


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"clave JSON duplicada: {key}")
        result[key] = value
    return result


def allowed_path(root, path):
    return path.resolve().is_relative_to(root)


def read_utf8(path, label):
    try:
        return path.read_bytes().decode("utf-8")
    except UnicodeDecodeError:
        raise ValueError(f"{label}: contenido no válido UTF-8") from None


def read_doc(root, path):
    candidate = root / path
    label = candidate.relative_to(root).as_posix()
    if not allowed_path(root, candidate) or not candidate.is_file():
        raise ValueError(f"{label}: documento ausente o fuera del repositorio")
    # Preserve read_text's universal-newline behavior for Markdown parsing only.
    return read_utf8(candidate, label).replace("\r\n", "\n").replace("\r", "\n")


def read_lock(root):
    try:
        lock = json.loads(read_doc(root, LOCK), object_pairs_hook=unique_object)
    except RecursionError:
        raise ValueError("skills-lock.json: JSON demasiado profundo") from None
    # A fixed bound also applies on Python versions with iterative JSON decoders.
    pending = [(lock, 1)]
    while pending:
        value, depth = pending.pop()
        if isinstance(value, (dict, list)):
            if depth > 100:
                raise ValueError("skills-lock.json: JSON demasiado profundo")
            children = value.values() if isinstance(value, dict) else value
            pending.extend((child, depth + 1) for child in children)
    return lock


def prose(doc):
    """Skip fenced examples; check the ordinary Markdown used by these docs."""
    fence = None
    visible = re.sub(r"<!--.*?(?:-->|\Z)", "", doc, flags=re.S)
    for line in visible.splitlines():
        marker = re.match(r"^ {0,3}(`{3,}|~{3,})(.*)$", line)
        if fence:
            if marker and marker[1].startswith(fence) and not marker[2].strip():
                fence = None
        elif marker:
            fence = marker[1]
        else:
            yield line


def relative_links(root, path, doc):
    for line in prose(doc):
        for raw in LINK.findall(re.sub(r"`[^`]*`", "", line)):
            url = urlsplit(raw)
            if url.scheme or url.netloc:
                continue
            target = root / path.parent / unquote(url.path) if url.path else root / path
            if allowed_path(root, target) and target.exists():
                # Non-Markdown fragments belong to the destination's format;
                # only existence is checked, never fragment validity.
                if not url.fragment or (target.is_file() and target.suffix != ".md"):
                    continue
                if target.is_file() and target.suffix == ".md":
                    headings = re.findall(
                        r"^#{1,6}\s+(.+)$",
                        "\n".join(prose(read_doc(root, target))),
                        re.M,
                    )
                    slugs = {
                        re.sub(r"[^\w -]", "", h.lower()).replace(" ", "-")
                        for h in headings
                    }
                    if unquote(url.fragment) in slugs:
                        continue
            yield f"{path.as_posix()}: enlace no válido: {raw}"


def frontmatter(name, doc):
    """Validate the flat, single-line Agent Skills frontmatter in this project."""
    parts = doc.split("\n---\n", 1)
    if len(parts) != 2 or not parts[0].startswith("---\n"):
        return "frontmatter ausente o incompleto"
    fields = {}
    for line in parts[0].splitlines()[1:]:
        item = re.fullmatch(r"([a-z][a-z0-9_-]*): +(.+)", line)
        if not item or item[1] in fields:
            return "campo de frontmatter mal formado o duplicado"
        fields[item[1]] = item[2].strip()
    if fields.get("name") != name:
        return f"name no coincide con {name}"
    description = fields.get("description", "")
    if description[:1] in ('"', "'"):
        if len(description) < 2 or description[-1] != description[0]:
            return "description sin cierre de comillas"
        description = description[1:-1].strip()
    elif description and (": " in description or description[0] in "[{>&*|!#"):
        return "description debe ser un escalar de texto"
    if not 1 <= len(description) <= 1024:
        return "description ausente o fuera de longitud"
    return None


def skill_encoding(folder, relative=None):
    """Local v2: UTF-8 compact JSON of sorted [POSIX path, UTF-8 text] records."""
    records = []
    paths = sorted(folder.rglob("*"), key=lambda p: p.relative_to(folder).as_posix())
    for path in paths:
        name = path.relative_to(folder)
        label = ((relative / name) if relative is not None else name).as_posix()
        if path.is_symlink():
            raise ValueError(f"{label}: enlace simbólico no admitido")
        if path.is_file():
            records.append([name.as_posix(), read_utf8(path, label)])
    return json.dumps(records, ensure_ascii=False, separators=(",", ":")).encode(
        "utf-8"
    )


def skill_hash(folder, relative=None):
    return hashlib.sha256(skill_encoding(folder, relative)).hexdigest()


def provenance(root, name, entry, local):
    path = entry.get("skillPath")
    source = entry.get("source")
    if not isinstance(source, str) or not source.strip() or not entry.get("license"):
        return f"procedencia o licencia ausente para {name}"
    if local:
        if path != f".agents/skills/{name}/SKILL.md":
            return f"ruta local incoherente para {name}"
    else:
        if not re.fullmatch("[0-9a-f]{40}", str(entry.get("revision", ""))):
            return f"revisión upstream no fijada para {name}"
        if (
            entry.get("sourceType") != "github"
            or not re.fullmatch(r"[\w.-]+/[\w.-]+", source)
            or not isinstance(path, str)
            or not path.endswith(f"/{name}/SKILL.md")
        ):
            return f"fuente upstream incoherente para {name}"
        notice = entry.get("licenseNotice")
        notice_digest = entry.get("licenseNoticeSha256")
        expected = f".agents/licenses/{name}.txt"
        target = root / expected
        if (
            notice != expected
            or not allowed_path(root, target)
            or target.is_symlink()
            or not target.is_file()
            or not target.stat().st_size
            or not isinstance(notice_digest, str)
            or not re.fullmatch(r"[0-9a-f]{64}", notice_digest)
            or hashlib.sha256(target.read_bytes()).hexdigest() != notice_digest
        ):
            return f"aviso de licencia no válido para {name}"
    return None


def verify(root):
    index = read_doc(root, INDEX)
    index_entries = "\n".join(
        re.sub(r"`[^`]*`", "", line)
        for line in prose(index)
        if line.lstrip().startswith("|")
    )
    for path in (Path("AGENTS.md"), Path(".agents/maintenance.md"), INDEX):
        yield from relative_links(
            root, path, index if path == INDEX else read_doc(root, path)
        )
    lock = read_lock(root)
    if (
        not isinstance(lock, dict)
        or type(lock.get("version")) is not int
        or lock["version"] != 2
        or not all(isinstance(lock.get(key), dict) for key in ("skills", "localSkills"))
    ):
        yield "skills-lock.json: esquema local v2 no válido"
        return
    upstream, local = lock["skills"], lock["localSkills"]
    for name in sorted(upstream.keys() & local.keys()):
        yield f"skills-lock.json: ID duplicado: {name}"
    base = root / INDEX.parent
    names = {p.name for p in base.iterdir() if p.is_dir()}
    for name in sorted(names | upstream.keys() | local.keys()):
        relative = INDEX.parent / name / "SKILL.md"
        if name not in names:
            yield f"skills-lock.json: skill canónica ausente para {name}"
            continue
        if len(name) > 64 or not ID.fullmatch(name):
            yield f"{relative.as_posix()}: ID no válido"
            continue
        if (root / relative.parent).is_symlink():
            yield f"{relative.as_posix()}: directorio canónico simbólico"
            continue
        doc = read_doc(root, relative)
        error = frontmatter(name, doc)
        if error:
            yield f"{relative.as_posix()}: {error}"
            continue
        expected_link = f"[{name}]({name}/SKILL.md)"
        count = index_entries.count(expected_link)
        if count != 1:
            problem = "no indexa" if count == 0 else "indexa dos o más veces"
            yield f"{INDEX.as_posix()}: {problem} {name}"
        yield from relative_links(root, relative, doc)
        entry = local.get(name, upstream.get(name))
        if not isinstance(entry, dict):
            yield f"skills-lock.json: entrada ausente o inválida para {name}"
            continue
        error = provenance(root, name, entry, name in local)
        if error:
            yield f"skills-lock.json: {error}"
        elif entry.get("computedHash") != skill_hash(
            root / relative.parent, relative.parent
        ):
            yield f"skills-lock.json: hash local distinto para {name}"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--root",
        type=Path,
        default=Path(__file__).resolve().parents[2],
        help="raíz del repositorio (por defecto, la de este script)",
    )
    root = parser.parse_args().root.resolve()
    try:
        errors = list(verify(root))
    except (OSError, ValueError) as error:
        errors = [str(error)]
    if errors:
        print("\n".join(errors), file=sys.stderr)
        return 1
    print(
        f"Política local: {len(list((root / INDEX.parent).glob('*/SKILL.md')))} skills verificadas."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())

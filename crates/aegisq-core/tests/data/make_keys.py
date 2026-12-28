"""Creates keys/: encrypted keys for tests. They protect nothing: the seeds are public.

    uv run crates/aegisq-core/tests/data/make_keys.py

v1-VERSION-LEVEL.key: written by the published package. The salt is random, so running this
again changes the files. empty-VERSION.key: the same, with an empty password, which Python
accepted up to 1.9. v2-LEVEL.key: written here, with argon2-cffi (the reference C code)
and cryptography, from the table of docs/adr/0003-password-key-format.md.
"""

import base64
import subprocess
import sys
from pathlib import Path

KEYS = Path(__file__).parent / "keys"
D, Z = bytes(range(32)), bytes(range(32, 64))
PASSWORD = "contraseña de prueba".encode()
LEVELS = ("512", "768", "1024")
NOTE = "Test data, not a real key. Created by make_keys.py.\n"


def keypairs():
    from aegisq import SecurityLevel
    from aegisq._aegisq_core import generate_keypair_deterministic

    for name in LEVELS:
        yield (
            name,
            generate_keypair_deterministic(
                D, Z, getattr(SecurityLevel, f"ML_KEM_{name}")
            ),
        )


def v1(version):
    for name, pair in keypairs():
        text = NOTE + pair.export_secret_key_pem(PASSWORD)
        (KEYS / f"v1-{version}-{name}.key").write_text(text)


def empty(version):
    _, pair = next(keypairs())
    text = NOTE + pair.export_secret_key_pem(b"")
    (KEYS / f"empty-{version}.key").write_text(text)


def v2():
    from argon2.low_level import Type, hash_secret_raw
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    for level_id, (name, pair) in enumerate(keypairs()):
        salt, nonce = bytes([0xA0 + level_id] * 16), bytes([0xB0 + level_id] * 12)
        header = (
            b"AQPK"
            + bytes([2, level_id])
            + (65536).to_bytes(4, "big")
            + bytes([3, 1])
            + salt
        )
        key = hash_secret_raw(PASSWORD, salt, 3, 65536, 1, 32, Type.ID, 0x13)
        blob = header + nonce + AESGCM(key).encrypt(nonce, pair.secret_key, header)
        body = base64.b64encode(blob).decode()
        lines = [body[i : i + 64] for i in range(0, len(body), 64)]
        label = "ENCRYPTED ML-KEM PRIVATE KEY-----"
        text = "\n".join([f"{NOTE}-----BEGIN {label}", *lines, f"-----END {label}\n"])
        (KEYS / f"v2-{name}.key").write_text(text)


if __name__ == "__main__":
    if len(sys.argv) == 3:
        empty(sys.argv[1])
    elif len(sys.argv) == 2:
        v2() if sys.argv[1] == "v2" else v1(sys.argv[1])
    else:
        KEYS.mkdir(exist_ok=True)
        run = ["uv", "run", "-q", "--no-project", "--python", "3.12"]
        for version in ("1.5.1", "1.6.0", "1.7.0", "1.8.0"):
            package = ["--with", f"aegisq-pqc=={version}"]
            subprocess.run([*run, *package, "python", __file__, version], check=True)
        for version in ("1.8.0", "1.9.1"):
            with_empty = ["--with", f"aegisq-pqc=={version}", "python", __file__]
            subprocess.run([*run, *with_empty, version, "empty"], check=True)
        package += ["--with", "argon2-cffi==25.1.0", "--with", "cryptography==46.0.3"]
        subprocess.run([*run, *package, "python", __file__, "v2"], check=True)

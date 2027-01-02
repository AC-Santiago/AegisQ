#!/usr/bin/env python3
"""Fail if compiled Rust code branches on a secret, or uses one as an address.

Runs crates/aegisq-core/examples/secret_branches.rs under Valgrind memcheck, which
treats the secrets as undefined memory. It covers one compiler, x86-64 and these
operations. Passing does not prove that the code runs in constant time.

Usage: check-secret-branches.py BINARY [--valgrind PATH]
"""

import argparse
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path

OPERATIONS = (
    "encaps", "decaps", "reject", "decrypt", "unwrap", "signing key", "sign"
)
LEVELS = ("0", "1", "2")

# (file, exact source line) -> why the branch is acceptable. Matching the text of the
# line, not its number or function, makes any change to it need a new justification.
ALLOWED = {
    ("field.rs", "let r = (a - t * Q as u32) as u16;"): (
        "overflow check that ends in a panic; never taken for a < Q*Q"
    ),
    ("lib.rs", "let mask = -(choice.unwrap_u8() as to_signed_int!($t)) as $t;"): (
        "subtle: overflow check that ends in a panic; never taken, choice is 0 or 1"
    ),
    ("lib.rs", "if expected_tag[..TagSize::to_usize()].ct_eq(tag).into() {"): (
        "aes-gcm: whether the tag is valid is the public result of decrypting"
    ),
    ("kem.rs", "if !bool::from(hash_h(ek).ct_eq(&rest[..32])) {"): (
        "FIPS 203 7.3 check of a public key and its hash; the result is a public error"
    ),
    # ML-DSA. docs/adr/0005-sender-signature.md explains them.
    ("sample.rs", "if value < Q {"): "the matrix A comes from rho, in the public key",
    ("sample.rs", "if half < limit {"): (
        "tells which values were discarded, and nothing about the ones that are used"
    ),
    ("sample.rs", "while usize::from(position[0]) > i {"): (
        "the challenge: public, or a hash that nobody can link to the key"
    ),
    ("sample.rs", "challenge.0[i] = challenge.0[j];"): "the challenge, as above",
    ("mod.rs", "if rejected {"): (
        "whether an attempt is discarded does not depend on the key, by design"
    ),
    ("mod.rs", "if too_large | (ones > p.omega as u32) {"): "as above",
    ("encode.rs", "if *bit == 1 {"): "the hint is part of the signature",
}


def reports(valgrind: str, binary: str, operation: str, level: str) -> list[tuple]:
    with tempfile.TemporaryDirectory() as directory:
        output = Path(directory) / "memcheck.xml"
        run = subprocess.run(
            [valgrind, "-q", "--error-limit=no", "--read-inline-info=yes",
             "--leak-check=no", "--xml=yes", f"--xml-file={output}",
             binary, operation, level],
            capture_output=True, text=True, timeout=300,
        )
        if run.returncode != 0 or not run.stdout.endswith("done\n"):
            sys.exit(f"{operation} {level} did not finish:\n{run.stdout}{run.stderr}")
        errors = ET.parse(output).getroot().findall("error")
    found = []
    for error in errors:
        frames = error.find("stack").findall("frame")
        # Frames that share the first address are functions inlined at that point.
        inlined = [f for f in frames if f.findtext("ip") == frames[0].findtext("ip")]
        frame = inlined[0]
        name = frame.findtext("file", "")
        # libc has no debug information here. Its `free` reads bytes of the block.
        if not any(f.findtext("file", "").endswith(".rs") for f in inlined):
            continue
        number = int(frame.findtext("line", "0"))
        path = Path(frame.findtext("dir", "")) / name
        source = "<source not found>"
        if number and path.is_file():
            source = path.read_text().splitlines()[number - 1].strip()
        chain = " <- ".join(f.findtext("fn", "?")[:80] for f in inlined[:4])
        found.append((path.name, source, f"{path}:{number} in {chain}"))
    return found


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("binary")
    parser.add_argument("--valgrind", default="valgrind")
    options = parser.parse_args()

    if not reports(options.valgrind, options.binary, "control", "0"):
        sys.exit("the control branch was not reported: the check cannot detect anything")

    failures, used = {}, set()
    for operation in OPERATIONS:
        for level in LEVELS:
            for name, source, where in reports(
                options.valgrind, options.binary, operation, level
            ):
                if (name, source) in ALLOWED:
                    used.add((name, source))
                else:
                    failures.setdefault((where, source), set()).add(operation)
    for (where, source), operations in sorted(failures.items()):
        print(f"FAIL {', '.join(sorted(operations))}: {where}\n     {source}")
    for name, source in ALLOWED.keys() - used:
        print(f"note: allowed line not reported, consider removing it: {name}: {source}")
    if failures:
        sys.exit(f"{len(failures)} secret-dependent branches or addresses not allowed")
    print(f"ok: {len(OPERATIONS) * len(LEVELS)} runs, only allowed branches")


if __name__ == "__main__":
    main()

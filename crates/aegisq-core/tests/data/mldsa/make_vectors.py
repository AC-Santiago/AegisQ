"""Writes acvp.txt from the ML-DSA vectors of the NIST.

Source: https://github.com/usnistgov/ACVP-Server, commit
3adf0837732eab0f801b387692b2db2166687208, gen-val/json-files/ML-DSA-*-FIPS204.

    python3 -I make_vectors.py KEYGEN.json SIGGEN.json SIGVER.json > acvp.txt

The arguments are the three files internalProjection.json. Only HashML-DSA is left out,
which AegisQ does not have. Keys and signatures that the test has to produce are kept as
their SHA3-256, which checks the same and takes less space. Fields, separated by spaces:

    keygen LEVEL SEED HASH_PK HASH_SK
    sign   LEVEL INTERFACE MESSAGE CONTEXT SK RND HASH_SIGNATURE
    verify LEVEL INTERFACE MESSAGE CONTEXT PK SIGNATURE VALID

INTERFACE is `external` (FIPS 204 algorithms 2 and 3), `internal` (7 and 8) or `mu` (7 and
8 with the message representative in place of the message). `-` is an empty value.

rejections.txt is not written here. It has the cases of tables 1 and 2 of
https://pages.nist.gov/ACVP/draft-celi-acvp-ml-dsa.html, where signing discards attempts for
each of the four possible reasons, or more than 64 times. The NIST publishes SHA2-256 values.
They were checked with the complete outputs, and are written as SHA3-256:

    rejection LEVEL SEED HASH_PK_AND_SK MESSAGE HASH_SIGNATURE
"""

import hashlib
import json
import sys
from pathlib import Path

SHA256 = (
    "d4f2771fcb883f8cb77503b6e10416b0e2d4f7c20f5cd4998fa387a3b8ac9c8c",
    "ba88872cab864233a00a440bd8702fc6592ab28c46f556d608c82e36a6b0d3b6",
    "4854f7925098fab1a5d934ad9d18c7173588257fded326749977630d5fe9173a",
)


def digest(value: str) -> str:
    return hashlib.sha3_256(bytes.fromhex(value)).hexdigest()


def main() -> None:
    projections = []
    for name, expected in zip(sys.argv[1:], SHA256, strict=True):
        content = Path(name).read_bytes()
        if hashlib.sha256(content).hexdigest() != expected:
            sys.exit(f"{name} is not the file of that commit")
        projections.append(json.loads(content)["testGroups"])
    keygen, signing, verification = projections
    for group in keygen:
        for test in group["tests"]:
            level = group["parameterSet"].removeprefix("ML-DSA-")
            print("keygen", level, test["seed"], digest(test["pk"]), digest(test["sk"]))
    for name, groups in (("sign", signing), ("verify", verification)):
        for group in groups:
            if group["preHash"] == "preHash":
                continue
            level = group["parameterSet"].removeprefix("ML-DSA-")
            interface = "mu" if group["externalMu"] else group["signatureInterface"]
            for test in group["tests"]:
                message = test["mu" if interface == "mu" else "message"]
                context = test["context"] if interface == "external" else ""
                row = [name, level, interface, message or "-", context or "-"]
                if name == "sign":
                    # The deterministic variant uses zeros, FIPS 204 algorithm 2.
                    randomness = "00" * 32 if group["deterministic"] else test["rnd"]
                    row += [test["sk"], randomness, digest(test["signature"])]
                else:
                    row += [test["pk"], test["signature"], str(int(test["testPassed"]))]
                print(*row)


if __name__ == "__main__":
    main()

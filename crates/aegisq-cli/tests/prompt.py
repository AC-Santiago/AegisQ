# /// script
# requires-python = ">=3.11"
# dependencies = [
#     "ptyprocess==0.7.0; sys_platform != 'win32'",
#     "pywinpty==3.1.2; sys_platform == 'win32'",
# ]
# ///
"""The password in a real terminal, which `cargo test` does not have.

Needs the command built. From crates/aegisq-cli: uv run tests/prompt.py
"""

import faulthandler
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

if sys.platform == "win32":
    from winpty import PtyProcess
else:
    from ptyprocess import PtyProcessUnicode as PtyProcess

CLI = Path(__file__).parents[1] / "target" / "debug" / "aegisq"
OTHER = "contraseña €"


def terminal(folder: Path, *args: str, answer: str | None = None) -> tuple[int, str]:
    process = PtyProcess.spawn([str(CLI), *args], cwd=str(folder))
    shown = ""
    while True:
        try:
            shown += process.read(1024)
        except EOFError:
            break
        if answer is not None and "Password for" in shown:
            time.sleep(0.5)  # the question is shown just before the echo is off
            process.write(answer + "\r")
            answer = None
    process.wait()
    assert answer is None, f"no prompt: {shown!r}"
    return process.exitstatus, re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", shown)


faulthandler.dump_traceback_later(60, exit=True)
with tempfile.TemporaryDirectory() as name:
    folder = Path(name)
    (folder / "data").write_bytes(b"hello")
    (folder / "pw").write_text(OTHER, encoding="utf-8")

    code, shown = terminal(folder, "keygen", "-o", "ana")
    found = re.findall(r"\b(?:[0-9a-z]{5}-){5}[0-9a-z]{5}\b", shown)
    assert code == 0 and len(found) == 1, (code, shown)

    run = [str(CLI), "keygen", "-o", "eva", "--password-file", "pw"]
    subprocess.run(run, cwd=folder, check=True)
    for key, password in (("ana", found[0]), ("eva", OTHER)):
        run = [str(CLI), "encrypt", "-r", f"{key}.pub", "-o", f"{key}.aegisq", "data"]
        subprocess.run(run, cwd=folder, check=True)
        command = ("decrypt", "-k", f"{key}.key", "-o", f"{key}.out", f"{key}.aegisq")

        code, shown = terminal(folder, *command, answer="wrong")
        assert code == 3 and not (folder / f"{key}.out").exists(), (key, code, shown)

        code, shown = terminal(folder, *command, answer=password)
        assert code == 0 and password not in shown, (key, code, shown)
        assert (folder / f"{key}.out").read_bytes() == b"hello"
print("The terminal shows the password once, asks for it and does not echo it")

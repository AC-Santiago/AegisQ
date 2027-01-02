---
title: Command Line
description: How to encrypt, decrypt and sign files from the terminal with the aegisq command, without writing code.
---

`aegisq` is a command that encrypts files from the terminal, without writing code. It uses the same core and the same formats as the Python package and the Rust crate: ML-KEM and AES-256-GCM to encrypt, and ML-DSA to sign.

It works on Linux, macOS and Windows.

:::caution[Beta software]
It has not had an independent security audit and has no FIPS certification. Read the [limits](#limits) before you use it with important data.
:::

## Install

You do not need Python, or Rust if you download it.

### Download It

Get the file for your system from the [releases on GitHub](https://github.com/AC-Santiago/AegisQ/releases?q=aegisq-cli), unpack it, and put `aegisq` in a folder of your `PATH`:

| System | The name ends in |
|---|---|
| Linux | `x86_64-unknown-linux-musl.tar.gz`, or `aarch64-…` for ARM |
| macOS | `aarch64-apple-darwin.tar.gz`, or `x86_64-…` for Intel |
| Windows | `x86_64-pc-windows-msvc.zip` |

macOS and Windows can show a warning, because the files are not signed with an Apple or Microsoft certificate. Before you allow them, check with the [GitHub CLI](https://cli.github.com/) that they come from this project:

```bash
gh attestation verify THE-FILE -R AC-Santiago/AegisQ
```

### Build It with Rust

With Rust 1.87 or later, from [rustup.rs](https://rustup.rs/):

```bash
cargo install aegisq-cli --locked
aegisq --version
```

The package is called `aegisq-cli` and the command, `aegisq`. To update it, run the first line again.

## Encrypt Your First File

Alice wants to receive files that only she can open. She needs two keys: a public one, which she gives away, and a secret one, which she keeps.

### 1. Alice creates her keys

```bash
aegisq keygen -o alice
```

```text
New password for alice.key, shown only once:

    •••••-•••••-•••••-•••••-•••••-•••••

Without it the key is useless. Save it in a password manager.
alice.key and alice.pub: ML-KEM-768, fingerprint 190d2884ffa5668a
```

| File | What it is | What to do with it |
|---|---|---|
| `alice.pub` | The public key | Give it to whoever wants to send her files |
| `alice.key` | The secret key, protected by the password | Do not share it. Keep a copy |

:::danger[The password is shown only once]
Save it in a password manager, hyphens included. If you lose the password or `alice.key`, nobody can recover the files encrypted for that key.
:::

### 2. Someone else encrypts a file for Alice

They only need `alice.pub`:

```bash
aegisq encrypt -r alice.pub report.pdf
```

```text
report.pdf.aegisq: encrypted for 190d2884ffa5668a
```

The result is `report.pdf.aegisq`. It can be sent by email or uploaded to the cloud. The original file is still there, not encrypted.

:::caution[Check whose key it is]
Get `alice.pub` through a channel that you trust. If someone replaces it with their own, the file will be encrypted for them, and the command cannot know.
:::

### 3. Alice decrypts it

```bash
aegisq decrypt -k alice.key report.pdf.aegisq
```

```text
Password for alice.key:
report.pdf: decrypted and verified, 26 bytes
```

Nothing appears on the screen while you type the password. Wait for the question before you type or paste it: what arrives earlier could be visible.

`report.pdf` only appears once the whole file has been verified. If the file is damaged, incomplete or altered, the command gives an error and does not create it.

## Sign a File

Anyone who has `alice.pub` can encrypt for Alice. A signature tells her who did it. It needs version 0.4 of the command.

### 1. Bob creates his signing keys

```bash
aegisq keygen --sign -o bob
```

It shows a password once, like when you create the keys to encrypt, and writes two files:

| File | What it is | What to do with it |
|---|---|---|
| `bob.sign.pub` | The public key to check signatures | Give it to whoever is going to check his signatures |
| `bob.sign.key` | The signing key, protected by the password | Do not share it. Whoever uses it signs as if they were Bob |

They are different from the keys to encrypt: one kind does not work in place of the other.

### 2. Bob encrypts the file and signs it

```bash
aegisq encrypt -r alice.pub report.pdf
aegisq sign -k bob.sign.key report.pdf.aegisq
```

```text
Password for bob.sign.key:
report.pdf.aegisq.sig: signed by 6031c431ba875586
```

He sends both files. The signature, `report.pdf.aegisq.sig`, is separate and does not change the other one.

### 3. Alice checks the signature before she opens it

```bash
aegisq verify -s bob.sign.pub report.pdf.aegisq
```

```text
report.pdf.aegisq: valid signature by 6031c431ba875586
```

It looks for the signature next to the file. If it is somewhere else, say where with `--signature`. If the file was altered, or someone else signed it, it says `NOT VALID` and ends with code `3`.

:::caution[Check whose key it is]
Get `bob.sign.pub` through a channel that you trust. If someone replaces it with their own, their signatures will be valid.
:::

You can also sign a file without encrypting it, such as a public download. If you encrypt it, sign the `.aegisq` and not the original: a signature of the original in plain sight lets others check if they have guessed its content.

- **The signature does not include the date or the name of the file.** An old one is still valid if they send it to you again, or with another name.
- **The file can be of any size.** Since 0.5 it is read in pieces. Version 0.4 needs as much memory as the size of the file. The signatures are the same.

## See What a File Is

`inspect` describes a key, or a file encrypted with the command, without the key or the password:

```bash
aegisq inspect report.pdf.aegisq
```

```text
report.pdf.aegisq: encrypted stream for an ML-KEM-768 key, 26 bytes of data,
complete. Not verified: that needs the key
```

This is a description, not a check: someone could have altered the file. Only `decrypt` verifies it. If the end of the file is missing, `inspect` says `INCOMPLETE`, or does not recognize it when little is left.

## Change the Password

`passwd` protects the same secret key, to encrypt or to sign, with another password. The public key does not change, and Alice can still open what was encrypted for her:

```bash
aegisq passwd -k alice.key
```

```text
Password for alice.key:
New password for alice.key, shown only once:

    •••••-•••••-•••••-•••••-•••••-•••••

Without it the key is useless. Save it in a password manager.
alice.key: password changed, fingerprint 190d2884ffa5668a. Older copies keep the old password
```

It creates the new password, like `keygen`. To use one of your own, add `--new-password-file`. If something fails, `alice.key` stays as it was.

:::caution[Copies keep the old password]
Whoever has a copy of the file and the old password can still open it. If that could have happened, create new keys.
:::

### Keys Saved by Older Versions

The command 0.2 and AegisQ 1.9 save secret keys in a format that makes each password guess slow. They still open the older ones, and `inspect` says which ones those are. `passwd` updates them. It matters most if you chose the password: the ones that `keygen` creates cannot be guessed.

The other way round it does not work: **the command 0.1 and AegisQ 1.8 or earlier do not open keys saved in the new format.** Update them first.

## Teach Your Coding Agent

If you program with an agent, such as Claude Code or Codex, install the AegisQ skill. It is a text that teaches the agent to use AegisQ from Python, Rust or the terminal, and to keep your keys and passwords out of the conversation. It needs version 0.3 of the command.

Run this in the root folder of your project:

```bash
aegisq skills add
```

```text
  1  claude-code
  2  codex
  3  cursor
  4  github-copilot
  5  gemini-cli
  6  opencode
  7  pi
  8  antigravity
Which agents? Write one or more numbers: 1
For you, in all your projects (u), or only in this folder (p)? p
.claude/skills/aegisq/SKILL.md: installed for claude-code. Start a new session to use it
```

In a script, give the answers as options:

```bash
aegisq skills add --agent claude-code --agent codex --user
```

Most agents read the same folder, `.agents/skills`, so installing it for one of them is enough for the others. The command says for which ones. Pi and Gemini CLI only read the skills of a project if you trust that project.

`aegisq skills list` shows where the skill is, and `aegisq skills remove` deletes it. After you update the command, run `aegisq skills add --force` to replace the text with the new one. Without `--force`, a skill that is not the one in your version stays as it is, in case you changed it.

:::caution[It is a guide, not a guarantee]
The agent can still make mistakes. Review its code, and create your keys yourself, in your own terminal: if the agent runs `keygen`, the password stays in the conversation.
:::

## Options

| Option | What it does |
|---|---|
| `-o` | Name of the result. `keygen` requires it, without an extension. So does `decrypt`, if the file does not end in `.aegisq` |
| `-r` | In `encrypt`, the public key of whoever will receive the file. You can repeat it |
| `-k` | In `decrypt`, `sign` and `passwd`, the secret key |
| `-s` | In `verify`, the public key of whoever signed |
| `--signature` | In `verify`, the signature. Without it, the one next to the file that ends in `.sig` |
| `--sign` | In `keygen`, creates signing keys |
| `--level` | In `keygen`, `512`, `768` or `1024`. `768` if you leave it out. See the [security levels](/api-reference/security-levels/). With `--sign`, `44`, `65` or `87`, and `65` if you leave it out |
| `--password-file` | In `keygen`, `decrypt`, `sign` and `passwd`, reads the password from a file |
| `--new-password-file` | In `passwd`, reads the new password from a file |
| `--agent` | In `skills`, the agent. You can repeat it |
| `--user`, `--project` | In `skills`, for all your projects, or only for the current folder |
| `--force` | Replaces files that already exist. In `skills remove`, deletes a skill that was changed |
| `--json` | Writes the result as a JSON object. `skills` does not have it |

Without `--force`, the command never replaces a file, except `passwd`, which changes the key you give it.

:::danger[Take care with `keygen --force`]
It replaces the previous secret key. What was encrypted for that key can no longer be opened.
:::

### Folders and several people

The command encrypts files, not folders. For a folder, make a single file from it first:

```bash
tar -czf photos.tar.gz photos/
aegisq encrypt -r alice.pub photos.tar.gz
```

To send it to several people, repeat `-r`:

```bash
aegisq encrypt -r alice.pub -r carol.pub report.pdf
```

```text
alice-report.pdf.aegisq: encrypted for 190d2884ffa5668a
carol-report.pdf.aegisq: encrypted for 171ac1ffa2661c17
```

It makes one file for each key, with the name of the key in front. Each person opens only their own, and it does not show who received the others. It needs version 0.4 of the command. With earlier ones, encrypt it once for each key, with a different name in `-o`.

## Use It in Scripts

In a script there is nobody to type the password: give it with `--password-file`. With `--json`, the result is one line that another program can read:

```bash
aegisq decrypt -k alice.key --password-file password.txt --json report.pdf.aegisq
```

```json
{"type":"decrypted-file","bytes":26}
```

Protect that file so that only the account that runs the script can read it. There is no option to write the password in the command itself, because it would stay in the shell history.

If you use a password of your own, make it long and random. The format slows down someone who tries many passwords, but one that is easy to guess still protects little. That is why opening or saving a secret key takes 64 MiB of memory and a fraction of a second.

The exit code says what happened. Errors go to the error output, never mixed with the result. `inspect` can end with `0` even if the end of the file is missing: look at `complete` in its JSON.

| Code | Meaning |
|---|---|
| `0` | It finished correctly |
| `1` | A system or file error, also if the result already exists |
| `2` | The command is written incorrectly, or the password is missing |
| `3` | The password is wrong, or `decrypt` could not open the file: another key, altered or incomplete data, or not an AegisQ file. For `verify`, the signature is not valid |
| `4` | The key is not valid or is damaged, or `inspect` does not recognize the file |

## Together with Python

The keys and the `.aegisq` files are the same ones that [streaming](/api-reference/streaming/) uses in Python. This code opens the file that the command encrypted:

```python
from getpass import getpass

from aegisq import AegisCipher, SecurityLevel
from aegisq.keys import load_secret_key

password = getpass("Password for alice.key: ").encode()
secret_key = load_secret_key("alice.key", password=password)
cipher = AegisCipher(SecurityLevel.ML_KEM_768)

with open("report.pdf.aegisq", "rb") as src, open("report.partial", "wb") as out:
    chunks = iter(lambda: src.read(65536), b"")
    for piece in cipher.decrypt_stream(secret_key, chunks):
        out.write(piece)
```

Use `report.partial` only if the code finishes without errors: until then, nothing has checked that it is complete. Unlike the command, this code does not limit who can read that file, and leaves it there if it fails: delete it.

The [signatures](/api-reference/signatures/) are the same too, with the context `aegisq-file-v1`. This is how Python checks one that the command made:

```python
from pathlib import Path

from aegisq import load_verifying_key

load_verifying_key("bob.sign.pub").verify(
    Path("report.pdf.aegisq").read_bytes(),
    Path("report.pdf.aegisq.sig").read_bytes(),
    context=b"aegisq-file-v1",
)
```

If it is not valid, it raises `SignatureError`.

There are two exceptions. The command does not read public keys saved as JSON, which only Python opens. Nor does it read the packages of `AegisCipher.encrypt`, which are opened from Python or with the Rust crate.

## Versions

The command has its own version number, different from the one of the Python package and the Rust crate. `aegisq --version` shows yours.

| Version | Date | AegisQ inside | What changed |
|---|---|---|---|
| 0.5.0 | Not released yet | 1.13.0 | `sign` and `verify` work with files that do not fit in memory |
| 0.4.0 | January 2, 2027 | 1.12.0 | [`sign` and `verify`](#sign-a-file), to know who sent a file, and [`encrypt` for several people](#folders-and-several-people) |
| 0.3.0 | January 1, 2027 | 1.10.0 | [`skills`](#teach-your-coding-agent), to teach AegisQ to a coding agent |
| 0.2.0 | December 27, 2026 | 1.9.0 | `passwd`, secret keys that slow down whoever guesses passwords, and downloads that do not need Rust |
| 0.1.0 | December 27, 2026 | 1.8.0 | First version: `keygen`, `encrypt`, `decrypt` and `inspect` |

All of them read and write the same `.aegisq` files. Secret keys have one exception: 0.1 [does not open](#keys-saved-by-older-versions) the ones saved by 0.2 or later.

To install a specific version, add it: `cargo install aegisq-cli --version 0.2.0 --locked`. The downloads of each one are in the [releases on GitHub](https://github.com/AC-Santiago/AegisQ/releases?q=aegisq-cli), from 0.2.0.

## Limits

- **Without a [signature](#sign-a-file), it does not prove who sent a file.** Anyone with your public key can encrypt for you.
- **It does not hide the name or the size of the file.** `inspect` shows the exact size without the key.
- **The fingerprint does not prove whose key it is.** It tells your own keys apart.
- **If you interrupt a decryption,** for example with Ctrl-C, a file called `.aegisq-incomplete-…` can remain with part of the decrypted data. Delete it. With `passwd` one can remain too, but encrypted.
- **Permissions depend on the system.** On Linux and macOS, only your account can read the secret key and the decrypted files. On Windows they get the permissions of the folder. On drives such as FAT or exFAT, it depends on how they are mounted.
- **It does not delete the original file,** and it does not guarantee that secrets disappear completely from memory.

The [security model](/internals/security-model/) explains what AegisQ protects and what is up to whoever uses it.

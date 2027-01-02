# aegisq-cli

Encrypt files for the owner of a public key, and sign them, from the terminal. It uses
[AegisQ](https://crates.io/crates/aegisq): ML-KEM (FIPS 203), AES-256-GCM and ML-DSA
(FIPS 204).

> **Beta.** Without an independent security audit and without FIPS or CMVP
> certification. Read the [limits](#limits) before you use it.

## Install

Download it for Linux, macOS or Windows from the
[releases](https://github.com/AC-Santiago/AegisQ/releases?q=aegisq-cli). They are not signed
with an Apple or Microsoft certificate, so the system can show a warning. Check where a file
comes from with `gh attestation verify FILE -R AC-Santiago/AegisQ`.

Or build it, with Rust 1.87 or later:

```bash
cargo install aegisq-cli --locked
```

The command is called `aegisq`. There is also a
[guide](https://docs.aegisq.dev/getting-started/command-line/), in English and Spanish.

## Example

Ana creates her keys, and gives `ana.pub` to whoever wants to send her files:

```bash
aegisq keygen -o ana          # ana.key, secret, and ana.pub. Shows a password once
```

Whoever has `ana.pub` encrypts a file for her:

```bash
aegisq encrypt -r ana.pub video.mp4        # video.mp4.aegisq
```

Ana decrypts it, and gets `video.mp4`:

```bash
aegisq decrypt -k ana.key video.mp4.aegisq # asks for the password
```

For several people, repeat `-r`. Each one gets a file, such as `ana-video.mp4.aegisq`.

`aegisq inspect FILE` says what a file is, without a key. `aegisq --help` lists the
options and the exit codes. In scripts, use `--json` and `--password-file`.

Existing files are never replaced without `--force`. Take care with `keygen --force`:
without the old secret key, what was encrypted for it is lost.

## Signatures

Anyone with `ana.pub` can encrypt for Ana. To prove who did it, Bea creates another pair of
keys, gives `bea.sign.pub` to Ana, and signs the encrypted file:

```bash
aegisq keygen --sign -o bea                          # bea.sign.key and bea.sign.pub
aegisq sign -k bea.sign.key video.mp4.aegisq         # video.mp4.aegisq.sig
```

Ana checks it before she decrypts. If it is not valid, the exit code is 3:

```bash
aegisq verify -s bea.sign.pub video.mp4.aegisq       # needs the .sig next to it
```

The signature does not include the date or the name of the file, so an old file is still valid.
The whole file is read into memory. It is an ML-DSA signature with the context `aegisq-file-v1`,
and the Python package and the Rust crate can check it too.

## Passwords

`keygen` creates a random password of 150 bits and shows it **only once**. Save it in a
password manager. Without it, nobody can open the secret key.

When `decrypt` asks for the password, wait for the question before you type or paste it:
what arrives earlier can be visible on the screen.

You can use your own with `--password-file FILE`. Make it long and random: the format makes
each guess slow, with Argon2id and 64 MiB of memory, but a weak password is still weak. There
is no option to write it in the command, because it would stay in the shell history.

`aegisq passwd -k ana.key` changes the password. It also updates the keys saved by version 0.1,
whose format does not slow down guessing; `inspect` says which ones. Copies keep the old
password. **Version 0.1, and AegisQ 1.8 or earlier, cannot open the keys saved by this one.**

## Coding agents

`aegisq skills add` installs a skill: instructions that teach a coding agent to use AegisQ from
Python, Rust or the terminal, and to keep keys and passwords out of the conversation. It asks
for which agents, and if it is for you or only for the current folder. Without questions:

```bash
aegisq skills add --agent claude-code --agent codex --project
```

The agents are `claude-code`, `codex`, `cursor`, `github-copilot`, `gemini-cli`, `opencode`,
`pi` and `antigravity`. With `--user` it is for all your projects. `aegisq skills list` shows
where it is, and `aegisq skills remove` deletes it. It uses no network: the text comes with the
command, so update the command and run `add --force` to get a newer one.

## Limits

- **Without a signature, it does not prove who sent a file.** Anyone with your public key can
  encrypt for you.
- **Check that a public key belongs to its owner** before you use it. The fingerprint
  tells your own keys apart, but it has 64 bits and does not prove whose key it is.
- **`inspect` verifies nothing.** Anyone could have changed what it shows. Only `decrypt`
  verifies the data.
- **An interrupted decryption**, also with Ctrl-C, leaves a file called
  `.aegisq-incomplete-…` with part of the decrypted data. Delete it. The output only gets
  its name when everything has been verified.
- **Permissions.** On Linux and macOS, only the owner can read the secret key and the
  decrypted files. On Windows they get the permissions of their folder. On drives without
  permissions, such as FAT or exFAT, the way the drive is mounted decides.
- **It does not delete the original file**, and it does not promise to erase secrets from
  memory completely.

Files and keys are the same as in the Python package
[`aegisq-pqc`](https://pypi.org/project/aegisq-pqc/), except for JSON keys and the packages
of `AegisCipher.encrypt`, which only Python opens.

Report vulnerabilities privately, as described in the
[security policy](https://github.com/AC-Santiago/AegisQ/blob/main/SECURITY.md).

## License

[MIT](https://github.com/AC-Santiago/AegisQ/blob/main/LICENSE)

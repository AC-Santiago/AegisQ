# aegisq-cli

Encrypt files for the owner of a public key, from the terminal. It uses
[AegisQ](https://crates.io/crates/aegisq): ML-KEM (FIPS 203) and AES-256-GCM.

> **Beta.** Without an independent security audit and without FIPS or CMVP
> certification. Read the [limits](#limits) before you use it.

## Install

With Rust 1.87 or later:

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

`aegisq inspect FILE` says what a file is, without a key. `aegisq --help` lists the
options and the exit codes. In scripts, use `--json` and `--password-file`.

Existing files are never replaced without `--force`. Take care with `keygen --force`:
without the old secret key, what was encrypted for it is lost.

## Passwords

`keygen` creates a random password of 150 bits and shows it **only once**. Save it in a
password manager. Without it, nobody can open the secret key.

When `decrypt` asks for the password, wait for the question before you type or paste it:
what arrives earlier can be visible on the screen.

You can use your own with `--password-file FILE`. Make it long and random: the format
does not slow down guessing, so a password that a person can remember is weak. There is no
option to write it in the command, because it would stay in the shell history.

## Limits

- **It does not prove who sent a file.** Anyone with your public key can encrypt for you.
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

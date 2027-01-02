use std::fs;
use std::path::{Path, PathBuf};

use aegisq::{
    AegisQError, PublicKey, SecretKey, SecurityLevel, SignatureLevel, SigningKey, StreamDecryptor,
    StreamEncryptor, StreamInfo, StreamInspector, StreamSigner, StreamVerifier, VerifyingKey,
};

use crate::files::{Output, check_free, read_key, read_pieces, read_small, suffixed};
use crate::{Args, Failure, Res, at, fail, password};

const SUFFIX: &str = "aegisq";
const SIGNATURE_SUFFIX: &str = "sig";

/// What the signature is for, so that one made for something else is not valid for a file.
/// It is part of every signature: see `docs/adr/0006-cli-signatures-and-recipients.md`.
const SIGNATURE_CONTEXT: &[u8] = b"aegisq-file-v1";

/// The end of `ML-KEM-768` or of `ML-DSA-65`.
fn number(name: &'static str) -> &'static str {
    name.rsplit('-').next().unwrap_or(name)
}

/// The two kinds of secret key, for what is done in the same way with both.
enum Secret {
    Encryption(SecretKey),
    Signing(SigningKey),
}

impl Secret {
    fn level_name(&self) -> &'static str {
        match self {
            Self::Encryption(key) => key.level().name(),
            Self::Signing(key) => key.level().name(),
        }
    }

    fn public_pem(&self) -> String {
        match self {
            Self::Encryption(key) => key.public_key().to_pem(),
            Self::Signing(key) => key.verifying_key().to_pem(),
        }
    }

    fn fingerprint(&self) -> String {
        match self {
            Self::Encryption(key) => key.public_key().fingerprint(),
            Self::Signing(key) => key.verifying_key().fingerprint(),
        }
    }

    fn to_encrypted_pem(&self, password: &[u8]) -> Result<String, AegisQError> {
        match self {
            Self::Encryption(key) => key.to_encrypted_pem(password),
            Self::Signing(key) => key.to_encrypted_pem(password),
        }
    }

    fn from_encrypted_pem(text: &str, password: &[u8]) -> Result<Self, AegisQError> {
        if is_signing_key(text) {
            SigningKey::from_encrypted_pem(text, password).map(Self::Signing)
        } else {
            SecretKey::from_encrypted_pem(text, password).map(Self::Encryption)
        }
    }
}

fn is_secret_key(text: &str) -> bool {
    SecretKey::encrypted_pem_level(text).is_ok()
}

fn is_signing_key(text: &str) -> bool {
    text.contains("-----BEGIN ENCRYPTED ML-DSA PRIVATE KEY-----")
}

fn system(e: AegisQError) -> Failure {
    Failure(1, e.to_string())
}

/// The level that `--level` asks for.
fn choose<L: Copy + Default>(
    wanted: Option<&str>,
    all: &[L],
    name: fn(&L) -> &'static str,
) -> Res<L> {
    let Some(wanted) = wanted else {
        return Ok(L::default());
    };
    let numbers: Vec<_> = all.iter().map(|level| number(name(level))).collect();
    match numbers.iter().position(|number| *number == wanted) {
        Some(i) => Ok(all[i]),
        None => fail(2, format!("--level must be one of {}", numbers.join(", "))),
    }
}

pub fn keygen(args: &Args) -> Res<String> {
    args.allow(&[
        "-o",
        "--sign",
        "--level",
        "--password-file",
        "--force",
        "--json",
    ])?;
    let Some(name) = &args.out else {
        return fail(2, "keygen needs -o NAME");
    };
    let wanted = args.level.as_deref();
    // Another ending, so that --sign --force cannot replace the key that decrypts.
    let (secret, secret_end, public_end) = if args.sign {
        let level = choose(wanted, SignatureLevel::all(), SignatureLevel::name)?;
        let key = SigningKey::generate(level).map_err(system)?;
        (Secret::Signing(key), "sign.key", "sign.pub")
    } else {
        let level = choose(wanted, SecurityLevel::all(), SecurityLevel::name)?;
        let key = SecretKey::generate(level).map_err(system)?;
        (Secret::Encryption(key), "key", "pub")
    };
    let (secret_path, public_path) = (suffixed(name, secret_end)?, suffixed(name, public_end)?);
    check_free(&secret_path, args.force)?;
    check_free(&public_path, args.force)?;

    let (password, show) =
        password::new(args.password_file.as_deref(), "keygen", "--password-file")?;

    let pem = secret.to_encrypted_pem(&password).map_err(system)?;
    let mut secret_file = Output::create(secret_path.clone(), true, args.force)?;
    let mut public_file = Output::create(public_path.clone(), false, args.force)?;
    secret_file.write(pem.as_bytes())?;
    public_file.write(secret.public_pem().as_bytes())?;
    if let Some(password) = show {
        password::show(&password, &secret_path)?;
    }
    // The secret key first: nobody must encrypt for a public key that has lost it.
    secret_file.publish()?;
    public_file.publish()?;

    let (name, fingerprint) = (secret.level_name(), secret.fingerprint());
    Ok(if args.json {
        let level = number(name);
        let kind = match secret {
            Secret::Encryption(_) => "key-pair",
            Secret::Signing(_) => "signing-key-pair",
        };
        format!(r#"{{"type":"{kind}","level":{level},"fingerprint":"{fingerprint}"}}"#)
    } else {
        format!(
            "{} and {}: {name}, fingerprint {fingerprint}",
            secret_path.display(),
            public_path.display()
        )
    })
}

pub fn encrypt(args: &Args) -> Res<String> {
    args.allow(&["-r", "-o", "FILE", "--force", "--json"])?;
    let Some(file) = args.file.as_ref().filter(|_| !args.recipients.is_empty()) else {
        return fail(2, "encrypt needs -r KEY.pub and FILE");
    };
    let several = args.recipients.len() > 1;
    if several && args.out.is_some() {
        return fail(
            2,
            "with several -r, each file gets its own name: -o has no use",
        );
    }
    let mut recipients: Vec<Recipient> = Vec::new();
    for path in &args.recipients {
        let dest = match &args.out {
            Some(out) => out.clone(),
            None if several => named_for(path, file)?,
            None => suffixed(file, SUFFIX)?,
        };
        // On macOS and Windows, Ana and ana are the same file.
        let same = |one: &Recipient| one.dest.as_os_str().eq_ignore_ascii_case(&dest);
        if recipients.iter().any(same) {
            let text = "two keys with this name, and each file is named after its key";
            return fail(2, format!("{}: {text}", path.display()));
        }
        check_free(&dest, args.force)?;
        let key = read_key(path)?.and_then(|text| PublicKey::from_pem(&text).ok());
        let Some(key) = key else {
            let text = "not a valid public key to encrypt";
            return fail(4, format!("{}: {text}", path.display()));
        };
        recipients.push(Recipient {
            output: Output::create(dest.clone(), false, args.force)?,
            stream: StreamEncryptor::new(&key).map_err(system)?,
            fingerprint: key.fingerprint(),
            dest,
            bytes: 0,
        });
    }

    read_pieces(file, |piece| {
        recipients.iter_mut().try_for_each(|one| {
            let data = one.stream.update(piece).map_err(system)?;
            one.bytes += data.len() as u64;
            one.output.write(&data)
        })
    })?;
    let (mut json, mut text) = (Vec::new(), Vec::new());
    let mut finished = Vec::new();
    for mut one in recipients {
        let end = one.stream.finalize().map_err(system)?;
        one.output.write(&end)?;
        finished.push(one.output);
        let (bytes, fingerprint) = (one.bytes + end.len() as u64, one.fingerprint);
        json.push(format!(r#""bytes":{bytes},"recipient":"{fingerprint}""#));
        text.push(format!(
            "{}: encrypted for {fingerprint}",
            one.dest.display()
        ));
    }
    // Only when all of them are complete.
    finished.into_iter().try_for_each(Output::publish)?;

    Ok(if !args.json {
        text.join("\n")
    } else if several {
        let files = json.join("},{");
        format!(r#"{{"type":"encrypted-streams","files":[{{{files}}}]}}"#)
    } else {
        format!(r#"{{"type":"encrypted-stream",{}}}"#, json.concat())
    })
}

/// What one person receives.
struct Recipient {
    output: Output,
    stream: StreamEncryptor,
    fingerprint: String,
    dest: PathBuf,
    bytes: u64,
}

/// `ana-FILE.aegisq` for `ana.pub`. Its owner decrypts it to `ana-FILE`, with its extension.
fn named_for(recipient: &Path, file: &Path) -> Res<PathBuf> {
    let (Some(key), Some(name)) = (recipient.file_stem(), file.file_name()) else {
        return fail(2, format!("{:?} is not a file name", file.display()));
    };
    let mut full = key.to_owned();
    full.push("-");
    full.push(name);
    suffixed(&file.with_file_name(full), SUFFIX)
}

pub fn decrypt(args: &Args) -> Res<String> {
    args.allow(&["-k", "-o", "FILE", "--password-file", "--force", "--json"])?;
    let (Some(file), Some(key_path)) = (&args.file, &args.key) else {
        return fail(2, "decrypt needs -k KEY.key and FILE");
    };
    let dest = match &args.out {
        Some(out) => out.clone(),
        None if file.extension().is_some_and(|e| e == SUFFIX) => file.with_extension(""),
        None => {
            return fail(
                2,
                format!("without the .{SUFFIX} suffix, decrypt needs -o OUT"),
            );
        }
    };
    check_free(&dest, args.force)?;
    let key = open_key(
        key_path,
        args.password_file.as_deref(),
        is_secret_key,
        SecretKey::from_encrypted_pem,
    )?;

    let mut output = Output::create(dest.clone(), true, args.force)?;
    let mut stream = StreamDecryptor::new(&key);
    // The decryptor gives one error for every cause. The structure tells them apart.
    let mut inspector = StreamInspector::new();
    let wrong = |reason: String| {
        Failure(
            3,
            format!(
                "{}: cannot decrypt: {reason}. Nothing was written",
                file.display()
            ),
        )
    };
    let mut bytes = 0;
    read_pieces(file, |piece| {
        let _ = inspector.update(piece);
        let data = stream.update(piece).map_err(|_| {
            wrong(match inspector.clone().finalize() {
                Ok(info) if info.level != key.level() => other_level(&info, &key),
                Ok(_) => "it is for another key, or it was altered".into(),
                Err(_) => "it is not an AegisQ stream for this key, or it was altered".into(),
            })
        })?;
        bytes += data.len() as u64;
        output.write(&data)
    })?;
    stream.finalize().map_err(|_| {
        wrong(match inspector.finalize() {
            Ok(info) if info.level != key.level() => other_level(&info, &key),
            Ok(_) => "it is incomplete".into(),
            Err(_) => "it is incomplete, or it is not an AegisQ stream".into(),
        })
    })?;
    output.publish()?;

    Ok(if args.json {
        format!(r#"{{"type":"decrypted-file","bytes":{bytes}}}"#)
    } else {
        format!("{}: decrypted and verified, {bytes} bytes", dest.display())
    })
}

fn other_level(info: &StreamInfo, key: &SecretKey) -> String {
    format!(
        "it was encrypted for an {} key, and this one is {}",
        info.level.name(),
        key.level().name()
    )
}

/// `accepts` says if it is a key for this command, before asking for its password.
fn open_key<K>(
    path: &Path,
    password_file: Option<&Path>,
    accepts: fn(&str) -> bool,
    open: fn(&str, &[u8]) -> Result<K, AegisQError>,
) -> Res<K> {
    let Some(text) = read_key(path)?.filter(|text| accepts(text)) else {
        let text = "not a valid secret key for this command";
        return fail(4, format!("{}: {text}", path.display()));
    };
    let password = match password_file {
        Some(file) => password::from_file(file)?,
        None => password::ask(path)?,
    };
    open(&text, &password).map_err(|e| match e {
        AegisQError::DecryptionFailed => Failure(
            3,
            format!(
                "{}: wrong password, or the key file was altered",
                path.display()
            ),
        ),
        AegisQError::OutOfMemory => system(e),
        _ => Failure(4, format!("{}: the secret key is damaged", path.display())),
    })
}

pub fn sign(args: &Args) -> Res<String> {
    args.allow(&["-k", "-o", "FILE", "--password-file", "--force", "--json"])?;
    let (Some(file), Some(key_path)) = (&args.file, &args.key) else {
        return fail(2, "sign needs -k KEY.sign.key and FILE");
    };
    let dest = match &args.out {
        Some(out) => out.clone(),
        None => suffixed(file, SIGNATURE_SUFFIX)?,
    };
    check_free(&dest, args.force)?;
    // Before asking for the password.
    fs::File::open(file).map_err(at(file))?;
    let key = open_key(
        key_path,
        args.password_file.as_deref(),
        is_signing_key,
        SigningKey::from_encrypted_pem,
    )?;

    let mut signer = StreamSigner::new(&key, SIGNATURE_CONTEXT).map_err(system)?;
    read_pieces(file, |piece| {
        signer.update(piece);
        Ok(())
    })?;
    let signature = signer.sign().map_err(system)?;
    let mut output = Output::create(dest.clone(), false, args.force)?;
    output.write(&signature)?;
    output.publish()?;

    let (bytes, fingerprint) = (signature.len(), key.verifying_key().fingerprint());
    Ok(if args.json {
        format!(r#"{{"type":"signature","bytes":{bytes},"signer":"{fingerprint}"}}"#)
    } else {
        format!("{}: signed by {fingerprint}", dest.display())
    })
}

pub fn verify(args: &Args) -> Res<String> {
    args.allow(&["-s", "--signature", "FILE", "--json"])?;
    let (Some(file), Some(signer)) = (&args.file, &args.signer) else {
        return fail(2, "verify needs -s KEY.sign.pub and FILE");
    };
    let signature_path = match &args.signature {
        Some(path) => path.clone(),
        None => suffixed(file, SIGNATURE_SUFFIX)?,
    };
    let key = read_key(signer)?.and_then(|text| VerifyingKey::from_pem(&text).ok());
    let Some(key) = key else {
        let text = "not a valid public key to verify signatures";
        return fail(4, format!("{}: {text}", signer.display()));
    };
    let signature = read_small(&signature_path)?;
    let mut verifier = StreamVerifier::new(&key, SIGNATURE_CONTEXT).map_err(system)?;
    read_pieces(file, |piece| {
        verifier.update(piece);
        Ok(())
    })?;

    let fingerprint = key.fingerprint();
    if verifier.verify(&signature).is_err() {
        let text = format!(
            "{}: NOT VALID: the file or {} was altered, or {fingerprint} did not sign it",
            file.display(),
            signature_path.display()
        );
        return fail(3, text);
    }
    Ok(if args.json {
        format!(r#"{{"type":"verified-signature","signer":"{fingerprint}"}}"#)
    } else {
        format!("{}: valid signature by {fingerprint}", file.display())
    })
}

pub fn passwd(args: &Args) -> Res<String> {
    args.allow(&["-k", "--password-file", "--new-password-file", "--json"])?;
    let Some(path) = &args.key else {
        return fail(2, "passwd needs -k KEY.key");
    };
    // Through a link, the key itself changes, and not the link.
    let dest = fs::canonicalize(path).map_err(at(path))?;
    check_free(&dest, true)?;
    let key = open_key(
        path,
        args.password_file.as_deref(),
        // With both in one file, one of them would be lost.
        |text| is_secret_key(text) != is_signing_key(text),
        Secret::from_encrypted_pem,
    )?;
    let (password, show) = password::new(
        args.new_password_file.as_deref(),
        "passwd",
        "--new-password-file",
    )?;

    let pem = key.to_encrypted_pem(&password).map_err(system)?;
    let fingerprint = key.fingerprint();
    // This file can be the only copy of the key: the new one must open before it replaces it.
    let again = Secret::from_encrypted_pem(&pem, &password).map_err(system)?;
    if again.fingerprint() != fingerprint {
        return fail(1, "the new file does not open. Nothing was changed");
    }
    let mut output = Output::create(dest, true, true)?;
    output.keep_owner()?;
    output.write(pem.as_bytes())?;
    // Someone who has already seen the new password has to know that it is of no use.
    show.map_or(Ok(()), |password| password::show(&password, path))
        .and_then(|()| output.publish())
        .map_err(|Failure(code, text)| {
            let text =
                format!("{text}. Nothing was changed: keep the old password, not the new one");
            Failure(code, text)
        })?;

    let level = number(key.level_name());
    Ok(if args.json {
        format!(r#"{{"type":"password-changed","level":{level},"fingerprint":"{fingerprint}"}}"#)
    } else {
        format!(
            "{}: password changed, fingerprint {fingerprint}. Older copies keep the old password",
            path.display()
        )
    })
}

pub fn inspect(args: &Args) -> Res<String> {
    args.allow(&["FILE", "--json"])?;
    let Some(file) = &args.file else {
        return fail(2, "inspect needs FILE");
    };
    let (json, text) = if let Some((json, text)) = inspect_key(file)? {
        (json, text)
    } else {
        inspect_stream(file)?
    };
    Ok(if args.json {
        json
    } else {
        format!("{}: {text}", file.display())
    })
}

fn inspect_key(file: &Path) -> Res<Option<(String, String)>> {
    let Some(text) = read_key(file)? else {
        return Ok(None);
    };
    if let Ok(key) = PublicKey::from_pem(&text) {
        let (level, fingerprint) = (number(key.level().name()), key.fingerprint());
        return Ok(Some((
            format!(r#"{{"type":"public-key","level":{level},"fingerprint":"{fingerprint}"}}"#),
            format!("public key, ML-KEM-{level}, fingerprint {fingerprint}"),
        )));
    }
    if let Ok(key) = VerifyingKey::from_pem(&text) {
        let (name, fingerprint) = (key.level().name(), key.fingerprint());
        let level = number(name);
        return Ok(Some((
            format!(r#"{{"type":"verifying-key","level":{level},"fingerprint":"{fingerprint}"}}"#),
            format!("public key to verify signatures, {name}, fingerprint {fingerprint}"),
        )));
    }
    if is_signing_key(&text) {
        // Nothing else tells a damaged key apart without its password: an empty one is never
        // right, and the error says which of the two it is. The level stays unknown.
        return match SigningKey::from_encrypted_pem(&text, b"") {
            Ok(_) | Err(AegisQError::DecryptionFailed) => Ok(Some((
                r#"{"type":"encrypted-signing-key","verified":false}"#.into(),
                "key to sign, protected by a password. Not verified: that needs the password"
                    .into(),
            ))),
            Err(e @ AegisQError::OutOfMemory) => Err(system(e)),
            _ => Ok(None),
        };
    }
    Ok(SecretKey::encrypted_pem_level(&text).ok().map(|level| {
        let level = number(level.name());
        let format = if is_format_1(&text) { 1 } else { 2 };
        let old = match format {
            1 => ", saved by version 1.8 or older, which does not slow down guessing: update it with passwd",
            _ => "",
        };
        (
            format!(
                r#"{{"type":"encrypted-secret-key","level":{level},"format":{format},"verified":false}}"#
            ),
            format!(
                "secret key protected by a password, ML-KEM-{level}{old}. \
                 Not verified: that needs the password"
            ),
        )
    }))
}

/// Of a text that `encrypted_pem_level` accepts. In Base64, "QVFQSwE" is "AQPK" and a 1.
fn is_format_1(text: &str) -> bool {
    const BEGIN: &str = "-----BEGIN ENCRYPTED ML-KEM PRIVATE KEY-----";
    let body = text.split_once(BEGIN).map_or("", |(_, body)| body);
    let body = body.chars().filter(|c| !c.is_whitespace());
    body.take(7).eq("QVFQSwE".chars())
}

fn inspect_stream(file: &Path) -> Res<(String, String)> {
    let unknown = |_| {
        Failure(
            4,
            format!(
                "{}: not recognized, or damaged. Packages made with AegisCipher.encrypt \
                 cannot be recognized",
                file.display()
            ),
        )
    };
    let mut inspector = StreamInspector::new();
    read_pieces(file, |piece| inspector.update(piece).map_err(unknown))?;
    let info = inspector.finalize().map_err(unknown)?;
    let (level, bytes, complete) = (number(info.level.name()), info.plaintext_len, info.complete);
    let state = if complete { "complete" } else { "INCOMPLETE" };
    Ok((
        format!(
            r#"{{"type":"encrypted-stream","level":{level},"plaintext_bytes":{bytes},"complete":{complete},"verified":false}}"#
        ),
        format!(
            "encrypted stream for an ML-KEM-{level} key, {bytes} bytes of data, {state}. \
             Not verified: that needs the key"
        ),
    ))
}

use std::fs;
use std::path::Path;

use aegisq::{
    AegisQError, PublicKey, SecretKey, SecurityLevel, StreamDecryptor, StreamEncryptor, StreamInfo,
    StreamInspector,
};

use crate::files::{Output, check_free, read_key, read_pieces, suffixed};
use crate::{Args, Failure, Res, at, fail, password};

const SUFFIX: &str = "aegisq";

fn number(level: SecurityLevel) -> &'static str {
    level.name().trim_start_matches("ML-KEM-")
}

fn system(e: AegisQError) -> Failure {
    Failure(1, e.to_string())
}

pub fn keygen(args: &Args) -> Res<String> {
    args.allow(&["-o", "--level", "--password-file", "--force", "--json"])?;
    let Some(name) = &args.out else {
        return fail(2, "keygen needs -o NAME");
    };
    let level = match &args.level {
        None => SecurityLevel::default(),
        Some(wanted) => match SecurityLevel::all().iter().find(|l| number(**l) == wanted) {
            Some(level) => *level,
            None => return fail(2, "--level must be 512, 768 or 1024"),
        },
    };
    let (secret_path, public_path) = (suffixed(name, "key")?, suffixed(name, "pub")?);
    check_free(&secret_path, args.force)?;
    check_free(&public_path, args.force)?;

    let (password, show) =
        password::new(args.password_file.as_deref(), "keygen", "--password-file")?;

    let secret = SecretKey::generate(level).map_err(system)?;
    let public = secret.public_key();
    let pem = secret.to_encrypted_pem(&password).map_err(system)?;
    let mut secret_file = Output::create(secret_path.clone(), true, args.force)?;
    let mut public_file = Output::create(public_path.clone(), false, args.force)?;
    secret_file.write(pem.as_bytes())?;
    public_file.write(public.to_pem().as_bytes())?;
    if let Some(password) = show {
        password::show(&password, &secret_path)?;
    }
    // The secret key first: nobody must encrypt for a public key that has lost it.
    secret_file.publish()?;
    public_file.publish()?;

    let (level, fingerprint) = (number(level), public.fingerprint());
    Ok(if args.json {
        format!(r#"{{"type":"key-pair","level":{level},"fingerprint":"{fingerprint}"}}"#)
    } else {
        format!(
            "{} and {}: ML-KEM-{level}, fingerprint {fingerprint}",
            secret_path.display(),
            public_path.display()
        )
    })
}

pub fn encrypt(args: &Args) -> Res<String> {
    args.allow(&["-r", "-o", "FILE", "--force", "--json"])?;
    let (Some(file), Some(recipient)) = (&args.file, &args.recipient) else {
        return fail(2, "encrypt needs -r KEY.pub and FILE");
    };
    let dest = match &args.out {
        Some(out) => out.clone(),
        None => suffixed(file, SUFFIX)?,
    };
    check_free(&dest, args.force)?;
    let Some(key) = read_key(recipient)?.and_then(|text| PublicKey::from_pem(&text).ok()) else {
        return fail(
            4,
            format!("{}: not a valid public key", recipient.display()),
        );
    };

    let mut output = Output::create(dest.clone(), false, args.force)?;
    let mut stream = StreamEncryptor::new(&key).map_err(system)?;
    let mut bytes = 0;
    read_pieces(file, |piece| {
        let data = stream.update(piece).map_err(system)?;
        bytes += data.len() as u64;
        output.write(&data)
    })?;
    let end = stream.finalize().map_err(system)?;
    bytes += end.len() as u64;
    output.write(&end)?;
    output.publish()?;

    let fingerprint = key.fingerprint();
    Ok(if args.json {
        format!(r#"{{"type":"encrypted-stream","bytes":{bytes},"recipient":"{fingerprint}"}}"#)
    } else {
        format!("{}: encrypted for {fingerprint}", dest.display())
    })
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
    let key = open_key(key_path, args.password_file.as_deref())?;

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

fn open_key(path: &Path, password_file: Option<&Path>) -> Res<SecretKey> {
    let text = read_key(path)?.filter(|text| SecretKey::encrypted_pem_level(text).is_ok());
    let Some(text) = text else {
        return fail(4, format!("{}: not a valid secret key", path.display()));
    };
    let password = match password_file {
        Some(file) => password::from_file(file)?,
        None => password::ask(path)?,
    };
    SecretKey::from_encrypted_pem(&text, &password).map_err(|e| match e {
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

pub fn passwd(args: &Args) -> Res<String> {
    args.allow(&["-k", "--password-file", "--new-password-file", "--json"])?;
    let Some(path) = &args.key else {
        return fail(2, "passwd needs -k KEY.key");
    };
    // Through a link, the key itself changes, and not the link.
    let dest = fs::canonicalize(path).map_err(at(path))?;
    check_free(&dest, true)?;
    let key = open_key(path, args.password_file.as_deref())?;
    let (password, show) = password::new(
        args.new_password_file.as_deref(),
        "passwd",
        "--new-password-file",
    )?;

    let pem = key.to_encrypted_pem(&password).map_err(system)?;
    let fingerprint = key.public_key().fingerprint();
    // This file can be the only copy of the key: the new one must open before it replaces it.
    let again = SecretKey::from_encrypted_pem(&pem, &password).map_err(system)?;
    if again.public_key().fingerprint() != fingerprint {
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

    let level = number(key.level());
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
        let (level, fingerprint) = (number(key.level()), key.fingerprint());
        return Ok(Some((
            format!(r#"{{"type":"public-key","level":{level},"fingerprint":"{fingerprint}"}}"#),
            format!("public key, ML-KEM-{level}, fingerprint {fingerprint}"),
        )));
    }
    Ok(SecretKey::encrypted_pem_level(&text).ok().map(|level| {
        let level = number(level);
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
    let (level, bytes, complete) = (number(info.level), info.plaintext_len, info.complete);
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

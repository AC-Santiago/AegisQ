use std::fs;
use std::io::{self, IsTerminal, Write};
use std::path::Path;

use crate::{Failure, Res, at, fail};

/// Without the end of its last line, which editors add.
pub fn from_file(path: &Path) -> Res<Vec<u8>> {
    let mut text = fs::read(path).map_err(at(path))?;
    if text.last() == Some(&b'\n') {
        text.pop();
        if text.last() == Some(&b'\r') {
            text.pop();
        }
    }
    if text.is_empty() {
        return fail(2, format!("{}: the password is empty", path.display()));
    }
    Ok(text)
}

pub fn ask(key: &Path) -> Res<Vec<u8>> {
    match rpassword::prompt_password(format!("Password for {}: ", key.display())) {
        Ok(text) => Ok(text.into_bytes()),
        Err(e) => fail(
            2,
            format!("cannot ask for the password ({e}). Without a terminal, use --password-file"),
        ),
    }
}

/// A new password: the one in `path`, or a random one that must also be shown.
pub fn new(path: Option<&Path>, command: &str, option: &str) -> Res<(Vec<u8>, Option<String>)> {
    if let Some(path) = path {
        return Ok((from_file(path)?, None));
    }
    if !io::stderr().is_terminal() {
        return fail(2, format!("without a terminal, {command} needs {option}"));
    }
    let password = random()?;
    Ok((password.clone().into_bytes(), Some(password)))
}

/// 30 symbols of 5 bits: with 150 random bits, guessing is hopeless.
fn random() -> Res<String> {
    const ALPHABET: &[u8; 32] = b"0123456789abcdefghjkmnpqrstvwxyz";
    let mut bytes = [0; 30];
    getrandom::fill(&mut bytes)
        .map_err(|e| Failure(1, format!("the system gave no random data: {e}")))?;
    let groups: Vec<String> = bytes
        .chunks(5)
        .map(|group| {
            let symbols = group.iter().map(|b| ALPHABET[usize::from(b & 31)]);
            symbols.map(char::from).collect()
        })
        .collect();
    Ok(groups.join("-"))
}

pub fn show(password: &str, key: &Path) -> Res<()> {
    write!(
        io::stderr(),
        "New password for {}, shown only once:\n\n    {password}\n\n\
         Without it the key is useless. Save it in a password manager.\n",
        key.display()
    )
    .map_err(|e| Failure(1, format!("cannot show the password: {e}")))
}

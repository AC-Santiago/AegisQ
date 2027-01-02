//! Command line for AegisQ. See `docs/adr/0002-rust-cli.md` for the decisions.

mod commands;
mod files;
mod password;
mod skills;

use std::ffi::OsString;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

const HELP: &str = "\
Encrypt files with ML-KEM and AES-256-GCM, and sign them with ML-DSA.

  aegisq keygen  -o NAME [--level 512|768|1024] [--password-file FILE]
  aegisq encrypt -r KEY.pub [-r KEY.pub]... [-o OUT] FILE
  aegisq decrypt -k KEY.key [-o OUT] [--password-file FILE] FILE
  aegisq keygen  --sign -o NAME [--level 44|65|87] [--password-file FILE]
  aegisq sign    -k KEY.sign.key [-o OUT] [--password-file FILE] FILE
  aegisq verify  -s KEY.sign.pub [--signature SIGNATURE] FILE
  aegisq passwd  -k KEY.key [--password-file FILE] [--new-password-file FILE]
  aegisq inspect FILE
  aegisq skills  add|remove [--agent NAME]... [--user|--project]
  aegisq skills  list

keygen writes NAME.key, protected by a password, and NAME.pub. It creates a random
password and shows it once, unless you give your own with --password-file.
encrypt writes FILE.aegisq. decrypt removes that suffix. With several -r, it writes one file
for each person: ana-FILE.aegisq for ana.pub.
keygen --sign writes NAME.sign.key and NAME.sign.pub, to sign and to verify. They do not
encrypt. sign writes FILE.sig, and verify needs it next to FILE, or in --signature.
passwd changes the password of KEY.key, and updates a key saved by an older version. It
creates the new password like keygen, unless you give your own with --new-password-file.
inspect needs no key, so it cannot verify what it shows.
skills installs the instructions that teach a coding agent to use AegisQ. It asks for which
agent, and if it is for you (--user) or only for this folder (--project). NAME: claude-code,
codex, cursor, github-copilot, gemini-cli, opencode, pi or antigravity.

  --force  replace existing files     --json     one JSON object on stdout
  --help   show this text             --version  show the version

If you replace a secret key, you can no longer decrypt what was encrypted for it.

Exit codes: 0 done
            1 file or system error, also if the output already exists
            2 wrong usage
            3 wrong password, or a file that this key cannot decrypt: it is for
              another key, altered, incomplete or not from AegisQ. For verify,
              the signature is not valid
            4 not a valid key, or a file that inspect does not recognize
";

/// Exit code and message.
struct Failure(u8, String);
type Res<T> = Result<T, Failure>;

fn fail<T>(code: u8, text: impl Into<String>) -> Res<T> {
    Err(Failure(code, text.into()))
}

fn at(path: &Path) -> impl Fn(io::Error) -> Failure + '_ {
    move |e| Failure(1, format!("{}: {e}", path.display()))
}

#[derive(Default)]
struct Args {
    command: Option<OsString>,
    /// What `skills` has to do.
    action: Option<OsString>,
    file: Option<PathBuf>,
    out: Option<PathBuf>,
    recipients: Vec<PathBuf>,
    signer: Option<PathBuf>,
    signature: Option<PathBuf>,
    key: Option<PathBuf>,
    level: Option<String>,
    sign: bool,
    password_file: Option<PathBuf>,
    new_password_file: Option<PathBuf>,
    agents: Vec<String>,
    user: bool,
    project: bool,
    force: bool,
    json: bool,
    given: Vec<&'static str>,
    /// Help or version: there is nothing to run.
    show: Option<String>,
}

impl Args {
    /// An option without effect is an error: `encrypt --password-file` would suggest that
    /// the password protects the file.
    fn allow(&self, options: &[&str]) -> Res<()> {
        match self.given.iter().find(|o| !options.contains(o)) {
            Some(option) => fail(2, format!("this command does not use {option}")),
            None => Ok(()),
        }
    }
}

fn parse() -> Result<Args, lexopt::Error> {
    use lexopt::prelude::*;
    let mut args = Args::default();
    let mut parser = lexopt::Parser::from_env();
    while let Some(arg) = parser.next()? {
        let option = match arg {
            Short('h') | Long("help") => {
                args.show = Some(HELP.into());
                return Ok(args);
            }
            Long("version") => {
                let version = env!("CARGO_PKG_VERSION");
                args.show = Some(format!("aegisq {version}\n"));
                return Ok(args);
            }
            Short('o') => {
                args.out = Some(parser.value()?.into());
                "-o"
            }
            Short('r') => {
                args.recipients.push(parser.value()?.into());
                "-r"
            }
            Short('s') => {
                args.signer = Some(parser.value()?.into());
                "-s"
            }
            Long("signature") => {
                args.signature = Some(parser.value()?.into());
                "--signature"
            }
            Long("sign") => {
                args.sign = true;
                "--sign"
            }
            Short('k') => {
                args.key = Some(parser.value()?.into());
                "-k"
            }
            Long("level") => {
                args.level = Some(parser.value()?.string()?);
                "--level"
            }
            Long("password-file") => {
                args.password_file = Some(parser.value()?.into());
                "--password-file"
            }
            Long("new-password-file") => {
                args.new_password_file = Some(parser.value()?.into());
                "--new-password-file"
            }
            Long("agent") => {
                args.agents.push(parser.value()?.string()?);
                "--agent"
            }
            Long("user") => {
                args.user = true;
                "--user"
            }
            Long("project") => {
                args.project = true;
                "--project"
            }
            Long("force") => {
                args.force = true;
                "--force"
            }
            Long("json") => {
                args.json = true;
                "--json"
            }
            Value(value) if args.command.is_none() => {
                args.command = Some(value);
                continue;
            }
            Value(value)
                if args.action.is_none() && args.command.as_deref() == Some("skills".as_ref()) =>
            {
                args.action = Some(value);
                continue;
            }
            Value(value) if args.file.is_none() => {
                args.file = Some(value.into());
                "FILE"
            }
            other => return Err(other.unexpected()),
        };
        if !["--agent", "-r"].contains(&option) && args.given.contains(&option) {
            return Err(format!("{option} is repeated").into());
        }
        args.given.push(option);
    }
    Ok(args)
}

fn run() -> Res<String> {
    let args = parse().map_err(|e| Failure(2, format!("{e}. Try aegisq --help")))?;
    if let Some(text) = args.show {
        return Ok(text);
    }
    let command = args.command.as_ref().and_then(|c| c.to_str());
    let mut text = match command {
        Some("keygen") => commands::keygen(&args),
        Some("encrypt") => commands::encrypt(&args),
        Some("decrypt") => commands::decrypt(&args),
        Some("sign") => commands::sign(&args),
        Some("verify") => commands::verify(&args),
        Some("passwd") => commands::passwd(&args),
        Some("inspect") => commands::inspect(&args),
        Some("skills") => skills::run(&args),
        _ => fail(
            2,
            "expected keygen, encrypt, decrypt, sign, verify, passwd, inspect or skills. \
             Try aegisq --help",
        ),
    }?;
    text.push('\n');
    Ok(text)
}

fn main() -> ExitCode {
    let result = run().and_then(|text| {
        let mut out = io::stdout();
        out.write_all(text.as_bytes())
            .and_then(|()| out.flush())
            .map_err(|e| Failure(1, format!("done, but the result cannot be written: {e}")))
    });
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(Failure(code, text)) => {
            // eprintln! panics if stderr is closed.
            let _ = writeln!(io::stderr(), "aegisq: {text}");
            ExitCode::from(code)
        }
    }
}

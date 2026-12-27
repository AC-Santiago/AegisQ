//! The command as its users run it. Exit codes and JSON are a contract.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use aegisq::{SecretKey, SecurityLevel};
use tempfile::TempDir;

const BIN: &str = env!("CARGO_BIN_EXE_aegisq");
const PASSWORD: &str = "synthetic password";

/// A folder with `ana.key`, `ana.pub` and the file `pw`. Commands run inside it.
struct Folder(TempDir);

impl Folder {
    fn new() -> Self {
        let folder = Self(tempfile::tempdir().unwrap());
        // Editors add the end of line, and the password does not include it.
        folder.write("pw", format!("{PASSWORD}\r\n"));
        folder.ok(&["keygen", "-o", "ana", "--password-file", "pw"]);
        folder
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.path().join(name)
    }

    fn write(&self, name: &str, data: impl AsRef<[u8]>) {
        fs::write(self.path(name), data).unwrap();
    }

    fn read(&self, name: &str) -> Vec<u8> {
        fs::read(self.path(name)).unwrap()
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(BIN);
        command.args(args).current_dir(self.0.path());
        command.stdin(Stdio::null());
        command.stdout(Stdio::piped()).stderr(Stdio::piped());
        command
    }

    /// Runs and checks the exit code. An error leaves stdout empty.
    fn run(&self, code: i32, args: &[&str]) -> Output {
        let output = self.command(args).output().unwrap();
        assert_eq!(output.status.code(), Some(code), "{args:?}: {output:?}");
        assert_eq!(output.stdout.is_empty(), code != 0, "{args:?}: {output:?}");
        assert_eq!(output.stderr.is_empty(), code == 0, "{args:?}: {output:?}");
        output
    }

    fn ok(&self, args: &[&str]) -> String {
        String::from_utf8(self.run(0, args).stdout).unwrap()
    }

    fn error(&self, code: i32, args: &[&str]) -> String {
        String::from_utf8(self.run(code, args).stderr).unwrap()
    }

    /// Runs a decryption that must fail without leaving anything.
    fn cannot_decrypt(&self, file: &str) -> String {
        let text = self.error(
            3,
            &["decrypt", "-k", "ana.key", "--password-file", "pw", file],
        );
        assert!(!self.path(file.trim_end_matches(".aegisq")).exists());
        assert_eq!(self.incomplete(), [] as [PathBuf; 0]);
        text
    }

    fn incomplete(&self) -> Vec<PathBuf> {
        incomplete(self.0.path())
    }
}

fn incomplete(folder: &Path) -> Vec<PathBuf> {
    let files = fs::read_dir(folder).unwrap().map(|f| f.unwrap().path());
    files
        .filter(|f| f.to_string_lossy().contains(".aegisq-incomplete-"))
        .collect()
}

fn sample(size: usize) -> Vec<u8> {
    (0..size).map(|i| (i % 251) as u8).collect()
}

#[test]
fn every_level_makes_the_whole_trip() {
    let folder = Folder::new();
    let data = sample(700_001);
    folder.write("video.mp4", &data);
    for level in ["512", "768", "1024"] {
        let (key, public) = (format!("k{level}.key"), format!("k{level}.pub"));
        let name = format!("k{level}");
        let made = folder.ok(&[
            "keygen",
            "-o",
            &name,
            "--level",
            level,
            "--password-file",
            "pw",
            "--json",
        ]);
        let shown = folder.ok(&["inspect", "--json", &public]);
        let fingerprint = shown.split('"').nth(9).unwrap();
        assert_eq!(fingerprint.len(), 16);
        assert_eq!(
            made,
            format!(
                "{{\"type\":\"key-pair\",\"level\":{level},\"fingerprint\":\"{fingerprint}\"}}\n"
            )
        );
        assert_eq!(
            shown,
            format!(
                "{{\"type\":\"public-key\",\"level\":{level},\"fingerprint\":\"{fingerprint}\"}}\n"
            )
        );
        assert_eq!(
            folder.ok(&["inspect", &key, "--json"]),
            format!(
                "{{\"type\":\"encrypted-secret-key\",\"level\":{level},\"format\":2,\"verified\":false}}\n"
            )
        );

        let made = folder.ok(&["encrypt", "--json", "--force", "-r", &public, "video.mp4"]);
        let size = folder.read("video.mp4.aegisq").len();
        assert_eq!(
            made,
            format!(
                "{{\"type\":\"encrypted-stream\",\"bytes\":{size},\"recipient\":\"{fingerprint}\"}}\n"
            )
        );
        assert_eq!(
            folder.ok(&["inspect", "--json", "video.mp4.aegisq"]),
            format!(
                "{{\"type\":\"encrypted-stream\",\"level\":{level},\"plaintext_bytes\":700001,\"complete\":true,\"verified\":false}}\n"
            )
        );

        fs::remove_file(folder.path("video.mp4")).unwrap();
        assert_eq!(
            folder.ok(&[
                "decrypt",
                "-k",
                &key,
                "--password-file",
                "pw",
                "--json",
                "video.mp4.aegisq",
            ]),
            "{\"type\":\"decrypted-file\",\"bytes\":700001}\n"
        );
        assert_eq!(folder.read("video.mp4"), data);
    }
    assert_eq!(folder.incomplete(), [] as [PathBuf; 0]);
}

#[test]
fn an_empty_file_works() {
    let folder = Folder::new();
    folder.write("empty", "");
    folder.ok(&["encrypt", "-r", "ana.pub", "empty"]);
    folder.ok(&[
        "decrypt",
        "-k",
        "ana.key",
        "--password-file",
        "pw",
        "-o",
        "again",
        "empty.aegisq",
    ]);
    assert_eq!(folder.read("again"), b"");
}

#[test]
fn nothing_is_replaced_without_force() {
    let folder = Folder::new();
    folder.write("data", "data");
    folder.ok(&["encrypt", "-r", "ana.pub", "data"]);
    let before = ["ana.key", "ana.pub", "data", "data.aegisq"].map(|f| folder.read(f));

    let decrypt = [
        "decrypt",
        "-k",
        "ana.key",
        "--password-file",
        "pw",
        "data.aegisq",
    ];
    folder.error(1, &["keygen", "-o", "ana", "--password-file", "pw"]);
    folder.error(1, &["encrypt", "-r", "ana.pub", "data"]);
    folder.error(1, &decrypt);
    // Only the public key exists: the secret one must not appear.
    folder.write("bea.pub", "");
    folder.error(1, &["keygen", "-o", "bea", "--password-file", "pw"]);
    assert!(!folder.path("bea.key").exists());
    let after = ["ana.key", "ana.pub", "data", "data.aegisq"].map(|f| folder.read(f));
    assert_eq!(before, after);

    folder.write("data", "mine");
    folder.ok(&[&decrypt[..], &["--force"]].concat());
    assert_eq!(folder.read("data"), b"data");
    folder.error(
        1,
        &["encrypt", "-r", "ana.pub", "--force", "-o", ".", "data"],
    );
    assert_eq!(folder.incomplete(), [] as [PathBuf; 0]);
}

#[test]
fn altered_or_incomplete_data_leaves_nothing() {
    let folder = Folder::new();
    folder.write("data", sample(300_000));
    folder.ok(&["encrypt", "-r", "ana.pub", "-o", "good", "data"]);
    let good = folder.read("good");
    let middle = good.len() / 2;
    let mut altered = good.clone();
    altered[middle] ^= 1;
    let longer = [&good[..], b"x"].concat();
    let cases: [(&[u8], &str); 7] = [
        (&altered, "another key, or it was altered"),
        (&longer, "or it was altered"),
        (&good[..middle], "it is incomplete"),
        (&good[..good.len() - 20], "it is incomplete"),
        (&good[..good.len() - 1], "it is incomplete"),
        (&good[..50], "incomplete, or it is not an AegisQ stream"),
        (b"", "incomplete, or it is not an AegisQ stream"),
    ];
    for (data, reason) in cases {
        folder.write("bad.aegisq", data);
        let text = folder.cannot_decrypt("bad.aegisq");
        assert!(text.contains(reason), "{reason}: {text}");
    }

    folder.write("bad", "mine");
    folder.error(
        3,
        &[
            "decrypt",
            "-k",
            "ana.key",
            "--password-file",
            "pw",
            "--force",
            "bad.aegisq",
        ],
    );
    assert_eq!(folder.read("bad"), b"mine");
}

#[test]
fn the_wrong_key_is_explained() {
    let folder = Folder::new();
    folder.ok(&["keygen", "-o", "bea", "--password-file", "pw"]);
    folder.ok(&[
        "keygen",
        "-o",
        "low",
        "--level",
        "512",
        "--password-file",
        "pw",
    ]);
    folder.write("data", sample(300_000));
    folder.ok(&["encrypt", "-r", "bea.pub", "-o", "bea.aegisq", "data"]);
    folder.ok(&["encrypt", "-r", "low.pub", "-o", "low.aegisq", "data"]);
    let text = folder.cannot_decrypt("bea.aegisq");
    assert!(text.contains("for another key"), "{text}");
    let text = folder.cannot_decrypt("low.aegisq");
    assert!(
        text.contains("for an ML-KEM-512 key, and this one is ML-KEM-768"),
        "{text}"
    );

    folder.write("other", "other password");
    folder.error(
        3,
        &[
            "decrypt",
            "-k",
            "ana.key",
            "--password-file",
            "other",
            "low.aegisq",
            "-o",
            "x",
        ],
    );
}

/// Written by version 1.8.0 of the Python package.
const OLD_KEY: &str = include_str!("../../aegisq-core/tests/data/keys/v1-1.8.0-768.key");

#[test]
fn passwd_changes_the_password_and_updates_an_old_key() {
    let folder = Folder::new();
    folder.write("old.key", OLD_KEY);
    folder.write("old", "contraseña de prueba");
    folder.write("new", "another password");
    let key = SecretKey::from_encrypted_pem(OLD_KEY, "contraseña de prueba".as_bytes()).unwrap();
    folder.write("data.aegisq", {
        let mut stream = aegisq::StreamEncryptor::new(&key.public_key()).unwrap();
        [stream.update(b"data").unwrap(), stream.finalize().unwrap()].concat()
    });
    let level = r#""type":"encrypted-secret-key","level":768"#;
    let shown = folder.ok(&["inspect", "--json", "old.key"]);
    assert_eq!(
        shown,
        format!("{{{level},\"format\":1,\"verified\":false}}\n")
    );
    assert!(
        folder
            .ok(&["inspect", "old.key"])
            .contains("update it with passwd")
    );

    // Whitespace inside the Base64 is valid.
    folder.write("split.key", OLD_KEY.replacen("QVFQ", "QVFQ\n", 1));
    let split = folder.ok(&["inspect", "--json", "split.key"]);
    assert!(split.contains("\"format\":1"), "{split}");

    let change = |old, new| {
        folder.ok(&[
            "passwd",
            "-k",
            "old.key",
            "--password-file",
            old,
            "--new-password-file",
            new,
            "--json",
        ])
    };
    assert_eq!(
        change("old", "new"),
        format!(
            "{{\"type\":\"password-changed\",\"level\":768,\"fingerprint\":\"{}\"}}\n",
            key.public_key().fingerprint()
        )
    );
    let shown = folder.ok(&["inspect", "--json", "old.key"]);
    assert_eq!(
        shown,
        format!("{{{level},\"format\":2,\"verified\":false}}\n")
    );
    assert!(!folder.ok(&["inspect", "old.key"]).contains("passwd"));

    let open = ["decrypt", "-k", "old.key", "data.aegisq", "--password-file"];
    folder.error(3, &[&open[..], &["old"]].concat());
    folder.ok(&[&open[..], &["new"]].concat());
    assert_eq!(folder.read("data"), b"data");
    // From one new format to another, and back to the first password.
    change("new", "old");
    folder.ok(&[&open[..], &["old", "--force"]].concat());
    assert_eq!(folder.incomplete(), [] as [PathBuf; 0]);
}

#[test]
fn a_password_change_that_fails_leaves_the_key_as_it_was() {
    let folder = Folder::new();
    folder.write("other", "other password");
    folder.write("empty", "\n");
    let before = folder.read("ana.key");
    let passwd = ["passwd", "-k", "ana.key", "--password-file"];
    for (code, rest) in [
        (3, ["other", "--new-password-file", "pw"]),
        (2, ["pw", "--new-password-file", "empty"]),
        (1, ["pw", "--new-password-file", "missing"]),
    ] {
        folder.error(code, &[&passwd[..], &rest].concat());
    }
    // Without a terminal, a new random password could not be shown.
    folder.error(2, &[&passwd[..], &["pw"]].concat());
    folder.error(
        4,
        &[
            "passwd",
            "-k",
            "ana.pub",
            "--password-file",
            "pw",
            "--new-password-file",
            "other",
        ],
    );
    assert_eq!(folder.read("ana.key"), before);
    assert_eq!(folder.incomplete(), [] as [PathBuf; 0]);
}

#[test]
fn files_of_another_type_are_rejected() {
    let folder = Folder::new();
    folder.write("data", sample(5000));
    folder.write("text", "a".repeat(200_000));
    folder.write("empty", "");
    let pem = String::from_utf8(folder.read("ana.key")).unwrap();
    folder.write("cut.key", &pem[..pem.len() / 2]);
    let secret = SecretKey::generate(SecurityLevel::MlKem768).unwrap();
    folder.write(
        "package",
        secret.public_key().encrypt(&sample(5000)).unwrap(),
    );

    for file in ["data", "text", "empty", "cut.key", "package"] {
        folder.error(4, &["inspect", file]);
        folder.error(4, &["encrypt", "-r", file, "data"]);
        folder.error(
            4,
            &[
                "decrypt",
                "-k",
                file,
                "--password-file",
                "pw",
                "-o",
                "x",
                "data",
            ],
        );
    }
    folder.error(4, &["encrypt", "-r", "ana.key", "data"]);
    folder.error(
        4,
        &[
            "decrypt",
            "-k",
            "ana.pub",
            "--password-file",
            "pw",
            "-o",
            "x",
            "data",
        ],
    );
    assert!(!folder.path("data.aegisq").exists() && !folder.path("x").exists());
}

#[test]
fn a_missing_file_or_folder_is_a_file_error() {
    let folder = Folder::new();
    folder.write("data", "data");
    folder.error(1, &["inspect", "missing"]);
    folder.error(1, &["encrypt", "-r", "ana.pub", "missing"]);
    folder.error(1, &["encrypt", "-r", "missing", "data"]);
    folder.error(1, &["encrypt", "-r", "ana.pub", "-o", "missing/x", "data"]);
    folder.error(1, &["keygen", "-o", "missing/x", "--password-file", "pw"]);
    folder.error(1, &["keygen", "-o", "x", "--password-file", "missing"]);
    assert_eq!(folder.incomplete(), [] as [PathBuf; 0]);
}

#[test]
fn wrong_usage_is_rejected() {
    let folder = Folder::new();
    folder.write("data", "data");
    folder.write("empty", "\n");
    let cases: [&[&str]; 19] = [
        &[],
        &["passwd"],
        &["passwd", "-k", "ana.key", "--password-file", "pw", "data"],
        &[
            "passwd",
            "-k",
            "ana.key",
            "--password-file",
            "pw",
            "--force",
        ],
        &["frobnicate"],
        &["keygen"],
        &[
            "keygen",
            "-o",
            "x",
            "--level",
            "999",
            "--password-file",
            "pw",
        ],
        &["keygen", "-o", "x", "--password-file", "empty"],
        &["keygen", "-o", "..", "--password-file", "pw"],
        &["keygen", "-o", "x", "--password-file", "pw", "data"],
        &["encrypt", "data"],
        &["encrypt", "-r", "ana.pub"],
        &["encrypt", "-r", "ana.pub", "data", "ana.pub"],
        &["encrypt", "-r", "ana.pub", "-r", "ana.pub", "data"],
        // It would not protect anything.
        &["encrypt", "-r", "ana.pub", "--password-file", "pw", "data"],
        &["decrypt", "-k", "ana.key", "--password-file", "pw", "data"],
        // It would end up in the shell history.
        &[
            "decrypt",
            "-k",
            "ana.key",
            "--password",
            "x",
            "-o",
            "x",
            "data",
        ],
        &["inspect"],
        &["inspect", "--force", "data"],
    ];
    for args in cases {
        folder.error(2, args);
    }
    assert!(!folder.path("x.key").exists() && !folder.path("data.aegisq").exists());
}

#[test]
fn help_and_version_need_no_command() {
    let folder = Folder::new();
    assert!(folder.ok(&["--help"]).contains("aegisq keygen"));
    let version = concat!("aegisq ", env!("CARGO_PKG_VERSION"), "\n");
    assert_eq!(folder.ok(&["--version"]), version);
}

#[cfg(unix)]
mod unix {
    use std::io::{Read, Write};
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::os::unix::process::{CommandExt, ExitStatusExt};
    use std::process::Child;
    use std::thread::sleep;
    use std::time::{Duration, Instant};

    use super::*;

    const DECRYPT: [&str; 7] = [
        "decrypt",
        "-k",
        "ana.key",
        "--password-file",
        "pw",
        "-o",
        "clear",
    ];

    fn mode(path: &Path) -> u32 {
        fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    fn wait_until(mut ready: impl FnMut() -> bool) {
        let start = Instant::now();
        while !ready() {
            assert!(
                start.elapsed() < Duration::from_secs(30),
                "nothing happened"
            );
            sleep(Duration::from_millis(5));
        }
    }

    #[test]
    fn only_the_owner_reads_secret_files() {
        let folder = Folder::new();
        folder.write("data", "data");
        folder.ok(&["encrypt", "-r", "ana.pub", "data"]);
        folder.ok(&[&DECRYPT[..], &["data.aegisq"]].concat());
        assert_eq!(mode(&folder.path("ana.key")), 0o600);
        assert_eq!(mode(&folder.path("clear")), 0o600);
        // The rest, like any other file.
        let usual = mode(&folder.path("data"));
        assert_eq!(mode(&folder.path("ana.pub")), usual);
        assert_eq!(mode(&folder.path("data.aegisq")), usual);
    }

    #[test]
    fn a_full_disk_leaves_nothing() {
        let folder = Folder::new();
        folder.write("data", sample(3_000_000));
        folder.ok(&["encrypt", "-r", "ana.pub", "data"]);
        // The limit of file size gives the same kind of error as a full disk.
        let script = r#"trap "" XFSZ; ulimit -f 1000; exec "$0" "$@""#;
        let output = Command::new("sh")
            .args(["-c", script, BIN])
            .args(DECRYPT)
            .arg("data.aegisq")
            .current_dir(folder.0.path())
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        assert!(!folder.path("clear").exists());
        assert_eq!(folder.incomplete(), [] as [PathBuf; 0]);
    }

    const PASSWD: [&str; 7] = [
        "passwd",
        "-k",
        "ana.key",
        "--password-file",
        "pw",
        "--new-password-file",
        "new",
    ];

    #[test]
    fn passwd_changes_the_key_behind_a_link_and_keeps_it_private() {
        let folder = Folder::new();
        folder.write("new", "another password");
        fs::rename(folder.path("ana.key"), folder.path("real")).unwrap();
        fs::set_permissions(folder.path("real"), fs::Permissions::from_mode(0o644)).unwrap();
        symlink("real", folder.path("ana.key")).unwrap();
        folder.ok(&PASSWD);
        assert!(folder.path("ana.key").is_symlink());
        assert_eq!(mode(&folder.path("real")), 0o600);
        let pem = String::from_utf8(folder.read("real")).unwrap();
        SecretKey::from_encrypted_pem(&pem, b"another password").unwrap();
    }

    #[test]
    fn without_disk_or_memory_passwd_leaves_the_key_as_it_was() {
        let folder = Folder::new();
        folder.write("new", "another password");
        let before = folder.read("ana.key");
        let mut limits = vec![(r#"trap "" XFSZ; ulimit -f 1"#, "too large")];
        if cfg!(target_os = "linux") {
            limits.push(("ulimit -v 40000", "not enough memory"));
        }
        for (limit, reason) in limits {
            let output = Command::new("sh")
                .args(["-c", &format!(r#"{limit}; exec "$0" "$@""#), BIN])
                .args(PASSWD)
                .current_dir(folder.0.path())
                .output()
                .unwrap();
            assert_eq!(output.status.code(), Some(1), "{output:?}");
            let text = String::from_utf8(output.stderr).unwrap();
            assert!(text.contains(reason), "{text}");
            assert_eq!(folder.read("ana.key"), before);
            assert_eq!(folder.incomplete(), [] as [PathBuf; 0]);
        }
    }

    #[test]
    fn a_link_to_nowhere_is_not_followed() {
        let folder = Folder::new();
        folder.write("data", "data");
        symlink("elsewhere", folder.path("data.aegisq")).unwrap();
        folder.error(1, &["encrypt", "-r", "ana.pub", "data"]);
        assert!(!folder.path("elsewhere").exists());
    }

    /// Decrypts from a pipe with a name, to stop in the middle of the data.
    fn half_decrypted(folder: &Folder) -> (Child, fs::File, Vec<u8>) {
        folder.write("data", sample(1_000_000));
        folder.ok(&["encrypt", "-r", "ana.pub", "data"]);
        let mut encrypted = folder.read("data.aegisq");
        let pipe = folder.path("pipe");
        assert!(
            Command::new("mkfifo")
                .arg(&pipe)
                .status()
                .unwrap()
                .success()
        );

        let mut command = folder.command(&[&DECRYPT[..], &["pipe"]].concat());
        unsafe extern "C" {
            fn signal(number: i32, handler: usize) -> usize;
        }
        // SAFETY: signal() can be called between fork and exec. Programs in the background
        // of a script inherit SIGINT ignored (2), and here it needs its default action (0).
        unsafe {
            command.pre_exec(|| {
                signal(2, 0);
                Ok(())
            });
        }
        let child = command.spawn().unwrap();
        let mut writer = fs::OpenOptions::new().write(true).open(pipe).unwrap();
        let rest = encrypted.split_off(600_000);
        writer.write_all(&encrypted).unwrap();
        wait_until(|| {
            let files = folder.incomplete();
            files.iter().any(|f| fs::metadata(f).unwrap().len() > 0)
        });
        (child, writer, rest)
    }

    #[test]
    fn an_interrupted_decryption_never_looks_finished() {
        for (signal, number) in [("INT", 2), ("KILL", 9)] {
            let folder = Folder::new();
            let (mut child, _writer, _) = half_decrypted(&folder);
            let id = child.id().to_string();
            let kill = Command::new("kill").args(["-s", signal, &id]).status();
            assert!(kill.unwrap().success());
            assert_eq!(child.wait().unwrap().signal(), Some(number));
            assert!(!folder.path("clear").exists());
            let left = folder.incomplete();
            assert_eq!(left.len(), 1);
            assert_eq!(mode(&left[0]), 0o600);
        }
    }

    #[test]
    fn a_file_that_appears_meanwhile_is_not_replaced() {
        let folder = Folder::new();
        let (child, mut writer, rest) = half_decrypted(&folder);
        folder.write("clear", "mine");
        writer.write_all(&rest).unwrap();
        drop(writer);
        let output = child.wait_with_output().unwrap();
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        assert_eq!(folder.read("clear"), b"mine");
        assert_eq!(folder.incomplete(), [] as [PathBuf; 0]);
    }

    #[test]
    fn a_closed_output_is_an_error_and_not_a_panic() {
        let folder = Folder::new();
        for script in [
            r#""$0" inspect ana.pub >&-"#,
            r#""$0" inspect missing 2>&-"#,
            r#""$0" passwd -k ana.key --password-file pw --new-password-file pw >&-"#,
        ] {
            let output = Command::new("sh")
                .args(["-c", script, BIN])
                .current_dir(folder.0.path())
                .output()
                .unwrap();
            let text = String::from_utf8(output.stderr).unwrap();
            assert!(!text.contains("panicked"), "{text}");
            assert_ne!(output.status.code(), Some(101));
        }
    }

    /// Runs in a terminal, made by script(1). Returns the exit code and all it showed.
    fn in_a_terminal(folder: &Folder, args: &str, typed: Option<&str>) -> (Option<i32>, String) {
        let line = format!("'{BIN}' {args}");
        let mut command = Command::new("script");
        if cfg!(target_os = "linux") {
            command.args(["-qec", &line, "/dev/null"]);
        } else {
            command.args(["-q", "/dev/null", "sh", "-c", &line]);
        }
        command.current_dir(folder.0.path());
        command.stdin(Stdio::piped()).stdout(Stdio::piped());
        let mut child = command.spawn().unwrap();
        let mut input = child.stdin.take().unwrap();
        let mut output = child.stdout.take().unwrap();
        let mut seen = Vec::new();
        let mut typed = typed;
        let mut piece = [0; 1024];
        loop {
            match output.read(&mut piece) {
                Ok(0) | Err(_) => break,
                Ok(read) => seen.extend_from_slice(&piece[..read]),
            }
            let asked = String::from_utf8_lossy(&seen).contains("Password for ana.key: ");
            if let Some(typed) = typed.take_if(|_| asked) {
                // The question comes before the terminal stops showing what is typed.
                sleep(Duration::from_millis(500));
                input.write_all(typed.as_bytes()).unwrap();
            }
        }
        (
            child.wait().unwrap().code(),
            String::from_utf8(seen).unwrap(),
        )
    }

    #[test]
    fn keygen_shows_a_password_that_opens_the_key() {
        let folder = Folder::new();
        let (code, seen) = in_a_terminal(&folder, "keygen -o bea", None);
        assert_eq!(code, Some(0), "{seen}");
        let shown = seen.lines().find_map(|l| l.strip_prefix("    ")).unwrap();
        let password = shown.trim();
        // 30 symbols of 5 bits, and 5 dashes.
        assert_eq!(password.len(), 35);
        let pem = String::from_utf8(folder.read("bea.key")).unwrap();
        SecretKey::from_encrypted_pem(&pem, password.as_bytes()).unwrap();
    }

    #[test]
    fn passwd_asks_for_the_old_password_and_shows_the_new_one() {
        let folder = Folder::new();
        let typed = format!("{PASSWORD}\r");
        let (code, seen) = in_a_terminal(&folder, "passwd -k ana.key", Some(&typed));
        assert_eq!(code, Some(0), "{seen}");
        assert!(!seen.contains(PASSWORD), "{seen}");
        let shown = seen.lines().find_map(|l| l.strip_prefix("    ")).unwrap();
        let pem = String::from_utf8(folder.read("ana.key")).unwrap();
        SecretKey::from_encrypted_pem(&pem, shown.trim().as_bytes()).unwrap();
    }

    #[test]
    fn decrypt_asks_for_the_password_without_showing_it() {
        let folder = Folder::new();
        folder.write("data", "data");
        folder.ok(&["encrypt", "-r", "ana.pub", "data"]);
        let args = "decrypt -k ana.key -o clear data.aegisq";
        let (code, seen) = in_a_terminal(&folder, args, Some(&format!("{PASSWORD}\r")));
        assert_eq!(code, Some(0), "{seen}");
        assert!(!seen.contains(PASSWORD), "{seen}");
        assert_eq!(folder.read("clear"), b"data");
    }

    #[test]
    fn without_a_terminal_a_password_file_is_needed() {
        let folder = Folder::new();
        folder.write("data", "data");
        folder.ok(&["encrypt", "-r", "ana.pub", "data"]);
        let decrypt = ["decrypt", "-k", "ana.key", "-o", "x", "data.aegisq"];
        for args in [&["keygen", "-o", "x"][..], &decrypt] {
            let mut command = folder.command(args);
            unsafe extern "C" {
                fn setsid() -> i32;
            }
            // SAFETY: setsid() can be called between fork and exec. It leaves the terminal.
            unsafe {
                command.pre_exec(|| {
                    setsid();
                    Ok(())
                });
            }
            let output = command.output().unwrap();
            assert_eq!(output.status.code(), Some(2), "{output:?}");
        }
        assert!(!folder.path("x").exists() && !folder.path("x.key").exists());
    }
}

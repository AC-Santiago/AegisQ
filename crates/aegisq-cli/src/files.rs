use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use tempfile::NamedTempFile;

use crate::{Res, at, fail};

const PIECE: u64 = 256 * 1024;
const MAX_SMALL_FILE: u64 = 64 * 1024;

/// `path` with `.suffix` after its name.
pub fn suffixed(path: &Path, suffix: &str) -> Res<PathBuf> {
    let Some(name) = path.file_name() else {
        return fail(2, format!("{:?} is not a file name", path.display()));
    };
    let mut name = name.to_owned();
    name.push(".");
    name.push(suffix);
    Ok(path.with_file_name(name))
}

/// A file that takes its final name only when it is finished. Otherwise it is deleted.
pub struct Output {
    temporary: NamedTempFile,
    dest: PathBuf,
    force: bool,
}

/// Early notice, before asking for a password. `Output::publish` gives the guarantee.
pub fn check_free(dest: &Path, force: bool) -> Res<()> {
    let Ok(found) = fs::symlink_metadata(dest) else {
        return Ok(());
    };
    if !force {
        return fail(
            1,
            format!(
                "{}: already exists (use --force to replace it)",
                dest.display()
            ),
        );
    }
    // Renaming over /dev/null, as root, would replace the device.
    if !found.is_file() && !found.is_symlink() {
        return fail(1, format!("{}: is not a regular file", dest.display()));
    }
    Ok(())
}

impl Output {
    /// `private` files are only for their owner. On Windows, all of them get the
    /// permissions of the folder.
    pub fn create(dest: PathBuf, private: bool, force: bool) -> Res<Self> {
        let folder = match dest.parent() {
            Some(folder) if !folder.as_os_str().is_empty() => folder,
            _ => Path::new("."),
        };
        let mut builder = tempfile::Builder::new();
        builder.prefix(".aegisq-incomplete-");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            // The umask still applies.
            let mode = if private { 0o600 } else { 0o666 };
            builder.permissions(fs::Permissions::from_mode(mode));
        }
        #[cfg(not(unix))]
        let _ = private;
        let temporary = builder.tempfile_in(folder).map_err(at(folder))?;
        Ok(Self {
            temporary,
            dest,
            force,
        })
    }

    pub fn write(&mut self, data: &[u8]) -> Res<()> {
        self.temporary.write_all(data).map_err(at(&self.dest))
    }

    /// For a file that exists: if root replaces it, its owner must still be able to read it.
    pub fn keep_owner(&self) -> Res<()> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt, fchown};
            let old = fs::metadata(&self.dest).map_err(at(&self.dest))?;
            let new = self.temporary.as_file();
            if new.metadata().map_err(at(&self.dest))?.uid() != old.uid() {
                fchown(new, Some(old.uid()), Some(old.gid())).map_err(at(&self.dest))?;
            }
        }
        Ok(())
    }

    pub fn publish(self) -> Res<()> {
        let Self {
            temporary,
            dest,
            force,
        } = self;
        temporary.as_file().sync_all().map_err(at(&dest))?;
        if force {
            temporary.persist(&dest)
        } else {
            temporary.persist_noclobber(&dest)
        }
        .map_err(|e| at(&dest)(e.error))?;
        Ok(())
    }
}

/// Gives the whole file to `step`, in pieces.
pub fn read_pieces(path: &Path, mut step: impl FnMut(&[u8]) -> Res<()>) -> Res<()> {
    let mut file = File::open(path).map_err(at(path))?;
    let mut piece = Vec::new();
    loop {
        piece.clear();
        let read = (&mut file).take(PIECE).read_to_end(&mut piece);
        if read.map_err(at(path))? == 0 {
            return Ok(());
        }
        step(&piece)?;
    }
}

/// The start of a key or a signature file, which is all of it if it is one.
pub fn read_small(path: &Path) -> Res<Vec<u8>> {
    let mut data = Vec::new();
    let file = File::open(path).map_err(at(path))?;
    file.take(MAX_SMALL_FILE)
        .read_to_end(&mut data)
        .map_err(at(path))?;
    Ok(data)
}

/// Text of a key file, or `None` if it cannot be one.
pub fn read_key(path: &Path) -> Res<Option<String>> {
    Ok(String::from_utf8(read_small(path)?).ok())
}

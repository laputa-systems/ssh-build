use std::{
    fs::{self, Metadata, OpenOptions},
    io::Read as _,
    os::unix::fs::{MetadataExt as _, OpenOptionsExt as _},
    path::Path,
};

use anyhow::Context as _;

/// Largest private file read into memory, in bytes
const MAX_FILE_BYTES: u64 = 1 << 20;

/// Read a file that only the server's owner can have written
///
/// The file and its directory must belong to the server user and not be writable by anyone
/// else, and the file must not be a symlink.
pub(crate) fn read_private_file(path: &Path, what: &str) -> anyhow::Result<String> {
    read_trusted_file(path, what, false)
}

/// Read a small configuration file that must not be controllable by anyone else
///
/// The file and its directory must belong to the server user (or, with `root_may_own`, to root)
/// and not be writable by group or others; the file must be a regular file and not a symlink.
pub(crate) fn read_trusted_file(path: &Path, what: &str, root_may_own: bool) -> anyhow::Result<String> {
    let contents = read_trusted_bytes(path, what, root_may_own)?;
    String::from_utf8(contents).with_context(|| format!("{} is not valid UTF-8", path.display()))
}

/// [`read_trusted_file`] without requiring the contents to be text
pub(crate) fn read_trusted_bytes(path: &Path, what: &str, root_may_own: bool) -> anyhow::Result<Vec<u8>> {
    let parent = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    check_owner_and_mode(
        &fs::metadata(parent).with_context(|| format!("{what} directory"))?,
        parent,
        root_may_own,
    )?;

    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)
        .with_context(|| format!("failed to open {what} file `{}`", path.display()))?;
    let meta = file.metadata()?;
    anyhow::ensure!(meta.is_file(), "{} is not a regular file", path.display());
    check_owner_and_mode(&meta, path, root_may_own)?;
    anyhow::ensure!(meta.len() <= MAX_FILE_BYTES, "{} is too large", path.display());

    let mut contents = Vec::new();
    file.read_to_end(&mut contents)
        .with_context(|| format!("failed to read `{}`", path.display()))?;
    Ok(contents)
}

/// Refuse a file or directory that someone else could have changed
///
/// It must belong to the server user (or, with `root_may_own`, to root) and not be writable by
/// group or others.
pub(crate) fn check_owner_and_mode(meta: &Metadata, name: &Path, root_may_own: bool) -> anyhow::Result<()> {
    let euid = rustix::process::geteuid().as_raw();
    let owned = meta.uid() == euid || (root_may_own && meta.uid() == 0);
    anyhow::ensure!(
        owned && meta.mode() & 0o022 == 0,
        "{} must be owned by the server user and not writable by others",
        name.display()
    );
    Ok(())
}

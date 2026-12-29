//! Where the ACME account and certificate are kept: private files, replaced in one step, so that a
//! crash or a full disk leaves the old one.

use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::Path;

/// Makes `dir`, for this user only, and tries whether files can be written there.
pub(super) fn prepare(dir: &Path) -> io::Result<()> {
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)?;
    let probe = dir.join("probe");
    replace(&probe, b"")?;
    std::fs::remove_file(probe)
}

/// Writes `contents` to a new file next to `path`, then puts it in its place.
pub(super) fn replace(path: &Path, contents: &[u8]) -> io::Result<()> {
    let new = path.with_extension("new");
    match std::fs::remove_file(&new) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&new)?;
    file.write_all(contents)?;
    file.sync_all()?;
    std::fs::rename(&new, path)?;
    // The rename itself, after a power cut.
    match path.parent() {
        Some(dir) => std::fs::File::open(dir)?.sync_all(),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn files_are_private_and_replaced_whole() {
        let base = std::env::temp_dir().join(format!("cmx-store-{}", std::process::id()));
        let dir = base.join("a/b");
        prepare(&dir).unwrap();
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&dir), 0o700);
        let file = dir.join("certificate.pem");
        // Left over from a crash, and readable by everyone.
        std::fs::write(dir.join("certificate.new"), "half").unwrap();
        for text in ["one", "two"] {
            replace(&file, text.as_bytes()).unwrap();
            assert_eq!(std::fs::read_to_string(&file).unwrap(), text);
            assert_eq!(mode(&file), 0o600);
        }
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
        assert!(prepare(&file).is_err(), "not a directory");
        std::fs::remove_dir_all(base).unwrap();
    }
}

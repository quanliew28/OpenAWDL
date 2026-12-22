//! The extraction staging directory and its final move into the destination.
//!
//! This replaces the upstream driver's staging only where it matters for
//! safety: the final rename. Upstream's macOS fallback is a check-then-rename,
//! and its `#[cfg(target_os = "linux")]` misses Android, where it falls back to
//! the same racy check. Here the move is always an atomic no-replace operation:
//! `renameat2(RENAME_NOREPLACE)` on Linux and Android, with a `linkat` +
//! `unlinkat` fallback for files when the syscall or filesystem does not
//! support it (that fallback also fails on an existing target), and
//! `renamex_np(RENAME_EXCL)` on macOS. If no atomic primitive is available we
//! refuse rather than claim safety.
//!
//! Paths come from the upstream extraction rules already validated: plain
//! relative files and directories only. Only this code creates entries in
//! staging, so staging contains no symlink, hard link, device, FIFO or socket.
//! Files are created with mode 0644 (before umask); no executable bit is ever
//! set and nothing is executed.

use std::io;
use std::path::{Path, PathBuf};

use tokio::fs;
use tokio::io::AsyncWriteExt;

use owly_airdrop::proto::archive::extract::{RelPath, collision_name};

/// Longest path this receiver writes. Matches the upstream extraction rules
/// and is checked again here.
pub const MAX_PATH_BYTES: usize = 1024;
/// Longest single path component this receiver writes.
pub const MAX_COMPONENT_BYTES: usize = 255;

/// A fresh staging directory inside the destination filesystem, so the final
/// move is a rename rather than a copy.
#[derive(Debug)]
pub struct Staging {
    dir: tempfile::TempDir,
    dest: PathBuf,
    file: Option<fs::File>,
    /// Top-level names, in the order they arrived.
    top: Vec<String>,
}

impl Staging {
    /// Creates a staging directory in `dest`.
    pub async fn new(dest: &Path) -> io::Result<Self> {
        fs::create_dir_all(dest).await?;
        let dest = dest.to_path_buf();
        let dir = tokio::task::spawn_blocking({
            let dest = dest.clone();
            move || {
                tempfile::Builder::new()
                    .prefix(".awdl-staging-")
                    .tempdir_in(dest)
            }
        })
        .await
        .map_err(io::Error::other)??;
        Ok(Staging {
            dir,
            dest,
            file: None,
            top: Vec::new(),
        })
    }

    /// The staging directory itself.
    pub fn path(&self) -> &Path {
        self.dir.path()
    }

    fn join(&mut self, path: &RelPath) -> io::Result<PathBuf> {
        check_path(path)?;
        let first = &path.components()[0];
        if !self.top.contains(first) {
            self.top.push(first.clone());
        }
        let mut out = self.dir.path().to_path_buf();
        out.extend(path.components());
        Ok(out)
    }

    /// Creates `path` and any parents inside staging.
    pub async fn create_dir(&mut self, path: &RelPath) -> io::Result<()> {
        let path = self.join(path)?;
        fs::create_dir_all(path).await
    }

    /// Creates a file in staging without replacing anything, mode 0644.
    pub async fn create_file(&mut self, path: &RelPath) -> io::Result<()> {
        let path = self.join(path)?;
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).await?;
        }
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        options.mode(0o644);
        self.file = Some(options.open(path).await?);
        Ok(())
    }

    /// Writes to the file opened by [`Staging::create_file`].
    pub async fn write(&mut self, data: &[u8]) -> io::Result<()> {
        match &mut self.file {
            Some(file) => file.write_all(data).await,
            None => Err(io::Error::other("no file open")),
        }
    }

    /// Finishes the current file.
    pub async fn end_file(&mut self) -> io::Result<()> {
        if let Some(mut file) = self.file.take() {
            file.flush().await?;
        }
        Ok(())
    }

    /// Moves every top-level item into the destination without replacing
    /// anything, and returns where each ended up. If a move fails part-way,
    /// the items already moved are put back so the upload does not leave a
    /// partial set in the destination. Staging is removed when dropped.
    pub async fn finish(mut self) -> io::Result<Vec<PathBuf>> {
        self.end_file().await?;
        let staging = self.dir.path().to_path_buf();
        let dest = self.dest.clone();
        let top = std::mem::take(&mut self.top);
        tokio::task::spawn_blocking(move || move_all(&staging, &dest, &top))
            .await
            .map_err(io::Error::other)?
    }
}

/// Validates a path that came through the extraction rules once more, so a
/// change in the upstream limits cannot quietly widen ours.
fn check_path(path: &RelPath) -> io::Result<()> {
    let text = path.to_string();
    if text.len() > MAX_PATH_BYTES
        || path
            .components()
            .iter()
            .any(|part| part.len() > MAX_COMPONENT_BYTES)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("path too long: {text:?}"),
        ));
    }
    Ok(())
}

fn move_all(staging: &Path, dest: &Path, top: &[String]) -> io::Result<Vec<PathBuf>> {
    let mut moved: Vec<(PathBuf, PathBuf)> = Vec::with_capacity(top.len());
    for name in top {
        let from = staging.join(name);
        match move_unique(&from, dest, name) {
            Ok(to) => moved.push((from, to)),
            Err(e) => {
                // Put back what already moved; staging still exists, so a
                // plain rename back cannot collide.
                for (back, there) in moved.iter().rev() {
                    let _ = std::fs::rename(there, back);
                }
                return Err(e);
            }
        }
    }
    Ok(moved.into_iter().map(|(_, to)| to).collect())
}

/// Renames `from` to `dest/name`, or the first free `name (n)`, never
/// replacing what is there.
fn move_unique(from: &Path, dest: &Path, name: &str) -> io::Result<PathBuf> {
    for n in 0..10_000 {
        let candidate = if n == 0 {
            name.to_string()
        } else {
            collision_name(name, n)
        };
        let to = dest.join(&candidate);
        match rename_noreplace(from, &to) {
            Ok(()) => return Ok(to),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(io::ErrorKind::AlreadyExists, "no free name"))
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn rename_noreplace(from: &Path, to: &Path) -> io::Result<()> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let from_path = from;
    let from = CString::new(from.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains a NUL"))?;
    let to = CString::new(to.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains a NUL"))?;
    // SAFETY: both pointers are valid NUL-terminated paths for the call.
    let rc = unsafe {
        libc::renameat2(
            libc::AT_FDCWD,
            from.as_ptr(),
            libc::AT_FDCWD,
            to.as_ptr(),
            libc::RENAME_NOREPLACE as libc::c_uint,
        )
    };
    if rc == 0 {
        return Ok(());
    }
    let error = io::Error::last_os_error();
    match error.raw_os_error() {
        // The kernel (older than 3.15) or the filesystem does not support
        // RENAME_NOREPLACE. Hard-link first; linkat itself fails with EEXIST
        // when the target exists, so this is still no-replace. Directories
        // cannot be hard-linked, so refuse rather than fall back to a racy
        // rename.
        Some(libc::ENOSYS) | Some(libc::EINVAL) | Some(libc::EOPNOTSUPP) => {
            if std::fs::symlink_metadata(from_path)
                .map(|meta| meta.is_dir())
                .unwrap_or(true)
            {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "no atomic no-replace rename for a directory on this filesystem",
                ));
            }
            link_then_unlink(&from, &to)
        }
        _ => Err(error),
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn link_then_unlink(from: &std::ffi::CStr, to: &std::ffi::CStr) -> io::Result<()> {
    // SAFETY: both pointers are valid NUL-terminated paths for the call.
    let rc = unsafe {
        libc::linkat(
            libc::AT_FDCWD,
            from.as_ptr(),
            libc::AT_FDCWD,
            to.as_ptr(),
            0,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: both pointers are valid NUL-terminated paths for the call.
    let rc = unsafe { libc::unlinkat(libc::AT_FDCWD, from.as_ptr(), 0) };
    if rc != 0 {
        let error = io::Error::last_os_error();
        // Do not leave the destination name behind if we could not unlink the
        // staging name.
        // SAFETY: `to` is a valid NUL-terminated path for the call.
        let _ = unsafe { libc::unlinkat(libc::AT_FDCWD, to.as_ptr(), 0) };
        return Err(error);
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn rename_noreplace(from: &Path, to: &Path) -> io::Result<()> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let from = CString::new(from.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains a NUL"))?;
    let to = CString::new(to.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains a NUL"))?;
    // SAFETY: both pointers are valid NUL-terminated paths for the call.
    let rc = unsafe { libc::renamex_np(from.as_ptr(), to.as_ptr(), libc::RENAME_EXCL) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(not(any(target_os = "linux", target_os = "android", target_os = "macos")))]
fn rename_noreplace(_from: &Path, _to: &Path) -> io::Result<()> {
    // Refuse rather than check-then-rename on a platform without an atomic
    // no-replace primitive.
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "no atomic no-replace rename on this platform",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn path(p: &str) -> RelPath {
        RelPath::parse(p).unwrap()
    }

    // spec: SEC-1, SEC-2
    #[tokio::test]
    async fn moves_into_place_without_overwriting() {
        let dest = tempfile::tempdir().unwrap();
        std::fs::write(dest.path().join("a.txt"), b"mine").unwrap();
        let mut s = Staging::new(dest.path()).await.unwrap();
        let staging = s.path().to_path_buf();
        assert!(staging.starts_with(dest.path()));
        s.create_file(&path("a.txt")).await.unwrap();
        s.write(b"theirs").await.unwrap();
        s.create_dir(&path("d")).await.unwrap();
        s.create_file(&path("d/e/f")).await.unwrap();
        s.write(b"deep").await.unwrap();
        let moved = s.finish().await.unwrap();
        assert_eq!(
            moved,
            [dest.path().join("a (1).txt"), dest.path().join("d")]
        );
        assert_eq!(std::fs::read(dest.path().join("a.txt")).unwrap(), b"mine");
        assert_eq!(
            std::fs::read(dest.path().join("a (1).txt")).unwrap(),
            b"theirs"
        );
        assert_eq!(std::fs::read(dest.path().join("d/e/f")).unwrap(), b"deep");
        assert!(!staging.exists());
    }

    // spec: SEC-2
    #[tokio::test]
    async fn moves_around_a_symlink_in_the_destination() {
        let dest = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let target = outside.path().join("target");
        std::fs::write(&target, b"outside").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&target, dest.path().join("x")).unwrap();
        let mut s = Staging::new(dest.path()).await.unwrap();
        s.create_file(&path("x")).await.unwrap();
        s.write(b"received").await.unwrap();
        let moved = s.finish().await.unwrap();
        assert_eq!(moved, [dest.path().join("x (1)")]);
        assert_eq!(std::fs::read(&target).unwrap(), b"outside");
        assert_eq!(
            std::fs::read(dest.path().join("x (1)")).unwrap(),
            b"received"
        );
    }

    #[tokio::test]
    async fn dropping_discards_everything() {
        let dest = tempfile::tempdir().unwrap();
        let mut s = Staging::new(dest.path()).await.unwrap();
        s.create_file(&path("x")).await.unwrap();
        s.write(b"partial").await.unwrap();
        drop(s);
        assert_eq!(std::fs::read_dir(dest.path()).unwrap().count(), 0);
    }

    #[tokio::test]
    async fn never_replaces_a_file_in_staging() {
        let dest = tempfile::tempdir().unwrap();
        let mut s = Staging::new(dest.path()).await.unwrap();
        s.create_file(&path("x")).await.unwrap();
        assert_eq!(
            s.create_file(&path("x")).await.unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn never_sets_an_executable_bit() {
        use std::os::unix::fs::PermissionsExt;
        let dest = tempfile::tempdir().unwrap();
        let mut s = Staging::new(dest.path()).await.unwrap();
        s.create_file(&path("script.sh")).await.unwrap();
        s.write(b"#!/bin/sh\necho no\n").await.unwrap();
        s.end_file().await.unwrap();
        let mode = std::fs::metadata(s.path().join("script.sh"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o111, 0, "an executable bit was set: {mode:o}");
    }

    #[test]
    fn refuses_overlong_paths() {
        assert!(check_path(&path(&"a".repeat(255))).is_ok());
        assert!(RelPath::parse(&"a".repeat(256)).is_err());
        let long = (0..5)
            .map(|_| "a".repeat(255))
            .collect::<Vec<_>>()
            .join("/");
        assert!(
            RelPath::parse(&long).is_err(),
            "upstream accepts over 1024 bytes"
        );
    }

    #[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
    #[test]
    fn atomic_move_refuses_an_existing_target() {
        let dir = tempfile::tempdir().unwrap();
        let from = dir.path().join("from");
        let to = dir.path().join("to");
        std::fs::write(&from, b"from").unwrap();
        std::fs::write(&to, b"to").unwrap();
        assert_eq!(
            rename_noreplace(&from, &to).unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );
        assert_eq!(std::fs::read(&from).unwrap(), b"from");
        assert_eq!(std::fs::read(&to).unwrap(), b"to");
    }

    /// Many moves of the same name race; the atomic primitive must give every
    /// winner a distinct destination and lose no data.
    #[test]
    fn concurrent_moves_of_the_same_name_all_land() {
        let dest = tempfile::tempdir().unwrap();
        let mut handles = Vec::new();
        for n in 0..8 {
            let dest = dest.path().to_path_buf();
            handles.push(std::thread::spawn(move || {
                let staging = tempfile::tempdir().unwrap();
                let from = staging.path().join("same.txt");
                std::fs::write(&from, format!("sender {n}")).unwrap();
                let to = move_unique(&from, &dest, "same.txt").unwrap();
                (to, format!("sender {n}"))
            }));
        }
        let mut seen = std::collections::BTreeSet::new();
        for handle in handles {
            let (to, contents) = handle.join().unwrap();
            assert!(seen.insert(to.clone()), "two moves chose {to:?}");
            assert_eq!(std::fs::read(&to).unwrap(), contents.as_bytes());
        }
        assert_eq!(seen.len(), 8);
        assert!(seen.contains(&dest.path().join("same.txt")));
    }
}

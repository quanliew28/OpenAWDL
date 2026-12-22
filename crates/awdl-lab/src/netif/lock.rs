//! The single-session lock.
//!
//! `flock(2)` on a fixed file in the private state directory: the kernel
//! releases it when the process dies, so `SIGKILL` never needs a cleanup
//! step. The file also records the holder's PID and `/proc` start time so a
//! leftover from a killed run is recognisable and can be reported as stale
//! instead of silently adopted. A live holder still fails the non-blocking
//! `flock` before that file is even read.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use super::journal::ensure_state_dir;

/// The lock file's name inside the state directory.
pub const LOCK_FILE: &str = "session.lock";

/// A held session lock. Dropping it clears the recorded holder and releases
/// the kernel lock.
#[derive(Debug)]
pub struct Lock {
    file: File,
    path: PathBuf,
    /// A human-readable note about a leftover lock file this acquisition
    /// replaced, if any.
    stale: Option<String>,
}

impl Lock {
    /// Takes the exclusive session lock, or fails with `AlreadyExists` when
    /// another live session holds it.
    pub fn acquire(dir: &Path) -> io::Result<Lock> {
        ensure_state_dir(dir)?;
        let path = dir.join(LOCK_FILE);
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(&path)?;
        // SAFETY: `file` owns a valid descriptor for the duration of the call.
        let r = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if r < 0 {
            let e = io::Error::last_os_error();
            return match e.raw_os_error() {
                Some(libc::EWOULDBLOCK) => {
                    let holder = read_record(&mut file).unwrap_or_default();
                    Err(io::Error::new(
                        io::ErrorKind::AlreadyExists,
                        format!(
                            "another OpenAWDL session holds {} ({holder}); stop it first",
                            path.display()
                        ),
                    ))
                }
                _ => Err(e),
            };
        }
        let stale = read_record(&mut file).ok().and_then(|r| stale_note(&r));
        file.set_len(0)?;
        file.seek(SeekFrom::Start(0))?;
        match proc_starttime(std::process::id()) {
            Some(start) => writeln!(file, "{} {start}", std::process::id())?,
            // Off Linux the start time is unknowable; "-" keeps the PID check.
            None => writeln!(file, "{} -", std::process::id())?,
        }
        file.sync_data()?;
        Ok(Lock { file, path, stale })
    }

    /// The note about a stale lock file this acquisition replaced.
    pub fn stale(&self) -> Option<&str> {
        self.stale.as_deref()
    }

    /// The lock file's path, for diagnostics.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for Lock {
    fn drop(&mut self) {
        // Clear the held record so the next run has nothing stale to report,
        // then release the flock. Failures here are not actionable.
        let _ = self.file.set_len(0);
        let _ = self.file.sync_data();
        // SAFETY: `self.file` still owns a valid descriptor.
        unsafe {
            libc::flock(self.file.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

fn read_record(file: &mut File) -> io::Result<String> {
    let mut s = String::new();
    file.seek(SeekFrom::Start(0))?;
    file.read_to_string(&mut s)?;
    Ok(s)
}

/// Whether the recorded holder is gone or its PID now belongs to another
/// process. An empty record is a clean release, not a stale lock.
fn stale_note(record: &str) -> Option<String> {
    let mut it = record.split_whitespace();
    let pid = it.next()?.parse::<u32>().ok()?;
    let start = it.next().and_then(|s| s.parse::<u64>().ok());
    if !pid_alive(pid) {
        return Some(format!("stale lock from pid {pid}, which is not running"));
    }
    if let Some(start) = start
        && let Some(now) = proc_starttime(pid)
        && now != start
    {
        return Some(format!(
            "stale lock from pid {pid}, whose start time changed (pid reused)"
        ));
    }
    None
}

fn pid_alive(pid: u32) -> bool {
    let Ok(pid) = libc::pid_t::try_from(pid) else {
        return false;
    };
    if pid <= 0 {
        return false;
    }
    // SAFETY: kill(2) with signal 0 only checks for existence/permission.
    let r = unsafe { libc::kill(pid, 0) };
    if r == 0 {
        return true;
    }
    io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

/// Field 22 of `/proc/<pid>/stat`: the process start time in clock ticks.
/// `None` off Linux or when the process is gone.
fn proc_starttime(pid: u32) -> Option<u64> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // The comm field is parenthesised and may contain spaces; fields resume
    // after the last ')'. Field 3 is the first token there, so starttime
    // (field 22) is token 19.
    let rest = stat.rsplit_once(')')?.1;
    rest.split_whitespace().nth(19)?.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};

    static NEXT: AtomicU32 = AtomicU32::new(0);

    struct TempDir(PathBuf);

    impl TempDir {
        fn new() -> TempDir {
            let n = NEXT.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "awdl-lock-{}-{}-{n}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            fs::create_dir_all(&path).unwrap();
            TempDir(path)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn a_second_session_is_refused() {
        let dir = TempDir::new();
        let first = Lock::acquire(&dir.0).unwrap();
        let err = Lock::acquire(&dir.0).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
        assert!(err.to_string().contains("another OpenAWDL session"));
        drop(first);
        let _second = Lock::acquire(&dir.0).unwrap();
    }

    #[test]
    fn the_lock_records_the_holder_and_drop_clears_it() {
        let dir = TempDir::new();
        let lock = Lock::acquire(&dir.0).unwrap();
        let record = fs::read_to_string(dir.0.join(LOCK_FILE)).unwrap();
        let pid: u32 = record.split_whitespace().next().unwrap().parse().unwrap();
        assert_eq!(pid, std::process::id());
        if let Some(start) = proc_starttime(std::process::id()) {
            assert_eq!(lock.stale(), None);
            assert_eq!(
                record
                    .split_whitespace()
                    .nth(1)
                    .unwrap()
                    .parse::<u64>()
                    .unwrap(),
                start
            );
        }
        drop(lock);
        assert_eq!(fs::read_to_string(dir.0.join(LOCK_FILE)).unwrap(), "");
    }

    #[test]
    fn a_dead_holders_record_is_reported_stale() {
        let dir = TempDir::new();
        // PID 0 is never a lock holder.
        fs::write(dir.0.join(LOCK_FILE), b"0 1\n").unwrap();
        let lock = Lock::acquire(&dir.0).unwrap();
        assert!(lock.stale().unwrap().contains("not running"));
    }

    #[test]
    fn a_live_record_with_a_different_start_time_is_stale() {
        assert!(stale_note("1 0").is_some() || proc_starttime(1).is_none());
        let note = stale_note(&format!("{} {}", std::process::id(), 0));
        if proc_starttime(std::process::id()).is_some() {
            assert!(note.unwrap().contains("start time changed"));
        }
    }

    #[test]
    fn a_clean_record_is_not_stale() {
        assert_eq!(stale_note(""), None);
        let record = format!(
            "{} {}",
            std::process::id(),
            proc_starttime(std::process::id()).unwrap_or(0)
        );
        if proc_starttime(std::process::id()).is_some() {
            assert_eq!(stale_note(&record), None);
        }
    }
}

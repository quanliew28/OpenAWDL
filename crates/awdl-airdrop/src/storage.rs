//! A shared storage budget for every upload one receiver serves.
//!
//! Reservations are made against the destination filesystem's current free
//! space (`statvfs`) minus [`SAFETY_MARGIN`], and against a configured
//! aggregate cap. The counter lives behind one mutex, so two uploads starting
//! at the same time cannot both reserve the same free bytes. A reservation is
//! released when its transfer finishes or fails and the staging directory is
//! gone (or moved into the destination), so the freed space can be reserved by
//! the next upload.

use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

/// Free space left for the OS and everything else on the destination
/// filesystem. The receiver never plans to fill the disk.
pub const SAFETY_MARGIN: u64 = 64 << 20;

/// A reservation may be overshot by one decompressed block before the receiver
/// notices an over-size file and aborts it. This covers that write without
/// weakening the budget.
pub const RESERVE_SLACK: u64 = 64 << 10;

/// The aggregate storage budget of one receiver.
#[derive(Debug)]
pub struct Budget {
    /// `None` in tests: the configured limit alone is enforced.
    destination: Option<PathBuf>,
    margin: u64,
    limit: u64,
    /// Bytes currently reserved by in-flight uploads.
    reserved: Mutex<u64>,
}

impl Budget {
    /// A budget that enforces `limit` without consulting a filesystem. Only
    /// for tests and callers that have already checked free space.
    pub fn new(limit: u64) -> Arc<Self> {
        Arc::new(Budget {
            destination: None,
            margin: 0,
            limit,
            reserved: Mutex::new(0),
        })
    }

    /// A budget for `dir`, capped at `cap` and never more than the currently
    /// free bytes minus `margin`.
    pub fn for_destination(dir: &Path, cap: u64, margin: u64) -> io::Result<Arc<Self>> {
        let free = free_bytes(dir)?.ok_or_else(|| {
            io::Error::other("the platform cannot report free space; refusing to guess")
        })?;
        let available = free.saturating_sub(margin);
        let limit = cap.min(available);
        if limit == 0 {
            return Err(io::Error::other(format!(
                "{}: no storage budget ({free} free bytes, {margin} reserve)",
                dir.display()
            )));
        }
        Ok(Arc::new(Budget {
            destination: Some(dir.to_path_buf()),
            margin,
            limit,
            reserved: Mutex::new(0),
        }))
    }

    /// The aggregate cap in bytes.
    pub fn limit(&self) -> u64 {
        self.limit
    }

    /// Bytes reserved by uploads in flight.
    pub fn reserved(&self) -> u64 {
        *self.reserved.lock().unwrap()
    }

    /// Bytes that a new reservation could still claim.
    pub fn available(&self) -> u64 {
        let reserved = self.reserved();
        self.disk_headroom()
            .min(self.limit)
            .saturating_sub(reserved)
    }

    /// Reserves `bytes` for one transfer. `None` means the budget (or the
    /// disk, minus the reserve) cannot cover it; the caller must refuse the
    /// upload. The check and the increment happen under one lock.
    pub fn try_reserve(self: &Arc<Self>, bytes: u64) -> Option<Reservation> {
        let mut reserved = self.reserved.lock().unwrap();
        let wanted = reserved.checked_add(bytes)?;
        if wanted > self.limit {
            return None;
        }
        // `free_bytes` already reflects bytes written by in-flight uploads,
        // and `reserved` still counts those same bytes. Subtracting the whole
        // reservation is conservative: it can only refuse space that is in
        // fact free, never double-book it.
        let headroom = self.disk_headroom();
        if wanted > headroom {
            return None;
        }
        *reserved = wanted;
        Some(Reservation {
            budget: Arc::clone(self),
            bytes,
        })
    }

    fn disk_headroom(&self) -> u64 {
        match &self.destination {
            Some(dir) => match free_bytes(dir) {
                Ok(Some(free)) => free.saturating_sub(self.margin),
                // The check at reservation time is best effort: if statvfs
                // fails mid-run, the configured cap still bounds us.
                _ => self.limit,
            },
            None => self.limit,
        }
    }
}

/// One transfer's claim on the shared budget. Dropping it releases the bytes.
#[derive(Debug)]
pub struct Reservation {
    budget: Arc<Budget>,
    bytes: u64,
}

impl Drop for Reservation {
    fn drop(&mut self) {
        let mut reserved = self.budget.reserved.lock().unwrap();
        *reserved = reserved.saturating_sub(self.bytes);
    }
}

/// Free bytes on the filesystem holding `path`, when the platform can say.
pub fn free_bytes(path: &Path) -> io::Result<Option<u64>> {
    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;

        let path = CString::new(path.as_os_str().as_bytes())
            .map_err(|_| io::Error::other("path contains a NUL"))?;
        // SAFETY: statvfs fills the provided struct; path is a valid C string.
        let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
        // SAFETY: both pointers are valid for the call.
        if unsafe { libc::statvfs(path.as_ptr(), &mut stat) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let block = stat.f_frsize;
        // `fsblkcnt_t` is u32 on macOS and u64 on Linux/Android.
        #[allow(clippy::useless_conversion)]
        let blocks = u64::from(stat.f_bavail);
        Ok(Some(blocks.saturating_mul(block)))
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Barrier;
    use std::thread;

    #[test]
    fn reservations_are_released_on_drop() {
        let budget = Budget::new(100);
        assert_eq!(budget.available(), 100);
        let first = budget.try_reserve(60).unwrap();
        assert_eq!(budget.reserved(), 60);
        assert_eq!(budget.available(), 40);
        assert!(budget.try_reserve(41).is_none());
        let second = budget.try_reserve(40).unwrap();
        assert!(budget.try_reserve(1).is_none());
        drop(first);
        assert_eq!(budget.reserved(), 40);
        assert!(budget.try_reserve(60).is_some());
        drop(second);
        assert_eq!(budget.reserved(), 0);
    }

    #[test]
    fn concurrent_reservations_cannot_share_the_same_bytes() {
        let budget = Budget::new(100);
        let barrier = Arc::new(Barrier::new(3));
        let mut handles = Vec::new();
        for _ in 0..2 {
            let budget = budget.clone();
            let barrier = barrier.clone();
            handles.push(thread::spawn(move || {
                barrier.wait();
                let held = budget.try_reserve(60);
                // Hold the reservation until the main thread has looked.
                barrier.wait();
                drop(held);
            }));
        }
        barrier.wait();
        assert_eq!(
            budget.reserved(),
            60,
            "two uploads reserved the same free space"
        );
        barrier.wait();
        for handle in handles {
            handle.join().unwrap();
        }
        assert_eq!(budget.reserved(), 0);
    }

    #[test]
    fn a_zero_reservation_is_harmless() {
        let budget = Budget::new(10);
        let reservation = budget.try_reserve(0).unwrap();
        assert_eq!(budget.available(), 10);
        drop(reservation);
        assert_eq!(budget.reserved(), 0);
    }

    #[cfg(unix)]
    #[test]
    fn free_space_is_reported() {
        let dir = tempfile::tempdir().unwrap();
        assert!(free_bytes(dir.path()).unwrap().is_some());
    }

    #[cfg(unix)]
    #[test]
    fn a_destination_budget_is_capped_by_free_space() {
        let dir = tempfile::tempdir().unwrap();
        let unlimited = Budget::for_destination(dir.path(), u64::MAX, 0).unwrap();
        assert!(unlimited.limit() > 0);
        let tiny = Budget::for_destination(dir.path(), 1, 0).unwrap();
        assert_eq!(tiny.limit(), 1);
    }
}

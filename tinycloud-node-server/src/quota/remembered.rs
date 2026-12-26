//! The last limit the quota service gave for each space, kept across restarts
//! in one file.
//!
//! The file is a SHA-256 checksum followed by 48-byte records: SHA-256 of the
//! space ID, limit in bytes, and when the quota service last gave it (Unix
//! seconds), both little-endian. Anything else reads as "nothing remembered".
//! Losing the file only means that the first write to a space after a restart
//! waits for the quota service, so every error here is survivable.

use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, MutexGuard},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tinycloud_core::sql::durability::{FreeSpace, StatvfsFreeSpace};

const FILE_NAME: &str = "limits";
/// Spaces kept in the file; beyond it the oldest entries go first. The file
/// is at most 4.8 MB, twice that while it is being replaced.
const MAX_ENTRIES: usize = 100_000;
/// An entry older than this is ignored and removed.
const MAX_AGE_SECS: u64 = 7 * DAY_SECS;
const DAY_SECS: u64 = 24 * 60 * 60;
const WRITE_INTERVAL: Duration = Duration::from_secs(60);
/// The file is not written when less than this is free: the filesystem may
/// hold data that matters, such as the deletion ledger.
const MIN_FREE_BYTES: u64 = 64 * 1024 * 1024;
const CHECKSUM_LEN: usize = 32;
const RECORD_LEN: usize = 48;

type SpaceHash = [u8; 32];

#[derive(Clone, Copy)]
struct Entry {
    limit_bytes: u64,
    learned_at: u64,
}

struct State {
    entries: HashMap<SpaceHash, Entry>,
    /// `entries` differs from the file.
    dirty: bool,
}

pub(super) struct RememberedLimits {
    path: PathBuf,
    disk: Box<dyn FreeSpace>,
    state: Mutex<State>,
    ready: tokio::sync::watch::Receiver<bool>,
    /// Held from snapshot to rename, so an older snapshot never lands last.
    writing: Mutex<()>,
}

impl RememberedLimits {
    /// Read the file in `dir`, a directory of its own, and keep it up to date
    /// in the background, at most one write per [`WRITE_INTERVAL`].
    pub(super) fn open(dir: &Path) -> Arc<Self> {
        Self::open_with(dir, Box::new(StatvfsFreeSpace))
    }

    fn open_with(dir: &Path, disk: Box<dyn FreeSpace>) -> Arc<Self> {
        let (loaded, ready) = tokio::sync::watch::channel(false);
        let limits = Arc::new(Self {
            path: dir.join(FILE_NAME),
            disk,
            state: Mutex::new(State {
                entries: HashMap::new(),
                dirty: false,
            }),
            ready,
            writing: Mutex::new(()),
        });
        // Neither a slow filesystem nor a damaged file delays server startup.
        let reader = limits.clone();
        tokio::task::spawn_blocking(move || {
            let path = &reader.path;
            if let Some(dir) = path.parent() {
                let _ = std::fs::create_dir_all(dir);
                let _ = remove_unfinished_writes(dir);
            }
            let (entries, dirty) = match read(path) {
                Ok(entries) => (entries, false),
                Err(error) if error.kind() == io::ErrorKind::NotFound => (HashMap::new(), false),
                Err(_) => (HashMap::new(), true),
            };
            *reader.state() = State { entries, dirty };
            loaded.send_replace(true);
        });
        let writer = Arc::downgrade(&limits);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(WRITE_INTERVAL).await;
                let Some(limits) = writer.upgrade() else {
                    return;
                };
                limits.loaded().await;
                if limits.run(|limits| limits.write()).await.is_err() {
                    tracing::debug!("storage limits not kept for the next start; will retry");
                }
            }
        });
        limits
    }

    pub(super) async fn get(&self, space: &str) -> Option<u64> {
        self.loaded().await;
        let state = self.state();
        let entry = state.entries.get(&hash(space))?;
        is_current(entry, unix_now()).then_some(entry.limit_bytes)
    }

    /// Note a limit the quota service just gave. In memory only: the
    /// background task writes it.
    pub(super) async fn put(&self, space: &str, limit_bytes: u64) {
        self.loaded().await;
        let (hash, now) = (hash(space), unix_now());
        let mut state = self.state();
        // An unchanged limit is renewed once a day, not on every lookup, so
        // that it does not cause a write each time.
        let known = state.entries.get(&hash).is_some_and(|entry| {
            entry.limit_bytes == limit_bytes && now.abs_diff(entry.learned_at) < DAY_SECS
        });
        if !known {
            let entry = Entry {
                limit_bytes,
                learned_at: now,
            };
            if !state.entries.contains_key(&hash) && state.entries.len() >= MAX_ENTRIES {
                state.drop_oldest(MAX_ENTRIES / 10);
            }
            state.entries.insert(hash, entry);
            state.dirty = true;
        }
    }

    /// Remove a space, if present. On `Ok` the file does not hold it.
    pub(super) async fn forget(self: &Arc<Self>, space: &str) -> io::Result<()> {
        self.loaded().await;
        let hash = hash(space);
        self.run(move |limits| limits.forget_hash(&hash)).await
    }

    /// Run `work` on the blocking pool. It finishes even if the caller goes
    /// away, so a cancelled write cannot be overtaken half way.
    async fn run(
        self: &Arc<Self>,
        work: impl FnOnce(&Self) -> io::Result<()> + Send + 'static,
    ) -> io::Result<()> {
        let limits = Arc::clone(self);
        tokio::task::spawn_blocking(move || work(&limits))
            .await
            .map_err(io::Error::other)?
    }

    fn forget_hash(&self, hash: &SpaceHash) -> io::Result<()> {
        {
            let mut state = self.state();
            if state.entries.remove(hash).is_some() {
                state.dirty = true;
            }
        }
        let writing = self.writing();
        if let Some(dir) = self.path.parent() {
            remove_unfinished_writes(dir)?;
        }
        if self.write_locked(&writing).is_ok() {
            return Ok(());
        }
        // No room for a new file. Giving up the old one needs none, and the
        // next background write brings the other spaces back.
        match std::fs::remove_file(&self.path) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error),
            Ok(()) => match self.path.parent() {
                Some(dir) => crate::private_file::sync_dir(dir).map_err(io::Error::other),
                None => Ok(()),
            },
        }
    }

    #[cfg(test)]
    pub(super) async fn flush_for_test(self: &Arc<Self>) -> io::Result<()> {
        self.loaded().await;
        self.run(|limits| limits.write()).await
    }

    /// Bring the file up to date, dropping expired and surplus entries.
    fn write(&self) -> io::Result<()> {
        self.write_locked(&self.writing())
    }

    fn write_locked(&self, _writing: &MutexGuard<'_, ()>) -> io::Result<()> {
        let records = {
            let mut state = self.state();
            state.prune(unix_now());
            if !std::mem::take(&mut state.dirty) {
                return Ok(());
            }
            encode(&state.entries)
        };
        let written = self.replace_file(&records);
        if written.is_err() {
            self.state().dirty = true;
        }
        written
    }

    fn replace_file(&self, records: &[u8]) -> io::Result<()> {
        let dir = self.path.parent().unwrap_or(Path::new("."));
        remove_unfinished_writes(dir)?;
        if self.disk.free_bytes(dir)? < MIN_FREE_BYTES {
            return Err(io::Error::other("too little free disk space"));
        }
        crate::private_file::write_private_file_atomic_with(&self.path, |file| {
            file.write_all(&Sha256::digest(records))?;
            file.write_all(records)
        })
        .map_err(io::Error::other)
    }

    async fn loaded(&self) {
        let mut ready = self.ready.clone();
        let _ = ready.wait_for(|loaded| *loaded).await;
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().expect("remembered limits lock")
    }

    fn writing(&self) -> MutexGuard<'_, ()> {
        self.writing.lock().expect("remembered limits write lock")
    }
}

impl State {
    fn prune(&mut self, now: u64) {
        let before = self.entries.len();
        self.entries.retain(|_, entry| is_current(entry, now));
        let surplus = self.entries.len().saturating_sub(MAX_ENTRIES);
        if surplus > 0 {
            self.drop_oldest(surplus);
        }
        self.dirty |= self.entries.len() != before;
    }

    fn drop_oldest(&mut self, count: usize) {
        let mut by_age: Vec<_> = self
            .entries
            .iter()
            .map(|(hash, entry)| (entry.learned_at, *hash))
            .collect();
        by_age.select_nth_unstable(count - 1);
        for (_, hash) in &by_age[..count] {
            self.entries.remove(hash);
        }
    }
}

/// The key is a hash, so the file does not name spaces or their owners.
fn hash(space: &str) -> SpaceHash {
    Sha256::digest(space).into()
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |now| now.as_secs())
}

/// An entry from the future (the clock was set back) is not current either.
fn is_current(entry: &Entry, now: u64) -> bool {
    now.checked_sub(entry.learned_at)
        .is_some_and(|age| age <= MAX_AGE_SECS)
}

fn encode(entries: &HashMap<SpaceHash, Entry>) -> Vec<u8> {
    let mut records = Vec::with_capacity(entries.len() * RECORD_LEN);
    for (hash, entry) in entries {
        records.extend_from_slice(hash);
        records.extend_from_slice(&entry.limit_bytes.to_le_bytes());
        records.extend_from_slice(&entry.learned_at.to_le_bytes());
    }
    records
}

fn read(path: &Path) -> io::Result<HashMap<SpaceHash, Entry>> {
    let damaged = || io::Error::from(io::ErrorKind::InvalidData);
    if !std::fs::metadata(path)?.is_file() {
        return Err(damaged());
    }
    let file = std::fs::File::open(path)?;
    let meta = file.metadata()?;
    let max = (CHECKSUM_LEN + MAX_ENTRIES * RECORD_LEN) as u64;
    if !meta.is_file() || meta.len() > max {
        return Err(damaged());
    }
    let mut bytes = Vec::with_capacity(meta.len() as usize);
    file.take(max + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > max {
        return Err(damaged());
    }
    let (checksum, records) = bytes.split_at_checked(CHECKSUM_LEN).ok_or_else(damaged)?;
    if &Sha256::digest(records)[..] != checksum || records.len() % RECORD_LEN != 0 {
        return Err(damaged());
    }
    let number = |bytes: &[u8]| u64::from_le_bytes(bytes.try_into().expect("eight bytes"));
    Ok(records
        .chunks_exact(RECORD_LEN)
        .map(|record| {
            let entry = Entry {
                limit_bytes: number(&record[32..40]),
                learned_at: number(&record[40..]),
            };
            (record[..32].try_into().expect("a hash"), entry)
        })
        .collect())
}

/// A crash during a write leaves its temp file, which takes room and may hold
/// a space that has been forgotten since.
fn remove_unfinished_writes(dir: &Path) -> io::Result<()> {
    let prefix = format!(".{FILE_NAME}.tmp-");
    let files = match std::fs::read_dir(dir) {
        Ok(files) => files,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    for file in files {
        let file = file?;
        if file.file_name().to_string_lossy().starts_with(&prefix) {
            std::fs::remove_file(file.path())?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn write_file(dir: &Path, entries: &[(&str, u64, u64)]) {
        let entries = entries
            .iter()
            .map(|(space, limit_bytes, learned_at)| {
                let entry = Entry {
                    limit_bytes: *limit_bytes,
                    learned_at: *learned_at,
                };
                (hash(space), entry)
            })
            .collect();
        let records = encode(&entries);
        let mut file = Sha256::digest(&records).to_vec();
        file.extend_from_slice(&records);
        std::fs::write(dir.join(FILE_NAME), file).unwrap();
    }

    fn on_disk(dir: &Path, space: &str) -> bool {
        match read(&dir.join(FILE_NAME)) {
            Ok(entries) => entries.contains_key(&hash(space)),
            Err(error) if error.kind() == io::ErrorKind::NotFound => false,
            Err(error) => panic!("unreadable: {error}"),
        }
    }

    #[tokio::test]
    async fn limits_survive_a_restart_without_naming_the_space() {
        let dir = tempfile::tempdir().unwrap();
        let limits = RememberedLimits::open(dir.path());
        limits.put("space-a", 500).await;
        limits.put("space-a", 400).await;
        assert!(!on_disk(dir.path(), "space-a"), "a lookup does not write");
        limits.flush_for_test().await.unwrap();
        let file = std::fs::read(dir.path().join(FILE_NAME)).unwrap();
        assert_eq!(file.len(), CHECKSUM_LEN + RECORD_LEN);
        assert!(!file.windows(7).any(|bytes| bytes == b"space-a"));

        let restarted = RememberedLimits::open(dir.path());
        assert_eq!(restarted.get("space-a").await, Some(400));
        assert_eq!(restarted.get("space-b").await, None);
    }

    #[tokio::test]
    async fn a_damaged_or_truncated_file_remembers_nothing_and_is_replaced() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(FILE_NAME);
        write_file(
            dir.path(),
            &[("a", 500, unix_now()), ("b", 600, unix_now())],
        );
        let good = std::fs::read(&path).unwrap();
        let mut flipped = good.clone();
        flipped[CHECKSUM_LEN + 33] ^= 1;
        for bad in [
            flipped,
            good[..good.len() - RECORD_LEN].to_vec(),
            good[..20].to_vec(),
            Vec::new(),
        ] {
            std::fs::write(&path, bad).unwrap();
            let limits = RememberedLimits::open(dir.path());
            assert_eq!(limits.get("a").await, None);
            limits.put("a", 700).await;
            limits.flush_for_test().await.unwrap();
            assert_eq!(RememberedLimits::open(dir.path()).get("a").await, Some(700));
        }
    }

    #[tokio::test]
    async fn an_expired_entry_is_ignored_and_removed() {
        let dir = tempfile::tempdir().unwrap();
        let now = unix_now();
        write_file(
            dir.path(),
            &[
                ("current", 1, now - MAX_AGE_SECS + 60),
                ("expired", 2, now - MAX_AGE_SECS - 1),
                ("future", 3, now + DAY_SECS),
            ],
        );
        let limits = RememberedLimits::open(dir.path());
        assert_eq!(limits.get("current").await, Some(1));
        assert_eq!(limits.get("expired").await, None);
        assert_eq!(limits.get("future").await, None);
        limits.flush_for_test().await.unwrap();
        assert!(on_disk(dir.path(), "current"));
        assert!(!on_disk(dir.path(), "expired") && !on_disk(dir.path(), "future"));
    }

    #[tokio::test]
    async fn the_file_keeps_the_most_recent_spaces_up_to_its_size() {
        let dir = tempfile::tempdir().unwrap();
        let limits = RememberedLimits::open(dir.path());
        let now = unix_now();
        limits.loaded().await;
        {
            let mut state = limits.state();
            for n in 0..MAX_ENTRIES as u64 + 10 {
                let entry = Entry {
                    limit_bytes: n,
                    learned_at: if n < 10 { now - 60 } else { now },
                };
                state.entries.insert(hash(&n.to_string()), entry);
            }
            state.dirty = true;
        }
        limits.flush_for_test().await.unwrap();
        let size = std::fs::metadata(dir.path().join(FILE_NAME)).unwrap().len();
        assert_eq!(size, (CHECKSUM_LEN + MAX_ENTRIES * RECORD_LEN) as u64);
        let restarted = RememberedLimits::open(dir.path());
        assert_eq!(restarted.get("9").await, None);
        assert_eq!(restarted.get("10").await, Some(10));
    }

    #[tokio::test]
    async fn forgetting_is_repeatable_also_without_an_entry_and_after_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        let unfinished = dir.path().join(format!(".{FILE_NAME}.tmp-1-0"));
        std::fs::write(&unfinished, "left by a crash").unwrap();
        write_file(dir.path(), &[("a", 1, unix_now()), ("b", 2, unix_now())]);
        let limits = RememberedLimits::open(dir.path());
        limits.loaded().await;
        assert!(!unfinished.exists());
        limits.forget("never seen").await.unwrap();
        for _ in 0..2 {
            limits.forget("a").await.unwrap();
            assert!(!on_disk(dir.path(), "a") && on_disk(dir.path(), "b"));
        }
        let restarted = RememberedLimits::open(dir.path());
        restarted.forget("a").await.unwrap();
        assert_eq!(restarted.get("b").await, Some(2));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_running_background_write_never_brings_a_forgotten_space_back() {
        struct PausedDisk {
            reached: Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
            release: Mutex<std::sync::mpsc::Receiver<()>>,
        }
        impl FreeSpace for PausedDisk {
            fn free_bytes(&self, _: &Path) -> io::Result<u64> {
                if let Some(reached) = self.reached.lock().unwrap().take() {
                    let _ = reached.send(());
                    self.release.lock().unwrap().recv().unwrap();
                }
                Ok(MIN_FREE_BYTES)
            }
        }
        let dir = tempfile::tempdir().unwrap();
        let (reached, arrival) = tokio::sync::oneshot::channel();
        let (release, released) = std::sync::mpsc::channel();
        let disk = PausedDisk {
            reached: Mutex::new(Some(reached)),
            release: Mutex::new(released),
        };
        let limits = RememberedLimits::open_with(dir.path(), Box::new(disk));
        limits.put("a", 1).await;
        limits.put("b", 2).await;
        let background = {
            let limits = limits.clone();
            tokio::spawn(async move { limits.run(|limits| limits.write()).await })
        };
        arrival.await.unwrap(); // The old snapshot is held under the write lock.
        let forgetting = {
            let limits = limits.clone();
            tokio::spawn(async move { limits.forget("a").await })
        };
        tokio::task::yield_now().await;
        release.send(()).unwrap();
        forgetting.await.unwrap().unwrap();
        assert!(!on_disk(dir.path(), "a"));
        background.await.unwrap().unwrap();
        assert!(!on_disk(dir.path(), "a") && on_disk(dir.path(), "b"));
    }

    struct Disk(Arc<AtomicU64>);
    impl FreeSpace for Disk {
        fn free_bytes(&self, _: &Path) -> io::Result<u64> {
            Ok(self.0.load(Ordering::SeqCst))
        }
    }

    #[tokio::test]
    async fn without_disk_headroom_nothing_is_written_but_a_space_can_be_forgotten() {
        let dir = tempfile::tempdir().unwrap();
        let free = Arc::new(AtomicU64::new(MIN_FREE_BYTES));
        let limits = RememberedLimits::open_with(dir.path(), Box::new(Disk(free.clone())));
        limits.put("a", 1).await;
        limits.put("b", 2).await;
        limits.flush_for_test().await.unwrap();
        free.store(MIN_FREE_BYTES - 1, Ordering::SeqCst);
        limits.put("c", 3).await;
        assert!(limits.flush_for_test().await.is_err());
        assert!(!on_disk(dir.path(), "c"));
        assert_eq!(
            limits.get("c").await,
            Some(3),
            "still known to this process"
        );
        limits.forget("a").await.unwrap();
        assert!(!on_disk(dir.path(), "a"));
        free.store(MIN_FREE_BYTES, Ordering::SeqCst);
        limits.flush_for_test().await.unwrap();
        assert!(!on_disk(dir.path(), "a"));
        assert!(on_disk(dir.path(), "b") && on_disk(dir.path(), "c"));
    }

    #[tokio::test]
    async fn a_file_that_can_be_neither_replaced_nor_removed_fails_forgetting() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(FILE_NAME);
        std::fs::create_dir(&path).unwrap();
        let limits = RememberedLimits::open(dir.path());
        limits.put("a", 1).await;
        assert!(limits.flush_for_test().await.is_err());
        assert_eq!(limits.get("a").await, Some(1));
        assert!(limits.forget("a").await.is_err(), "the caller must retry");
        std::fs::remove_dir(&path).unwrap();
        limits.forget("a").await.unwrap();
        assert!(!on_disk(dir.path(), "a"));
    }

    /// `TINYCLOUD_TEST_SMALL_DISK` names an empty directory on a filesystem of
    /// its own of at most 1 MiB, e.g. a tmpfs.
    #[tokio::test]
    #[ignore = "needs a small filesystem in TINYCLOUD_TEST_SMALL_DISK"]
    async fn a_really_full_disk_is_survived_and_leaves_no_partial_file() {
        let root = PathBuf::from(std::env::var("TINYCLOUD_TEST_SMALL_DISK").unwrap());
        let dir = root.join("storage-limits");
        // Past the headroom check, so that the writes themselves fail.
        let roomy = || Box::new(Disk(Arc::new(AtomicU64::new(u64::MAX))));
        let limits = RememberedLimits::open_with(&dir, roomy());
        limits.put("a", 1).await;
        limits.flush_for_test().await.unwrap();
        let mut filler = std::fs::File::create(root.join("filler")).unwrap();
        while filler.write_all(&[0; 4096]).is_ok() {}
        while filler.write_all(&[0; 1]).is_ok() {}
        for n in 0..1000_u64 {
            limits.put(&n.to_string(), n).await;
        }
        let normal = RememberedLimits::open(&dir);
        normal.put("new", 1).await;
        assert!(normal.flush_for_test().await.is_err());
        let error = limits.flush_for_test().await.unwrap_err();
        assert!(error.to_string().contains("write"), "{error}");
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1, "no temp file");
        assert!(on_disk(&dir, "a"), "the old file is intact");
        assert_eq!(
            RememberedLimits::open_with(&dir, roomy()).get("a").await,
            Some(1)
        );
        limits.forget("a").await.unwrap();
        assert!(!on_disk(&dir, "a"));
        drop(filler);
        std::fs::remove_file(root.join("filler")).unwrap();
        limits.flush_for_test().await.unwrap();
        assert!(on_disk(&dir, "999") && !on_disk(&dir, "a"));
    }
}

//! Plain reads of a file that SQLite has open in this process.
//!
//! SQLite locks its files with POSIX record locks. Those belong to the
//! process, not to a descriptor: closing any descriptor of a file, also a
//! duplicate, releases every lock the process has on it.
//!
//! So open these files only through this module: the main file and the WAL
//! index (`-shm`) of a database that can be open. SQLite's own connections are
//! the exception, and the WAL has no such locks. A [`SharedFile`] is a holder
//! of the one descriptor of its file, which closes with the last holder. An open
//! database is one of the holders, until after its connection is closed. A
//! descriptor that could not be told which file it is of does not close while
//! it can be one of these files, and until then only files that are known here
//! open.
//!
//! One lock orders every open and close; reads, copies and flushes do not take
//! it. Its limit: while a disk hangs in an open or a close, those of all other
//! databases wait too. A file without a holder stays open until no connection
//! is being opened. Above [`PAUSE_ABOVE`] such files a new [`opening`] waits for
//! that moment, for [`IDLE_WAIT`] at most. This is a best effort, not a bound
//! on open files: when the wait runs out, nothing is closed, the opening goes
//! on, and later ones do not wait until the one that held it up is through. An
//! opening that stays stuck can therefore still use up the descriptors of the
//! process, for example where it may have 1,024.

use std::cell::Cell;
use std::collections::{BTreeSet, HashMap};
use std::fs::{File, Metadata};
use std::io::{self, BufReader, Read, Write};
use std::marker::PhantomData;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, LazyLock, Mutex, MutexGuard, PoisonError, Weak};
use std::time::Duration;

/// The buffer of a sequential read.
pub(crate) const READ_BUFFER: usize = 1 << 20;

/// With more files without a holder than this, a new opening pauses. Their
/// number can go above it.
const PAUSE_ABOVE: usize = 256;

/// How long a new opening waits at most for those before it.
const IDLE_WAIT: Duration = Duration::from_secs(1);

static REGISTRY: LazyLock<Mutex<Registry>> = LazyLock::new(Mutex::default);

/// Signalled when no connection is being opened, and when `held_up_by` changes.
static QUIET: Condvar = Condvar::new();

/// Openings that began to wait. Counted under the registry's lock.
#[cfg(test)]
static PAUSES: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

thread_local! {
    /// Live [`Opening`]s of this thread. It must not wait for its own.
    static OWN_OPENINGS: Cell<usize> = const { Cell::new(0) };
}

#[derive(Default)]
struct Registry {
    files: HashMap<FileKey, Entry>,
    /// A descriptor that could not be told which file it is of, with its path.
    /// It can be of any file here. There is one at most, see [`SharedFile::open`].
    unidentified: Option<(PathBuf, File)>,
    /// Live [`Opening`]s, in the order they began. No descriptor closes while
    /// there is one.
    openings: BTreeSet<u64>,
    next_opening: u64,
    /// The opening that a wait ran out on. Nobody waits until it is through.
    held_up_by: Option<u64>,
}

impl Registry {
    /// Whether a new opening should wait for the live ones.
    fn crowded(&self) -> bool {
        !self.openings.is_empty()
            && self.held_up_by.is_none()
            && self.files.values().filter(|file| file.holders == 0).count() > PAUSE_ABOVE
    }

    /// Look again which file the unidentified descriptor is of. When no
    /// connection is being opened, also close what nobody holds; what is still
    /// unidentified can be of a held file and closes only when there is none.
    fn settle(&mut self) {
        if let Some((path, file)) = self.unidentified.take() {
            if let Ok(metadata) = metadata_of(&file) {
                let key = key_of(&path, &metadata);
                if let Some(entry) = self.files.get_mut(&key) {
                    entry.spare.push(file);
                } else {
                    self.files.insert(key, Entry::new(file));
                }
            } else {
                self.unidentified = Some((path, file));
            }
        }
        if self.openings.is_empty() {
            self.files.retain(|_, entry| entry.holders > 0);
            if self.files.is_empty() {
                self.unidentified = None;
            }
        }
    }
}

struct Entry {
    file: Arc<File>,
    /// Extra descriptors of the same file, which may not close earlier.
    spare: Vec<File>,
    holders: usize,
}

fn registry() -> MutexGuard<'static, Registry> {
    REGISTRY.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Device and inode.
#[cfg(unix)]
#[derive(Clone, PartialEq, Eq, Hash)]
struct FileKey(u64, u64);

#[cfg(unix)]
fn key_of(_path: &Path, metadata: &Metadata) -> FileKey {
    use std::os::unix::fs::MetadataExt;
    FileKey(metadata.dev(), metadata.ino())
}

#[cfg(unix)]
fn read_at(file: &File, buffer: &mut [u8], offset: u64) -> io::Result<usize> {
    std::os::unix::fs::FileExt::read_at(file, buffer, offset)
}

// Locks belong to the handle here; the key only has to tell files apart.
#[cfg(windows)]
type FileKey = PathBuf;

#[cfg(windows)]
fn key_of(path: &Path, _metadata: &Metadata) -> FileKey {
    path.to_owned()
}

#[cfg(windows)]
fn read_at(file: &File, buffer: &mut [u8], offset: u64) -> io::Result<usize> {
    std::os::windows::fs::FileExt::seek_read(file, buffer, offset)
}

fn metadata_of(file: &File) -> io::Result<Metadata> {
    #[cfg(test)]
    if METADATA_FAILS.get() {
        return Err(io::Error::other("injected metadata failure"));
    }
    file.metadata()
}

#[cfg(test)]
thread_local! {
    /// Fails [`metadata_of`] on this thread.
    static METADATA_FAILS: Cell<bool> = const { Cell::new(false) };
}

/// A holder of the process's one descriptor of a file. It is read by
/// position, so holders do not disturb each other.
pub(crate) struct SharedFile {
    key: FileKey,
    /// The registry owns the descriptor: only it may close it, under its lock.
    file: Weak<File>,
}

impl SharedFile {
    pub(crate) fn open(path: &Path) -> io::Result<Self> {
        let mut registry = registry();
        let key = key_of(path, &std::fs::metadata(path)?);
        if let Some(entry) = registry.files.get_mut(&key) {
            return Ok(entry.hold(key));
        }
        if registry.unidentified.is_some() {
            registry.settle();
            if let Some(entry) = registry.files.get_mut(&key) {
                return Ok(entry.hold(key));
            }
            if registry.unidentified.is_some() {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "another open file is not identified yet",
                ));
            }
        }
        let file = File::open(path)?;
        // The path can lead to another file since the look above.
        let key = match metadata_of(&file) {
            Ok(metadata) => key_of(path, &metadata),
            Err(error) => {
                registry.unidentified = Some((path.to_owned(), file));
                registry.settle();
                return Err(error);
            }
        };
        if let Some(entry) = registry.files.get_mut(&key) {
            entry.spare.push(file);
            return Ok(entry.hold(key));
        }
        let mut entry = Entry::new(file);
        let shared = entry.hold(key.clone());
        registry.files.insert(key, entry);
        Ok(shared)
    }

    fn file(&self) -> Arc<File> {
        self.file.upgrade().expect("the registry keeps a held file")
    }

    pub(crate) fn len(&self) -> io::Result<u64> {
        Ok(self.file().metadata()?.len())
    }

    pub(crate) fn sync_all(&self) -> io::Result<()> {
        self.file().sync_all()
    }

    pub(crate) fn read_at(&self, buffer: &mut [u8], offset: u64) -> io::Result<usize> {
        read_at(&self.file(), buffer, offset)
    }

    /// The file from its start.
    pub(crate) fn reader(&self) -> SharedReader<'_> {
        SharedReader {
            file: self,
            offset: 0,
        }
    }

    pub(crate) fn copy_to(&self, target: &mut impl Write) -> io::Result<u64> {
        io::copy(
            &mut BufReader::with_capacity(READ_BUFFER, self.reader()),
            target,
        )
    }

    pub(crate) fn read_all(&self) -> io::Result<Vec<u8>> {
        let mut bytes = Vec::with_capacity(usize::try_from(self.len()?).unwrap_or(0));
        self.reader().read_to_end(&mut bytes)?;
        Ok(bytes)
    }
}

impl Entry {
    fn new(file: File) -> Self {
        Self {
            file: Arc::new(file),
            spare: Vec::new(),
            holders: 0,
        }
    }

    fn hold(&mut self, key: FileKey) -> SharedFile {
        self.holders += 1;
        SharedFile {
            key,
            file: Arc::downgrade(&self.file),
        }
    }
}

impl Drop for SharedFile {
    fn drop(&mut self) {
        let mut registry = registry();
        let idle = registry.openings.is_empty();
        if let Some(entry) = registry.files.get_mut(&self.key) {
            entry.holders -= 1;
            if entry.holders == 0 && idle {
                registry.files.remove(&self.key);
                if registry.unidentified.is_some() {
                    registry.settle();
                }
            }
        }
    }
}

pub(crate) struct SharedReader<'a> {
    file: &'a SharedFile,
    offset: u64,
}

impl Read for SharedReader<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let read = self.file.read_at(buffer, self.offset)?;
        self.offset += read as u64;
        Ok(read)
    }
}

/// Covers a connection that is not a holder yet, or never becomes one because
/// it is closed again soon. Take it before the connection is opened, and drop
/// it after the connection is held or closed.
pub(crate) struct Opening {
    id: u64,
    /// It belongs to its thread, see [`OWN_OPENINGS`].
    _thread: PhantomData<*const ()>,
}

/// Can wait up to [`IDLE_WAIT`], so call it on a blocking thread.
pub(crate) fn opening() -> Opening {
    opening_within(IDLE_WAIT)
}

fn opening_within(wait: Duration) -> Opening {
    let mut registry = registry();
    if OWN_OPENINGS.get() == 0 && registry.crowded() {
        #[cfg(test)]
        PAUSES.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let timeout;
        (registry, timeout) = QUIET
            .wait_timeout_while(registry, wait, |registry| registry.crowded())
            .unwrap_or_else(PoisonError::into_inner);
        if timeout.timed_out() {
            registry.held_up_by = registry.openings.first().copied();
            QUIET.notify_all();
        }
    }
    let id = registry.next_opening;
    registry.next_opening += 1;
    registry.openings.insert(id);
    OWN_OPENINGS.set(OWN_OPENINGS.get() + 1);
    Opening {
        id,
        _thread: PhantomData,
    }
}

impl Drop for Opening {
    fn drop(&mut self) {
        OWN_OPENINGS.set(OWN_OPENINGS.get() - 1);
        let mut registry = registry();
        registry.openings.remove(&self.id);
        if registry.held_up_by == Some(self.id) {
            registry.held_up_by = None;
        }
        if registry.openings.is_empty() {
            registry.settle();
            QUIET.notify_all();
        }
    }
}

/// An opening of another database, on a thread of its own, until it is dropped.
#[cfg(all(test, target_os = "linux"))]
pub(crate) struct OtherOpening(Option<(std::sync::mpsc::Sender<()>, std::thread::JoinHandle<()>)>);

#[cfg(all(test, target_os = "linux"))]
impl OtherOpening {
    pub(crate) fn begin() -> Self {
        let (end, ended) = std::sync::mpsc::channel::<()>();
        let (ready, begun) = std::sync::mpsc::channel();
        let thread = std::thread::spawn(move || {
            let _opening = opening();
            ready.send(()).unwrap();
            let _ = ended.recv();
        });
        begun.recv().unwrap();
        Self(Some((end, thread)))
    }
}

#[cfg(all(test, target_os = "linux"))]
impl Drop for OtherOpening {
    fn drop(&mut self) {
        if let Some((end, thread)) = self.0.take() {
            drop(end);
            thread.join().unwrap();
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use crate::test_support::process_locks;

    /// A database file with one connection that has taken its locks.
    fn database(directory: &tempfile::TempDir) -> (std::path::PathBuf, rusqlite::Connection) {
        let path = directory.path().join("main.db");
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute_batch(
            "PRAGMA journal_mode = WAL; CREATE TABLE t(v); INSERT INTO t VALUES (1)",
        )
        .unwrap();
        (path, conn)
    }

    fn descriptors(path: &Path) -> usize {
        std::fs::read_dir("/proc/self/fd")
            .unwrap()
            .filter_map(|entry| std::fs::read_link(entry.ok()?.path()).ok())
            .filter(|target| target == path)
            .count()
    }

    /// Other tests open connections too, which can put the close off.
    fn closes(path: &Path) -> bool {
        (0..1000).any(|_| {
            drop(opening());
            std::thread::sleep(std::time::Duration::from_millis(10));
            descriptors(path) == 0
        })
    }

    #[test]
    fn locks_last_until_the_last_holder_is_gone() {
        let directory = tempfile::tempdir().unwrap();
        let (path, conn) = database(&directory);
        let held = SharedFile::open(&path).unwrap();
        assert!(process_locks(&path));
        for _ in 0..3 {
            let mut copy = Vec::new();
            SharedFile::open(&path).unwrap().copy_to(&mut copy).unwrap();
            assert_eq!(copy, held.read_all().unwrap());
            assert_eq!(copy.len() as u64, held.len().unwrap());
        }
        assert!(process_locks(&path), "after the reads");
        // SQLite's descriptor and the shared one.
        assert_eq!(descriptors(&path), 2);
        drop(conn);
        drop(held);
        assert!(closes(&path));
    }

    #[test]
    fn nothing_closes_while_a_connection_is_being_opened() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("main.db");
        drop(database(&directory));
        // A reader that starts before the connection and ends after its locks.
        let reader = SharedFile::open(&path).unwrap();
        let opening = opening();
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.query_row("SELECT count(*) FROM t", [], |_| Ok(()))
            .unwrap();
        drop(reader);
        assert!(process_locks(&path), "after the reader");
        let held = SharedFile::open(&path).unwrap();
        drop(opening);
        assert!(process_locks(&path));
        drop(conn);
        drop(held);
        assert!(closes(&path));
    }

    #[test]
    fn a_file_that_cannot_be_identified_keeps_the_locks() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("main.db");
        drop(database(&directory));
        let opening = opening();
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.query_row("SELECT count(*) FROM t", [], |_| Ok(()))
            .unwrap();
        assert!(process_locks(&path));

        METADATA_FAILS.set(true);
        let failed = SharedFile::open(&path).map(drop);
        METADATA_FAILS.set(false);
        assert!(process_locks(&path), "after a look that failed");
        assert_eq!(failed.unwrap_err().to_string(), "injected metadata failure");

        // The end of the opening closes it no earlier than the held one.
        let held = SharedFile::open(&path).unwrap();
        drop(opening);
        assert!(process_locks(&path), "after the opening");
        drop(conn);
        drop(held);
        assert!(closes(&path));
    }

    #[test]
    fn a_replaced_file_is_another_file() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("file");
        std::fs::write(&path, b"old").unwrap();
        let old = SharedFile::open(&path).unwrap();
        std::fs::write(directory.path().join("next"), b"newer").unwrap();
        std::fs::rename(directory.path().join("next"), &path).unwrap();
        let new = SharedFile::open(&path).unwrap();
        assert_eq!(old.read_all().unwrap(), b"old");
        assert_eq!(new.read_all().unwrap(), b"newer");
    }

    fn idle() -> usize {
        let registry = registry();
        registry.files.values().filter(|f| f.holders == 0).count()
    }

    /// Leaves `count` files without a holder, while an opening keeps them.
    fn leave_idle(directory: &Path, count: usize) {
        for number in 0..count {
            let path = directory.join(number.to_string());
            std::fs::write(&path, b"x").unwrap();
            drop(SharedFile::open(&path).unwrap());
        }
    }

    #[test]
    fn one_file_at_most_is_not_identified() {
        crate::test_support::run_alone("open_files::tests::unidentified_alone");
    }

    #[test]
    #[ignore = "another test starts it in a process of its own"]
    fn unidentified_alone() {
        let (held_directory, directory) =
            (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let (held_path, held_conn) = database(&held_directory);
        let held = SharedFile::open(&held_path).unwrap();
        // A connection that is not a holder yet, so nothing knows its file.
        let opening = opening();
        let (path, conn) = database(&directory);
        let own = descriptors(&path);
        let other_path = directory.path().join("other");
        std::fs::write(&other_path, b"x").unwrap();
        let locked = || process_locks(&held_path) && process_locks(&path);
        assert!(locked());

        METADATA_FAILS.set(true);
        let failure = || SharedFile::open(&path).map(drop).unwrap_err();
        assert_eq!(failure().to_string(), "injected metadata failure");
        for _ in 0..100 {
            assert_eq!(failure().kind(), io::ErrorKind::WouldBlock);
            assert_eq!(descriptors(&path), own + 1);
            assert!(locked(), "after a refusal");
        }
        // A file that is known still opens.
        drop(SharedFile::open(&held_path).unwrap());

        // Once it can be identified, others open, and it stays while it is held.
        METADATA_FAILS.set(false);
        let now_held = SharedFile::open(&path).unwrap();
        assert!(registry().unidentified.is_none());
        assert_eq!(descriptors(&path), own + 1);
        drop(SharedFile::open(&other_path).unwrap());
        drop(opening);
        assert!(locked(), "after the opening");
        drop(conn);
        drop(now_held);
        assert_eq!(descriptors(&path), 0);
        assert!(process_locks(&held_path));
        drop((held_conn, held));
        assert_eq!(descriptors(&held_path), 0);
    }

    /// The registry belongs to the process, so these run in one of their own.
    #[test]
    fn many_idle_files_make_a_new_opening_wait() {
        crate::test_support::run_alone("open_files::tests::alone");
    }

    #[test]
    #[ignore = "another test starts it in a process of its own"]
    fn alone() {
        let directory = tempfile::tempdir().unwrap();
        let pauses = || PAUSES.load(std::sync::atomic::Ordering::SeqCst);
        // Longer than this test: a wait ends because the way is free.
        let long = Duration::from_secs(600);

        // Up to the threshold nobody waits.
        let other = OtherOpening::begin();
        leave_idle(directory.path(), PAUSE_ABOVE);
        drop(opening());
        assert_eq!((pauses(), idle()), (0, PAUSE_ABOVE));

        // Above it a new opening waits for the live one, and finds all closed.
        leave_idle(directory.path(), PAUSE_ABOVE + 1);
        let waiting = std::thread::spawn(move || {
            let opening = opening_within(long);
            let found = idle();
            drop(opening);
            found
        });
        while pauses() == 0 {
            assert!(!waiting.is_finished(), "it did not wait");
            std::thread::yield_now();
        }
        drop(other);
        assert_eq!(waiting.join().unwrap(), 0);

        // It never waits for an opening of its own thread.
        let outer = opening();
        leave_idle(directory.path(), PAUSE_ABOVE + 1);
        drop(opening());
        assert_eq!(pauses(), 1);
        drop(outer);
        assert_eq!(idle(), 0);

        // When a wait runs out, nothing closes, and later openings do not wait
        // before the stuck one is through.
        let stuck = OtherOpening::begin();
        leave_idle(directory.path(), PAUSE_ABOVE + 1);
        drop(opening_within(Duration::ZERO));
        assert_eq!(pauses(), 2);
        for _ in 0..10 {
            drop(opening_within(long));
        }
        assert_eq!((pauses(), idle()), (2, PAUSE_ABOVE + 1));
        drop(stuck);
        assert_eq!(idle(), 0);
        assert!(registry().held_up_by.is_none());

        // A file that cannot be identified at all closes when nothing is held.
        let unknown = directory.path().join("0");
        let held = SharedFile::open(&directory.path().join("1")).unwrap();
        METADATA_FAILS.set(true);
        assert!(SharedFile::open(&unknown).is_err());
        assert_eq!(descriptors(&unknown), 1);
        drop(held);
        assert_eq!(descriptors(&unknown), 0);
        METADATA_FAILS.set(false);
    }
}

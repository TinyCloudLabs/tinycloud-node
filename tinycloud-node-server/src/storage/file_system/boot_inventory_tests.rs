use super::*;
use std::fs;

// Sequential reference for the two layouts. DirEntry::metadata does not follow
// a link: legacy counts the link's own bytes; sealed counts regular files only.
fn reference_leaf(path: &Path, sealed: bool) -> (u64, HashMap<PathBuf, u64>) {
    let mut stages = HashMap::new();
    let mut total = 0;
    for entry in fs::read_dir(path).unwrap() {
        let entry = entry.unwrap();
        let metadata = entry.metadata().unwrap();
        if metadata.is_dir() || (sealed && !metadata.is_file()) {
            continue;
        }
        let is_stage = metadata.is_file()
            && entry
                .file_name()
                .to_str()
                .unwrap()
                .starts_with(".tc-stage-");
        let bytes = metadata.len();
        if is_stage {
            stages.insert(entry.path(), bytes);
        }
        total += if sealed && !is_stage {
            plaintext_len(bytes).unwrap_or(0)
        } else {
            bytes
        };
    }
    (total, stages)
}

fn file_at(dir: &Path, name: &str, bytes: u64) {
    fs::File::create(dir.join(name))
        .unwrap()
        .set_len(bytes)
        .unwrap();
}

#[tokio::test]
async fn boot_inventory_matches_the_sequential_reference_at_open() {
    use tinycloud_core::at_rest::ciphertext_len;

    let root = tempfile::tempdir().unwrap();
    let owner = root.path().join("key:test");
    let plain = owner.join("one");
    let empty = owner.join("empty");
    let sealed = root.path().join(SEALED_DIR).join("tag");
    #[cfg(unix)]
    let outside = tempfile::tempdir().unwrap();
    for dir in [
        &plain,
        &empty,
        &sealed,
        &plain.join("nested"),
        &sealed.join("nested"),
    ] {
        fs::create_dir_all(dir).unwrap();
    }
    file_at(&plain, "value", 61);
    file_at(&plain, ".tc-stage-plain", 37);
    file_at(&plain.join("nested"), "not-counted", 991);
    file_at(&sealed, "value", ciphertext_len(73).unwrap());
    file_at(&sealed, "impossible", 5);
    file_at(&sealed, ".tc-stage-sealed", 19);
    file_at(
        &sealed.join("nested"),
        "not-counted",
        ciphertext_len(991).unwrap(),
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        file_at(outside.path(), ".tc-stage-outside", 979);
        symlink(
            outside.path().join(".tc-stage-outside"),
            plain.join(".tc-stage-link"),
        )
        .unwrap();
        symlink(
            outside.path().join(".tc-stage-outside"),
            sealed.join(".tc-stage-link"),
        )
        .unwrap();
        symlink(outside.path(), owner.join("linked-space")).unwrap();
        symlink(
            outside.path(),
            root.path().join(SEALED_DIR).join("linked-tag"),
        )
        .unwrap();
        symlink(&owner, root.path().join("invalid-owner-link")).unwrap();
    }
    let (plain_total, mut stages) = reference_leaf(&plain, false);
    let (sealed_total, sealed_stages) = reference_leaf(&sealed, true);
    assert_eq!(sealed_total, 92);
    stages.extend(sealed_stages);

    let store = FileSystemConfig::new(root.path()).open().await.unwrap();
    let one = "tinycloud:key:test:one".parse().unwrap();
    let empty = "tinycloud:key:test:empty".parse().unwrap();
    let link = "tinycloud:key:test:linked-space".parse().unwrap();
    let unknown = "tinycloud:key:test:unknown".parse().unwrap();
    assert_eq!(store.sizes.get_size(&one, None).await, Some(plain_total));
    assert_eq!(
        store.sizes.get_size(&one, Some("tag")).await,
        Some(plain_total + sealed_total)
    );
    assert_eq!(store.sizes.get_size(&empty, None).await, Some(0));
    assert_eq!(store.sizes.get_size(&link, None).await, None);
    assert_eq!(
        store.sizes.get_size(&unknown, Some("linked-tag")).await,
        None
    );
    assert_eq!(*store.boot_stages.lock().await, stages);
}

#[tokio::test]
async fn boot_inventory_refuses_an_invalid_owner_directory() {
    let root = tempfile::tempdir().unwrap();
    fs::create_dir_all(root.path().join("key:test/valid")).unwrap();
    fs::create_dir(root.path().join("invalid-owner")).unwrap();
    let error = FileSystemConfig::new(root.path()).open().await.unwrap_err();
    assert_eq!(error.kind(), ErrorKind::InvalidData);
}

#[tokio::test]
#[cfg(unix)]
async fn boot_inventory_refuses_an_unreadable_leaf() {
    use std::os::unix::fs::PermissionsExt;
    let root = tempfile::tempdir().unwrap();
    for name in ["one", "two", "three", "four", "five"] {
        fs::create_dir_all(root.path().join("key:test").join(name)).unwrap();
    }
    let leaf = root.path().join("key:test/two");
    let permissions = fs::metadata(&leaf).unwrap().permissions();
    fs::set_permissions(&leaf, fs::Permissions::from_mode(0o000)).unwrap();
    let inaccessible = fs::read_dir(&leaf).is_err(); // root may bypass permissions
    let result = FileSystemConfig::new(root.path()).open().await;
    fs::set_permissions(&leaf, permissions).unwrap();
    if inaccessible {
        assert_eq!(result.unwrap_err().kind(), ErrorKind::PermissionDenied);
    }
}

#[tokio::test]
#[cfg(unix)]
async fn boot_inventory_counts_a_linked_sealed_root() {
    use tinycloud_core::at_rest::ciphertext_len;

    let fixture = tempfile::tempdir().unwrap();
    let root = fixture.path().join("blocks");
    let sealed = root.join("v1");
    let tag = sealed.join("tag");
    fs::create_dir_all(&tag).unwrap();
    file_at(&tag, "object", ciphertext_len(73).unwrap());
    file_at(&tag, ".tc-stage-torn", 19);
    let (bytes, stages) = reference_leaf(&tag, true);
    let target = fixture.path().join("sealed");
    // Move the tree behind a link without changing the configured path.
    fs::rename(&sealed, &target).unwrap();
    std::os::unix::fs::symlink(&target, &sealed).unwrap();

    let store = FileSystemConfig::new(&root).open().await.unwrap();
    let space = "tinycloud:key:test:sealed".parse().unwrap();
    assert_eq!(store.sizes.get_size(&space, Some("tag")).await, Some(bytes));
    assert_eq!(*store.boot_stages.lock().await, stages);
}

#[tokio::test]
#[cfg(unix)]
async fn boot_inventory_treats_a_dangling_sealed_root_as_missing() {
    let root = tempfile::tempdir().unwrap();
    let plain = root.path().join("key:test/plain");
    fs::create_dir_all(&plain).unwrap();
    file_at(&plain, ".tc-stage-torn", 19);
    std::os::unix::fs::symlink("missing", root.path().join("v1")).unwrap();

    let store = FileSystemConfig::new(root.path()).open().await.unwrap();
    let space = "tinycloud:key:test:plain".parse().unwrap();
    assert_eq!(store.sizes.get_size(&space, Some("tag")).await, Some(19));
    assert_eq!(
        *store.boot_stages.lock().await,
        reference_leaf(&plain, false).1
    );
}

#[tokio::test]
async fn boot_inventory_refuses_a_sealed_root_that_is_a_file() {
    let root = tempfile::tempdir().unwrap();
    file_at(root.path(), "v1", 19);
    let expected = fs::read_dir(root.path().join("v1")).unwrap_err().kind();
    let error = FileSystemConfig::new(root.path()).open().await.unwrap_err();
    assert_eq!(error.kind(), expected);
}

#[tokio::test]
#[cfg(unix)]
async fn boot_inventory_refuses_a_sealed_root_link_loop() {
    let root = tempfile::tempdir().unwrap();
    let sealed = root.path().join("v1");
    std::os::unix::fs::symlink("v1", &sealed).unwrap();
    let expected = fs::read_dir(&sealed).unwrap_err();
    let error = FileSystemConfig::new(root.path()).open().await.unwrap_err();
    assert_eq!(error.raw_os_error(), expected.raw_os_error());
}

#[tokio::test]
#[cfg(unix)]
async fn boot_inventory_reports_a_legacy_error_before_a_sealed_root_error() {
    use std::os::unix::fs::PermissionsExt;

    let root = tempfile::tempdir().unwrap();
    let leaf = root.path().join("key:test/plain");
    fs::create_dir_all(&leaf).unwrap();
    fs::create_dir(root.path().join("key:test/empty")).unwrap();
    file_at(root.path(), "v1", 19);
    let permissions = fs::metadata(&leaf).unwrap().permissions();
    fs::set_permissions(&leaf, fs::Permissions::from_mode(0o000)).unwrap();
    let inaccessible = fs::read_dir(&leaf).is_err(); // root may bypass permissions
    let result = FileSystemConfig::new(root.path()).open().await;
    fs::set_permissions(&leaf, permissions).unwrap();
    if inaccessible {
        assert_eq!(result.unwrap_err().kind(), ErrorKind::PermissionDenied);
    }
}

#[tokio::test]
#[cfg(target_os = "linux")]
async fn boot_inventory_lists_each_leaf_once() {
    use std::{ffi::CString, os::fd::FromRawFd, os::unix::ffi::OsStrExt};

    let root = tempfile::tempdir().unwrap();
    let fd = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
    assert!(fd >= 0, "{}", IoError::last_os_error());
    let mut watch = unsafe { fs::File::from_raw_fd(fd) };
    for relative in ["key:test/plain", "v1/tag"] {
        let leaf = root.path().join(relative);
        fs::create_dir_all(&leaf).unwrap();
        file_at(&leaf, ".tc-stage-torn", 42);
        let path = CString::new(leaf.as_os_str().as_bytes()).unwrap();
        let wd = unsafe {
            libc::inotify_add_watch(
                fd,
                path.as_ptr(),
                libc::IN_OPEN | libc::IN_CLOSE_NOWRITE | libc::IN_ONLYDIR,
            )
        };
        assert!(wd >= 0, "{}", IoError::last_os_error());
    }

    let store = FileSystemConfig::new(root.path()).open().await.unwrap();
    assert_eq!(store.boot_stages.lock().await.len(), 2);

    // OPEN and CLOSE do not coalesce. An additional listing emits another pair.
    let mut buf = [0; 1024];
    let len = std::io::Read::read(&mut watch, &mut buf).unwrap();
    let mut opens = HashMap::new();
    let mut pos = 0;
    while pos < len {
        let event = unsafe {
            buf.as_ptr()
                .add(pos)
                .cast::<libc::inotify_event>()
                .read_unaligned()
        };
        if event.mask & libc::IN_OPEN != 0 && event.mask & libc::IN_ISDIR != 0 {
            *opens.entry(event.wd).or_insert(0_u32) += 1;
        }
        pos += std::mem::size_of::<libc::inotify_event>() + event.len as usize;
    }
    assert_eq!(opens.len(), 2, "both leaf directories must be listed");
    assert!(opens.values().all(|count| *count == 1), "{opens:?}");
}

#[test]
#[cfg(unix)]
fn boot_inventory_counts_leaf_names_without_utf8() {
    use std::os::unix::ffi::OsStrExt;
    use tinycloud_core::at_rest::ciphertext_len;

    let fixture = tempfile::tempdir().unwrap();
    let name = std::ffi::OsStr::from_bytes(b".tc-stage-\xff");
    let plain = fixture.path().join("key:test/legacy");
    let sealed = fixture.path().join("v1/tag");
    fs::create_dir_all(&plain).unwrap();
    fs::create_dir_all(&sealed).unwrap();
    fs::File::create(plain.join(name))
        .unwrap()
        .set_len(11)
        .unwrap();
    fs::File::create(sealed.join(name))
        .unwrap()
        .set_len(ciphertext_len(19).unwrap())
        .unwrap();

    let inventory = scan_inventory(fixture.path()).unwrap();
    let space: SpaceId = "tinycloud:key:test:legacy".parse().unwrap();
    assert_eq!(inventory.spaces.get(&space), Some(&11));
    assert_eq!(inventory.sealed.get("tag"), Some(&19));
    assert!(inventory.stages.is_empty());
}

#[test]
fn boot_inventory_resolves_canonical_aliases_in_listing_order() {
    let fixture = tempfile::tempdir().unwrap();
    let owners = [
        "pkh:eip155:1:0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "pkh:eip155:1:0xAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
    ];
    let mut stages = HashMap::new();
    for (i, owner) in owners.into_iter().enumerate() {
        let dir = fixture.path().join(owner);
        for n in 0..65 {
            fs::create_dir_all(dir.join(format!("other-{n}"))).unwrap();
        }
        let shared = dir.join("shared");
        fs::create_dir(&shared).unwrap();
        file_at(&shared, "blob", 20 + i as u64);
        for j in 0..73 {
            let name = format!(".tc-stage-{j}");
            let bytes = 10 + i as u64 + j;
            file_at(&shared, &name, bytes);
            stages.insert(shared.join(name), bytes);
        }
    }
    let last = fs::read_dir(fixture.path())
        .unwrap()
        .last()
        .unwrap()
        .unwrap()
        .path();
    let (expected, _) = reference_leaf(&last.join("shared"), false);
    let shared: SpaceId = format!("tinycloud:{}:shared", owners[0]).parse().unwrap();
    let inventory = scan_inventory(fixture.path()).unwrap();
    assert_eq!(inventory.spaces.get(&shared), Some(&expected));
    assert_eq!(inventory.stages, stages);
}

fn walk_test_inventory(
    mut jobs: std::ops::Range<usize>,
    walk: impl Fn(usize) -> Result<usize, IoError> + Sync,
) -> Result<Vec<usize>, IoError> {
    let mut results = Vec::new();
    walk_inventory(
        |visit| jobs.try_for_each(visit),
        walk,
        |item| results.push(item),
    )?;
    Ok(results)
}

#[test]
fn boot_inventory_refuses_a_panicked_walk_after_all_walks_exit() {
    use std::{
        sync::{mpsc, Condvar, Mutex},
        time::Duration,
    };
    let (starting, starts) = mpsc::channel();
    let (panicking, panic_started) = mpsc::channel();
    let (may_panic, wait_panic) = mpsc::channel();
    let (complete, completed) = mpsc::channel();
    let gate = Arc::new((Mutex::new(false), Condvar::new()));
    let walk_gate = gate.clone();
    let scanner = thread::spawn(move || {
        let wait_panic = Mutex::new(wait_panic);
        let result = walk_test_inventory(0..4, |i| {
            starting.send(()).unwrap();
            if i == 0 {
                wait_panic
                    .lock()
                    .unwrap()
                    .recv_timeout(Duration::from_secs(5))
                    .unwrap();
                panicking.send(()).unwrap();
                panic!("injected walk panic");
            }
            let (released, unblock) = &*walk_gate;
            let _guard = unblock
                .wait_timeout_while(
                    released.lock().unwrap(),
                    Duration::from_secs(5),
                    |released| !*released,
                )
                .unwrap();
            Ok(i)
        });
        complete.send(result).unwrap();
    });
    let concurrent = (0..4)
        .take_while(|_| starts.recv_timeout(Duration::from_secs(5)).is_ok())
        .count();
    let _ = may_panic.send(());
    let started = panic_started.recv_timeout(Duration::from_secs(5));
    let early = completed.recv_timeout(Duration::from_millis(100));
    *gate.0.lock().unwrap() = true;
    gate.1.notify_all();
    scanner.join().unwrap();
    assert_eq!(concurrent, 4);
    assert!(started.is_ok());
    assert!(matches!(early, Err(mpsc::RecvTimeoutError::Timeout)));
    assert_eq!(
        completed.recv().unwrap().unwrap_err().to_string(),
        "inventory walk panicked"
    );
}

#[test]
fn boot_inventory_refuses_byte_count_overflow() {
    for sealed in [false, true] {
        assert!(add_inventory_bytes(u64::MAX - 1, 2, sealed).is_err());
    }
}

#[test]
fn boot_inventory_bounds_walks_and_joins_them_before_returning_an_error() {
    use std::{
        sync::{mpsc, Condvar, Mutex},
        thread,
        time::Duration,
    };

    let (active, started) = mpsc::channel();
    let (allow_error, wait_error) = mpsc::channel();
    let (failed, wait_failed) = mpsc::channel();
    let (completed, outcome) = mpsc::channel();
    let gate = Arc::new((Mutex::new(false), Condvar::new()));
    let walk_gate = gate.clone();
    let timeout = Duration::from_secs(5);
    let no_progress = Duration::from_millis(150);
    let walkers = thread::spawn(move || {
        let wait_error = Mutex::new(wait_error);
        let result = walk_test_inventory(0..5, |i| {
            let _ = active.send(i);
            if i == 0 {
                wait_error
                    .lock()
                    .unwrap()
                    .recv_timeout(timeout * 3)
                    .unwrap();
                let _ = failed.send(());
                Err(IoError::new(ErrorKind::PermissionDenied, "one leaf failed"))
            } else {
                let (released, unblock) = &*walk_gate;
                let _released = unblock
                    .wait_timeout_while(released.lock().unwrap(), timeout * 3, |released| {
                        !*released
                    })
                    .unwrap();
                Ok(i)
            }
        });
        let _ = completed.send(result);
    });
    let first = (0..4)
        .map_while(|_| started.recv_timeout(timeout).ok())
        .collect::<Vec<_>>();
    let fifth = started.recv_timeout(no_progress).ok();
    allow_error.send(()).unwrap();
    wait_failed.recv_timeout(timeout).unwrap();
    let early = outcome.recv_timeout(no_progress).ok();
    *gate.0.lock().unwrap() = true;
    gate.1.notify_all();
    let result = match early {
        Some(_) => panic!("the inventory returned while another walk was still blocked"),
        None => outcome.recv_timeout(timeout).unwrap(),
    };
    walkers.join().unwrap();
    assert_eq!(first.len(), 4, "four walks must be able to make progress");
    assert_eq!(fifth, None, "more than four simultaneous walks");
    assert_eq!(result.unwrap_err().kind(), ErrorKind::PermissionDenied);
}

#[test]
fn boot_inventory_reports_the_first_walk_error_in_listing_order() {
    use std::{sync::mpsc, time::Duration};

    let (release, wait) = mpsc::channel();
    let wait = SyncMutex::new(wait);
    let error = walk_test_inventory(0..2, |index| match index {
        0 => {
            wait.lock()
                .unwrap()
                .recv_timeout(Duration::from_secs(5))
                .unwrap();
            Err(IoError::new(ErrorKind::PermissionDenied, "first leaf"))
        }
        _ => {
            release.send(()).unwrap();
            Err(IoError::new(ErrorKind::NotFound, "second leaf"))
        }
    })
    .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::PermissionDenied);
}

#[test]
fn boot_inventory_records_every_stage_from_concurrent_leaves() {
    let root = tempfile::tempdir().unwrap();
    let mut stages = HashMap::new();
    for leaf in 0..64 {
        for dir in [
            root.path().join("key:test").join(format!("s{leaf}")),
            root.path().join(SEALED_DIR).join(format!("t{leaf}")),
        ] {
            fs::create_dir_all(&dir).unwrap();
            for file in 0..64 {
                let name = format!(".tc-stage-{file}");
                let bytes = leaf * 7 + file;
                file_at(&dir, &name, bytes);
                stages.insert(dir.join(name), bytes);
            }
        }
    }
    // Repeat so that walks reach the shared stage map at the same time.
    for _ in 0..16 {
        let inventory = scan_inventory(root.path()).unwrap();
        assert_eq!(inventory.stages.len(), stages.len());
        assert!(inventory.stages == stages);
    }
}

#[test]
fn boot_inventory_buffers_no_more_leaves_for_a_longer_listing() {
    use std::cell::Cell;

    let most_buffered = |leaves: usize| {
        let buffered = Cell::new(0_usize);
        let most = Cell::new(0);
        walk_inventory(
            |visit| {
                (0..leaves).try_for_each(|leaf| {
                    buffered.set(buffered.get() + 1);
                    most.set(most.get().max(buffered.get()));
                    visit(leaf)
                })
            },
            Ok,
            |_| buffered.set(buffered.get() - 1),
        )
        .unwrap();
        assert_eq!(buffered.get(), 0);
        most.get()
    };
    assert_eq!(most_buffered(4_096), most_buffered(8_192));
}

#[test]
fn boot_inventory_reports_a_discovered_leaf_error_before_a_later_listing_error() {
    let error = walk_inventory(
        |visit| {
            visit(())?;
            Err(IoError::new(ErrorKind::NotFound, "listing error"))
        },
        |()| {
            Err::<(), _>(IoError::new(
                ErrorKind::PermissionDenied,
                "earlier leaf error",
            ))
        },
        |()| unreachable!(),
    )
    .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::PermissionDenied);
}

#[test]
fn boot_inventory_warns_once_with_only_the_number_of_skipped_spaces() {
    #[derive(Clone, Default)]
    struct Capture(Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for Capture {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    let root = tempfile::tempdir().unwrap();
    for space in ["FIRST-private", "SECOND-private", "valid"] {
        fs::create_dir_all(root.path().join("key:test").join(space)).unwrap();
    }
    let log = Capture::default();
    let copy = log.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_writer(move || copy.clone())
        .finish();
    file_at(root.path(), "v1", 19);
    let result = tracing::subscriber::with_default(subscriber, || scan_inventory(root.path()));
    assert!(result.is_err());

    let log = log.0.lock().unwrap();
    let text = std::str::from_utf8(&log).unwrap();
    assert_eq!(
        text.matches("skipped invalid space directories while measuring storage")
            .count(),
        1,
        "{text}",
    );
    assert!(text.contains("skipped_space_directories=2"), "{text}");
    assert!(!text.contains("private"), "{text}");
}

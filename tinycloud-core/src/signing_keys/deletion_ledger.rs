//! Append-only deletion ledger for node signing keys, kept outside the database
//! with crash-safe recovery and fsync parity with the encryption deletion ledger.

use std::{
    collections::{BTreeSet, HashMap, HashSet},
    fs::{File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        Mutex,
    },
    time::{Duration, Instant},
};

use sea_orm::{ActiveModelTrait, ActiveValue::Set, ConnectionTrait, EntityTrait, TransactionTrait};
use serde::{Deserialize, Serialize};
use tinycloud_auth::identity::canonicalize_principal;

use crate::{db::begin_write_transaction, models::signing_key};

use super::key_id::validate_key_path;

pub const KEY_STATE_ACTIVE: &str = "active";
pub const KEY_STATE_BLOCKED: &str = "blocked";
pub const KEY_STATE_DELETED: &str = "deleted";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SigningLedgerKey {
    pub key_path: String,
    pub key_version: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub holder_did: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SigningIntent {
    pub op: String,
    pub owner_did: String,
    pub keys: Vec<SigningLedgerKey>,
    pub deleted_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SigningCommitted {
    pub committed: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SigningAborted {
    pub aborted: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum SigningRecord {
    Intent(SigningIntent),
    Committed(SigningCommitted),
    Aborted(SigningAborted),
}

impl SigningRecord {
    pub fn committed(op: &str) -> Self {
        Self::Committed(SigningCommitted {
            committed: op.to_string(),
        })
    }

    pub fn aborted(op: &str) -> Self {
        Self::Aborted(SigningAborted {
            aborted: op.to_string(),
        })
    }
}

#[derive(Debug, thiserror::Error)]
pub enum SigningDeletionLedgerError {
    #[error("signing deletion ledger I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("signing deletion ledger path is invalid: {0}")]
    Path(&'static str),
    #[error("signing deletion ledger entry could not be encoded: {0}")]
    Encode(#[from] serde_json::Error),
    #[error("signing deletion ledger is locked by another process")]
    LockHeld,
    #[error("signing deletion ledger line {0} is malformed")]
    Malformed(usize),
    #[error("signing deletion ledger holds {0} invalid key entries")]
    Refused(usize),
    #[error("database error: {0}")]
    Db(#[from] sea_orm::DbErr),
}

impl SigningDeletionLedgerError {
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Io(_) => "io",
            Self::Path(_) => "path",
            Self::Encode(_) => "encode",
            Self::LockHeld => "lock_held",
            Self::Malformed(_) => "malformed",
            Self::Refused(_) => "refused",
            Self::Db(_) => "db",
        }
    }
}

pub fn validate_path(path: &Path) -> Result<(), &'static str> {
    let text = path.to_str().ok_or("must be valid UTF-8")?;
    if text.is_empty() || text.contains('\0') {
        return Err("must not be empty");
    }
    if !path.is_absolute() {
        return Err("must be an absolute path");
    }
    if path.file_name().is_none() || text.ends_with('/') {
        return Err("must name a file");
    }
    if path
        .components()
        .any(|part| matches!(part, std::path::Component::ParentDir))
    {
        return Err("must not contain `..`");
    }
    Ok(())
}

const LOCK_RETRY_INTERVAL: Duration = Duration::from_millis(500);
const LOCK_WAIT_LIMIT: Duration = Duration::from_secs(60);

fn lock_path(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(".lock");
    PathBuf::from(name)
}

fn prune_temp_path(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(".prune.tmp");
    PathBuf::from(name)
}

fn remove_if_present(path: &Path) -> std::io::Result<()> {
    match std::fs::remove_file(path) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(error),
        _ => Ok(()),
    }
}

fn sync_parent(path: &Path) -> std::io::Result<()> {
    match path.parent() {
        Some(parent) => File::open(parent)?.sync_all(),
        None => Ok(()),
    }
}

fn open_ledger_file(path: &Path, create: bool) -> std::io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true).append(true).create(create);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let file = options.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(file)
}

fn write_prune_temp(temp: &Path, bytes: &[u8]) -> std::io::Result<()> {
    remove_if_present(temp)?;
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(temp)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    file.write_all(bytes)?;
    file.sync_all()
}

#[cfg(unix)]
fn try_lock_exclusive(file: &File) -> std::io::Result<bool> {
    use std::os::unix::io::AsRawFd;
    loop {
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc == 0 {
            return Ok(true);
        }
        let error = std::io::Error::last_os_error();
        match error.kind() {
            std::io::ErrorKind::WouldBlock => return Ok(false),
            std::io::ErrorKind::Interrupted => continue,
            _ => return Err(error),
        }
    }
}

#[cfg(not(unix))]
fn try_lock_exclusive(_file: &File) -> std::io::Result<bool> {
    Ok(true)
}

fn acquire_lock(
    path: &Path,
    interval: Duration,
    limit: Duration,
) -> Result<File, SigningDeletionLedgerError> {
    let mut options = OpenOptions::new();
    options.write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let lock_file = options.open(lock_path(path))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        lock_file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    let started = Instant::now();
    loop {
        if try_lock_exclusive(&lock_file)? {
            return Ok(lock_file);
        }
        if started.elapsed() >= limit {
            return Err(SigningDeletionLedgerError::LockHeld);
        }
        std::thread::sleep(interval);
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct SigningLedgerContents {
    pub records: Vec<SigningRecord>,
    pub torn_tail: bool,
}

impl SigningLedgerContents {
    pub fn open_intents(&self) -> Vec<&SigningIntent> {
        let settled: HashSet<&str> = self
            .records
            .iter()
            .filter_map(|record| match record {
                SigningRecord::Committed(SigningCommitted { committed }) => {
                    Some(committed.as_str())
                }
                SigningRecord::Aborted(SigningAborted { aborted }) => Some(aborted.as_str()),
                SigningRecord::Intent(_) => None,
            })
            .collect();
        self.records
            .iter()
            .filter_map(|record| match record {
                SigningRecord::Intent(intent) if !settled.contains(intent.op.as_str()) => {
                    Some(intent)
                }
                _ => None,
            })
            .collect()
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SigningReplayReport {
    pub applied: usize,
    pub missing: usize,
    pub skipped_newer: usize,
    pub refused: usize,
    pub aborted: usize,
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SigningPruneReport {
    pub pruned_operations: usize,
    pub pruned_lines: usize,
    pub skipped_open: usize,
    pub kept_lines: usize,
}

fn repair_tail(file: &mut File) -> Result<(), SigningDeletionLedgerError> {
    file.seek(SeekFrom::Start(0))?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)?;
    if bytes.last().is_none_or(|last| *last == b'\n') {
        return Ok(());
    }
    let start = bytes
        .iter()
        .rposition(|byte| *byte == b'\n')
        .map_or(0, |at| at + 1);
    if serde_json::from_slice::<SigningRecord>(&bytes[start..]).is_ok() {
        file.write_all(b"\n")?;
        return Ok(());
    }
    file.set_len(start as u64)?;
    Ok(())
}

pub fn read(path: &Path) -> Result<SigningLedgerContents, SigningDeletionLedgerError> {
    let mut file = match File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(SigningLedgerContents::default())
        }
        Err(error) => return Err(error.into()),
    };
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)?;
    let torn_tail = bytes.last().is_some_and(|last| *last != b'\n');
    let lines: Vec<&[u8]> = bytes.split_inclusive(|byte| *byte == b'\n').collect();
    let complete = if torn_tail {
        lines.len().saturating_sub(1)
    } else {
        lines.len()
    };
    let mut records = Vec::new();
    for (index, line) in lines[..complete].iter().enumerate() {
        if line.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        let record: SigningRecord = serde_json::from_slice(line)
            .map_err(|_| SigningDeletionLedgerError::Malformed(index + 1))?;
        records.push(record);
    }
    if torn_tail {
        if let Some(last) = lines.last() {
            if let Ok(record) = serde_json::from_slice::<SigningRecord>(last) {
                records.push(record);
            }
        }
    }
    Ok(SigningLedgerContents { records, torn_tail })
}

#[derive(Debug)]
pub struct SigningDeletionLedger {
    path: PathBuf,
    file: Mutex<File>,
    unrepaired: AtomicBool,
    _lock: File,
}

impl SigningDeletionLedger {
    pub fn open(path: &Path) -> Result<Self, SigningDeletionLedgerError> {
        validate_path(path).map_err(SigningDeletionLedgerError::Path)?;
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let lock = acquire_lock(path, LOCK_RETRY_INTERVAL, LOCK_WAIT_LIMIT)?;
        remove_if_present(&prune_temp_path(path))?;
        let created = !path.exists();
        let mut file = open_ledger_file(path, true)?;
        repair_tail(&mut file)?;
        file.sync_all()?;
        if created {
            sync_parent(path)?;
        }
        Ok(Self {
            path: path.to_path_buf(),
            file: Mutex::new(file),
            unrepaired: AtomicBool::new(false),
            _lock: lock,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn append_seq(&self, record: &SigningRecord) -> Result<u64, SigningDeletionLedgerError> {
        if self.unrepaired.load(Ordering::SeqCst) {
            return Err(SigningDeletionLedgerError::Io(std::io::Error::other(
                "signing deletion ledger is unrepaired after a failed write",
            )));
        }
        let mut line = serde_json::to_vec(record)?;
        line.push(b'\n');
        let mut file = self
            .file
            .lock()
            .map_err(|_| SigningDeletionLedgerError::LockHeld)?;
        let before = file.metadata()?.len();
        if let Err(err) = file.write_all(&line).and_then(|()| file.sync_all()) {
            if file.set_len(before).is_err() {
                self.unrepaired.store(true, Ordering::SeqCst);
            }
            return Err(err.into());
        }
        let after = file.metadata()?.len();
        Ok(after)
    }

    pub fn append(&self, record: &SigningRecord) -> Result<(), SigningDeletionLedgerError> {
        self.append_seq(record).map(|_| ())
    }

    pub async fn append_async(
        self: &std::sync::Arc<Self>,
        record: SigningRecord,
    ) -> Result<(), SigningDeletionLedgerError> {
        self.append_async_seq(record).await.map(|_| ())
    }

    pub async fn append_async_seq(
        self: &std::sync::Arc<Self>,
        record: SigningRecord,
    ) -> Result<u64, SigningDeletionLedgerError> {
        let ledger = std::sync::Arc::clone(self);
        tokio::task::spawn_blocking(move || ledger.append_seq(&record))
            .await
            .map_err(|err| SigningDeletionLedgerError::Io(std::io::Error::other(err.to_string())))?
    }

    pub fn owner_dids(&self) -> Result<BTreeSet<String>, SigningDeletionLedgerError> {
        let contents = read(&self.path)?;
        Ok(contents
            .records
            .into_iter()
            .filter_map(|record| match record {
                SigningRecord::Intent(intent) => canonicalize_principal(&intent.owner_did).ok(),
                SigningRecord::Committed(_) | SigningRecord::Aborted(_) => None,
            })
            .collect())
    }

    pub async fn replay_at_start<C: TransactionTrait>(
        &self,
        db: &C,
    ) -> Result<SigningReplayReport, SigningDeletionLedgerError> {
        let report = replay(db, &self.path).await?;
        if report.refused > 0 {
            return Err(SigningDeletionLedgerError::Refused(report.refused));
        }
        let open: Vec<String> = read(&self.path)?
            .open_intents()
            .into_iter()
            .map(|intent| intent.op.clone())
            .collect();
        for op in open {
            self.append(&SigningRecord::committed(&op))?;
        }
        Ok(report)
    }

    pub fn prune_owners(
        &self,
        owners: &BTreeSet<String>,
    ) -> Result<SigningPruneReport, SigningDeletionLedgerError> {
        let canonical_owners: BTreeSet<String> = owners
            .iter()
            .filter_map(|o| canonicalize_principal(o).ok())
            .collect();
        let mut file = self
            .file
            .lock()
            .map_err(|_| SigningDeletionLedgerError::LockHeld)?;
        let mut raw = Vec::new();
        File::open(&self.path)?.read_to_end(&mut raw)?;
        let lines: Vec<&[u8]> = raw.split_inclusive(|b| *b == b'\n').collect();
        if raw.last().is_some_and(|b| *b != b'\n') {
            return Err(SigningDeletionLedgerError::Malformed(lines.len()));
        }
        let records = lines
            .iter()
            .enumerate()
            .map(|(idx, line)| {
                if line.iter().all(u8::is_ascii_whitespace) {
                    return Ok(None);
                }
                serde_json::from_slice::<SigningRecord>(line)
                    .map(Some)
                    .map_err(|_| SigningDeletionLedgerError::Malformed(idx + 1))
            })
            .collect::<Result<Vec<_>, _>>()?;
        fn settling_op(r: &Option<SigningRecord>) -> Option<&str> {
            match r {
                Some(SigningRecord::Committed(SigningCommitted { committed })) => {
                    Some(committed.as_str())
                }
                Some(SigningRecord::Aborted(SigningAborted { aborted })) => Some(aborted.as_str()),
                _ => None,
            }
        }
        let settled: HashSet<&str> = records.iter().filter_map(settling_op).collect();
        let mut report = SigningPruneReport::default();
        let mut dropped = vec![false; lines.len()];
        let mut dropped_ops = HashSet::new();
        let mut kept_ops = HashSet::new();
        for (idx, record) in records.iter().enumerate() {
            let Some(SigningRecord::Intent(intent)) = record else {
                continue;
            };
            let listed = canonicalize_principal(&intent.owner_did)
                .is_ok_and(|c| canonical_owners.contains(&c));
            if listed && settled.contains(intent.op.as_str()) {
                dropped[idx] = true;
                dropped_ops.insert(intent.op.as_str());
                report.pruned_operations += 1;
            } else {
                report.skipped_open += usize::from(listed);
                kept_ops.insert(intent.op.as_str());
            }
        }
        for (idx, record) in records.iter().enumerate() {
            if let Some(op) = settling_op(record) {
                dropped[idx] = dropped_ops.contains(op) && !kept_ops.contains(op);
            }
        }
        let mut kept = Vec::with_capacity(raw.len());
        for (line, drop_line) in lines.iter().zip(dropped) {
            if drop_line {
                report.pruned_lines += 1;
            } else {
                kept.extend_from_slice(line);
                report.kept_lines += 1;
            }
        }
        if report.pruned_lines > 0 {
            let temp = prune_temp_path(&self.path);
            write_prune_temp(&temp, &kept)?;
            std::fs::rename(&temp, &self.path)?;
            sync_parent(&self.path)?;
            *file = open_ledger_file(&self.path, false)?;
        }
        Ok(report)
    }
}

pub async fn replay<C: TransactionTrait>(
    db: &C,
    path: &Path,
) -> Result<SigningReplayReport, SigningDeletionLedgerError> {
    let contents = read(path)?;
    let mut aborted = HashSet::new();
    let mut aborted_count = 0usize;
    for r in &contents.records {
        if let SigningRecord::Aborted(a) = r {
            aborted.insert(a.aborted.as_str());
            aborted_count += 1;
        }
    }
    let mut highest: HashMap<(String, String), (i64, String)> = HashMap::new();
    let mut refused = 0usize;
    for r in &contents.records {
        let SigningRecord::Intent(intent) = r else {
            continue;
        };
        if aborted.contains(intent.op.as_str()) {
            continue;
        }
        let Ok(canonical_owner) = canonicalize_principal(&intent.owner_did) else {
            refused += intent.keys.len();
            continue;
        };
        for key in &intent.keys {
            if validate_key_path(&key.key_path).is_err() || key.key_version <= 0 {
                refused += 1;
                continue;
            }
            let entry = highest
                .entry((canonical_owner.clone(), key.key_path.clone()))
                .or_insert_with(|| (0, String::new()));
            if key.key_version > entry.0 {
                *entry = (key.key_version, intent.deleted_at.clone());
            }
        }
    }
    let mut report = SigningReplayReport {
        aborted: aborted_count,
        refused,
        ..Default::default()
    };
    if refused > 0 || highest.is_empty() {
        return Ok(report);
    }
    let tx = begin_write_transaction(db, None).await?;
    for ((owner_did, key_path), (key_version, deleted_at)) in highest {
        let Some(row) = signing_key::Entity::find_by_id((owner_did, key_path))
            .one(&tx)
            .await?
        else {
            report.missing += 1;
            continue;
        };
        if row.key_version > key_version {
            report.skipped_newer += 1;
            continue;
        }
        if row.state == KEY_STATE_DELETED && row.sealed_seed.is_none() {
            continue;
        }
        let mut active: signing_key::ActiveModel = row.into();
        active.state = Set(KEY_STATE_DELETED.to_string());
        active.sealed_seed = Set(None);
        active.updated_at = Set(deleted_at);
        active.update(&tx).await?;
        report.applied += 1;
    }
    tx.commit().await?;
    Ok(report)
}

pub async fn intent_committed<C: ConnectionTrait>(
    db: &C,
    intent: &SigningIntent,
) -> Result<bool, sea_orm::DbErr> {
    for key in &intent.keys {
        let row = signing_key::Entity::find_by_id((intent.owner_did.clone(), key.key_path.clone()))
            .one(db)
            .await?;
        let deleted = row.is_some_and(|row| {
            row.key_version > key.key_version
                || (row.key_version == key.key_version
                    && row.state == KEY_STATE_DELETED
                    && row.sealed_seed.is_none())
        });
        if !deleted {
            return Ok(false);
        }
    }
    Ok(true)
}

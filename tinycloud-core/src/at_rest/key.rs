//! Key material handed to the at-rest envelope (TC-887).

use super::envelope::push_lp;
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

/// Per-space data-key id, stored in the TCE1 header. Unique within a space,
/// not globally.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct DekId(u32);

impl DekId {
    pub const fn new(value: u32) -> Self {
        Self(value)
    }

    pub const fn get(self) -> u32 {
        self.0
    }
}

/// An unwrapped 32-byte data key (DEK) and its id. The bytes are zeroized on
/// drop and never exposed outside this module.
#[derive(Clone)]
pub struct DataKey {
    id: DekId,
    bytes: Zeroizing<[u8; 32]>,
}

impl DataKey {
    pub fn new(id: DekId, bytes: [u8; 32]) -> Self {
        Self {
            id,
            bytes: Zeroizing::new(bytes),
        }
    }

    /// Take key bytes already in a zeroizing buffer, with no plain copy.
    pub(crate) fn from_zeroizing(id: DekId, bytes: Zeroizing<[u8; 32]>) -> Self {
        Self { id, bytes }
    }

    pub fn id(&self) -> DekId {
        self.id
    }

    pub(crate) fn bytes(&self) -> &[u8; 32] {
        &self.bytes
    }
}

impl std::fmt::Debug for DataKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DataKey")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

/// The object-name key (NK) used to derive sealed S3 object names. Zeroized on
/// drop; never printed.
#[derive(Clone)]
pub struct ObjectNameKey(Zeroizing<[u8; 32]>);

impl ObjectNameKey {
    pub fn new(bytes: [u8; 32]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// Take key bytes already in a zeroizing buffer, with no plain copy.
    pub(crate) fn from_zeroizing(bytes: Zeroizing<[u8; 32]>) -> Self {
        Self(bytes)
    }

    pub(crate) fn bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl std::fmt::Debug for ObjectNameKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ObjectNameKey").finish_non_exhaustive()
    }
}

/// Derive a per-space-set key for multi-space read-audit archive bundles via HKDF-SHA256
/// over the ordered `(space_tag, dek)` entries. Purging or losing any member space's DEK
/// renders the derived key unrecoverable.
pub fn derive_multi_space_archive_key(slots: &[(&str, &DataKey)]) -> DataKey {
    debug_assert!(!slots.is_empty(), "multi-space key requires >= 1 slot");
    let mut ikm = Zeroizing::new(Vec::with_capacity(slots.len() * 64));
    let mut info = Vec::with_capacity(32 + slots.len() * 32);
    push_lp(&mut info, b"read-audit-archive-multi");
    for (tag, dk) in slots {
        push_lp(&mut ikm, tag.as_bytes());
        push_lp(&mut ikm, &dk.id().get().to_be_bytes());
        push_lp(&mut ikm, dk.bytes());
        push_lp(&mut info, tag.as_bytes());
    }
    let hk = Hkdf::<Sha256>::new(
        Some(b"tinycloud/at-rest/v1/read-audit-archive-multi-dek"),
        &ikm,
    );
    let mut okm = Zeroizing::new([0u8; 32]);
    hk.expand(&info, &mut *okm)
        .expect("32-byte HKDF output always succeeds");
    DataKey::from_zeroizing(DekId::new(1), okm)
}

/// Derive an archive key from `ObjectNameKey` for read-audit rows that reference no
/// TinyCloud space, keeping every archive bundle TCE1-encrypted while failing closed when locked.
pub fn derive_unscoped_archive_key(nk: &ObjectNameKey) -> DataKey {
    let hk = Hkdf::<Sha256>::new(
        Some(b"tinycloud/at-rest/v1/read-audit-archive-unscoped-dek"),
        nk.bytes(),
    );
    let mut okm = Zeroizing::new([0u8; 32]);
    hk.expand(b"read-audit-archive-unscoped", &mut *okm)
        .expect("32-byte HKDF output always succeeds");
    DataKey::from_zeroizing(DekId::new(1), okm)
}

/// The deployment-level key of the SQL part re-seal record
/// (`BlobIdentity::SqlPartReseal`), derived from `ObjectNameKey` like the
/// unscoped archive key: one key per deployment, under its own label.
pub fn derive_sql_part_reseal_key(nk: &ObjectNameKey) -> DataKey {
    let hk = Hkdf::<Sha256>::new(
        Some(b"tinycloud/at-rest/v1/sql-part-reseal-dek"),
        nk.bytes(),
    );
    let mut okm = Zeroizing::new([0u8; 32]);
    hk.expand(b"sql-part-reseal", &mut *okm)
        .expect("32-byte HKDF output always succeeds");
    DataKey::from_zeroizing(DekId::new(1), okm)
}

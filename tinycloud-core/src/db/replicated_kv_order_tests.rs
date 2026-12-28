//! Which write a key shows when a host that saved it without a clock stamp
//! (replication was off) applies another host's stamped write of that key.

use super::*;
use crate::{
    hash::hash,
    hlc::{HlcStamp, MAX_FUTURE_DRIFT_MS},
    host_log::{blake3_bytes, compute_kv_op_hash, ApplyOutcome, ReplicatedKvEntry, ReplicatedKvOp},
    keys::StaticSecret,
    kv_sync::tests::{host, run, Op, Owner, TestDb},
    storage::memory::MemoryStore,
    types::Metadata,
};

/// When the unstamped value was saved, a day ahead of the clock that stamps
/// writes here; every other time is relative to it.
static SAVED: std::sync::LazyLock<i64> = std::sync::LazyLock::new(|| {
    (OffsetDateTime::now_utc().unix_timestamp() + 24 * 60 * 60) * 1_000
});
const KEY: &str = "notes/a";

struct Fx {
    /// Replication off: writes carry no stamp.
    db: TestDb,
    /// The same database with replication on: writes are stamped.
    logged: TestDb,
    owner: Owner,
    _pg: Option<crate::test_support::PostgresTestSchema>,
}

impl Fx {
    async fn on(
        conn: sea_orm::DatabaseConnection,
        owner: Owner,
        pg: Option<crate::test_support::PostgresTestSchema>,
    ) -> Self {
        let open = |conn| async {
            SpaceDatabase::new(
                conn,
                MemoryStore::default(),
                StaticSecret::new(vec![0x42; 32]).unwrap(),
            )
            .await
            .map_err(|error| error.to_string())
            .unwrap()
        };
        let db = open(conn.clone()).await;
        let logged = open(conn).await.with_host_log(true);
        host(&db, &owner).await;
        Fx {
            db,
            logged,
            owner,
            _pg: pg,
        }
    }

    /// Save `value` here (delete the key when `None`) through the ordinary
    /// write path with the host log off, at [`SAVED`]. A deleted value was
    /// saved ten seconds earlier.
    async fn save(&self, value: Option<&[u8]>) {
        run(
            &self.db,
            &self.owner,
            &[Op::Put(KEY, value.unwrap_or(b"deleted"))],
        )
        .await;
        let row = self.current().await;
        assert_eq!((row.stamp_l, row.deleted), (None, false));
        if value.is_some() {
            return self.saved_at(row.invocation, *SAVED).await;
        }
        self.saved_at(row.invocation, *SAVED - 10_000).await;
        self.delete_unstamped().await;
    }

    /// Delete the key here with the host log off, at [`SAVED`].
    async fn delete_unstamped(&self) {
        run(&self.db, &self.owner, &[Op::Del(KEY)]).await;
        assert!(self.current().await.deleted);
        self.saved_at(self.last_deletion().await, *SAVED).await;
    }

    /// The invocation of the newest stored deletion of the current write.
    async fn last_deletion(&self) -> Hash {
        kv_delete::Entity::find()
            .filter(kv_delete::Column::DeletedInvocationId.eq(self.current().await.invocation))
            .inner_join(invocation::Entity)
            .order_by_desc(invocation::Column::IssuedAt)
            .one(&self.db.conn)
            .await
            .unwrap()
            .unwrap()
            .invocation_id
    }

    async fn saved_at(&self, id: Hash, at_ms: i64) {
        let updated = invocation::Entity::update_many()
            .col_expr(
                invocation::Column::IssuedAt,
                sea_orm::sea_query::Expr::value(
                    OffsetDateTime::from_unix_timestamp(at_ms / 1_000).unwrap(),
                ),
            )
            .filter(invocation::Column::Id.eq(id))
            .exec(&self.db.conn)
            .await
            .unwrap();
        assert_eq!(updated.rows_affected, 1);
    }

    async fn current(&self) -> current_kv::Model {
        current_kv::Entity::find_by_id((
            SpaceIdWrap(self.owner.space.clone()),
            crate::types::Path(KEY.parse().unwrap()),
        ))
        .one(&self.db.conn)
        .await
        .unwrap()
        .unwrap()
    }

    /// The live value's hash, `None` when the key is deleted.
    async fn shown(&self) -> Option<Hash> {
        let row = self.current().await;
        (!row.deleted).then_some(row.value)
    }

    fn entry(&self, stamp: HlcStamp, value: Option<&[u8]>) -> ReplicatedKvEntry {
        let name = format!("{stamp:?} {value:?}");
        ReplicatedKvEntry {
            space: self.owner.space.clone(),
            origin_host: "did:key:other-host".into(),
            origin_host_seq: 1,
            origin_entry_hash: blake3_bytes(name.as_bytes()),
            key: KEY.parse().unwrap(),
            stamp,
            invocation_hash: hash(name.as_bytes()),
            invoker: "did:key:writer".into(),
            issued_at: OffsetDateTime::from_unix_timestamp(stamp.l / 1_000).unwrap(),
            op: match value {
                Some(value) => ReplicatedKvOp::Put {
                    value: hash(value),
                    size: value.len() as i64,
                    generation: 0,
                    metadata: Metadata(Default::default()),
                },
                None => ReplicatedKvOp::Delete,
            },
        }
    }

    async fn apply_at(&self, entry: ReplicatedKvEntry, now_ms: i64) -> ApplyOutcome {
        self.db
            .apply_replicated_kv_entry_at(entry, now_ms)
            .await
            .map_err(|error| error.to_string())
            .unwrap()
    }

    /// Apply another host's write stamped `offset_ms` after [`SAVED`], one
    /// minute later. Whether it became the current one.
    async fn other_writes(&self, offset_ms: i64, value: Option<&[u8]>) -> bool {
        let entry = self.entry(stamp(*SAVED + offset_ms, 0, 0x55), value);
        match self.apply_at(entry, *SAVED + 60_000).await {
            ApplyOutcome::Applied { won_lww } => won_lww,
            other => panic!("not applied: {other:?}"),
        }
    }
}

fn stamp(l: i64, c: u32, h: u8) -> HlcStamp {
    HlcStamp { l, c, h: [h; 32] }
}

async fn sqlite() -> Fx {
    let conn =
        sea_orm::Database::connect(sea_orm::ConnectOptions::new("sqlite::memory:".to_string()))
            .await
            .unwrap();
    Fx::on(conn, Owner::generate(), None).await
}

async fn postgres(test: &str) -> Option<Fx> {
    let pg = crate::test_support::PostgresTestSchema::new(test).await?;
    let conn = pg.conn.clone();
    Some(Fx::on(conn, Owner::generate(), Some(pg)).await)
}

async fn a_newer_value_here_stays(f: Fx) {
    f.save(Some(b"here")).await;
    assert!(!f.other_writes(-1, Some(b"older")).await);
    assert!(!f.other_writes(-2, None).await);
    assert_eq!(f.shown().await, Some(hash(b"here")));
    // The older value is kept in the key's history.
    assert_eq!(
        kv_write::Entity::find()
            .filter(kv_write::Column::Value.eq(hash(b"older")))
            .count(&f.db.conn)
            .await
            .unwrap(),
        1
    );
    // A later write from the other host still replaces it.
    assert!(f.other_writes(1, Some(b"later")).await);
    assert_eq!(f.shown().await, Some(hash(b"later")));
}

async fn a_newer_deletion_here_stays(f: Fx) {
    f.save(None).await;
    assert!(!f.other_writes(-1, Some(b"older")).await);
    assert_eq!(f.shown().await, None);
    assert!(f.other_writes(1, Some(b"later")).await);
    assert_eq!(f.shown().await, Some(hash(b"later")));
}

/// A deletion made with the host log off leaves the stamp the row had: the
/// deleted value's, or an earlier deletion's. It is ordered by its own time.
async fn an_unstamped_deletion_of_a_stamped_row_stays(f: Fx, deleted_before: bool) {
    run(&f.logged, &f.owner, &[Op::Put(KEY, b"stamped")]).await;
    if deleted_before {
        run(&f.logged, &f.owner, &[Op::Del(KEY)]).await;
    }
    let before = f.current().await.stamp_l.expect("stamped");
    assert!(before < *SAVED - 1);
    f.delete_unstamped().await;
    assert_eq!(f.current().await.stamp_l, Some(before));

    assert!(!f.other_writes(-1, Some(b"older")).await);
    assert_eq!(f.shown().await, None);
    assert!(f.other_writes(1, Some(b"later")).await);
    assert_eq!(f.shown().await, Some(hash(b"later")));
}

/// A deletion made with the host log on keeps the stamp it was given.
async fn a_stamped_deletion_is_ordered_by_its_stamp(f: Fx) {
    run(&f.logged, &f.owner, &[Op::Put(KEY, b"stamped")]).await;
    run(&f.logged, &f.owner, &[Op::Del(KEY)]).await;
    let row = f.current().await;
    f.saved_at(f.last_deletion().await, *SAVED).await;
    let stamp = |l, c| stamp(l, c, 0x55);
    let (l, c) = (row.stamp_l.unwrap(), row.stamp_c.unwrap() as u32);
    let older = f.entry(stamp(l - 1, 0), Some(b"older"));
    assert_eq!(
        f.apply_at(older, *SAVED).await,
        ApplyOutcome::Applied { won_lww: false }
    );
    let later = f.entry(stamp(l, c + 1), Some(b"later"));
    assert_eq!(
        f.apply_at(later, *SAVED).await,
        ApplyOutcome::Applied { won_lww: true }
    );
}

/// A deletion in the same millisecond as the value it deleted keeps what that
/// value was ordered after.
async fn a_deletion_is_not_ordered_before_its_value(f: Fx) {
    f.save(Some(b"before")).await;
    let value = f.entry(stamp(*SAVED, 2, 0x55), Some(b"value"));
    assert_eq!(
        f.apply_at(value, *SAVED).await,
        ApplyOutcome::Applied { won_lww: true }
    );
    f.delete_unstamped().await;
    for (counter, won_lww) in [(1, false), (3, true)] {
        let entry = f.entry(stamp(*SAVED, counter, 0xff), Some(b"entry"));
        assert_eq!(
            f.apply_at(entry, *SAVED).await,
            ApplyOutcome::Applied { won_lww }
        );
        assert_eq!(f.shown().await, won_lww.then(|| hash(b"entry")));
    }
}

/// Of several deletions of one write at the same time, the same one counts
/// however their rows were inserted.
async fn equal_deletions_have_one_answer(f: Fx, reversed: bool) {
    f.save(None).await;
    f.saved_at(f.last_deletion().await, *SAVED - 5_000).await;
    let row = f.current().await;
    let like = invocation::Entity::find_by_id(f.last_deletion().await)
        .one(&f.db.conn)
        .await
        .unwrap()
        .unwrap();
    let mut ids = [hash(b"one deletion"), hash(b"another deletion")];
    ids.sort_by_key(|id| Vec::<u8>::from(*id));
    let greatest = ids[1];
    if reversed {
        ids.reverse();
    }
    for id in ids {
        let mut model = like.clone();
        model.id = id;
        model.issued_at = OffsetDateTime::from_unix_timestamp(*SAVED / 1_000).unwrap();
        invocation::Entity::insert(invocation::ActiveModel::from(model))
            .exec(&f.db.conn)
            .await
            .unwrap();
        kv_delete::Entity::insert(kv_delete::ActiveModel::from(kv_delete::Model {
            invocation_id: id,
            space: row.space.clone(),
            key: row.key.clone(),
            deleted_invocation_id: row.invocation,
        }))
        .exec(&f.db.conn)
        .await
        .unwrap();
    }
    let space = f.owner.space.to_string();
    assert_eq!(
        stored_kv_stamp(&f.db.conn, &row).await.unwrap(),
        HlcStamp {
            l: *SAVED,
            c: 0,
            h: compute_kv_op_hash(&space, KEY, "del", &greatest, None),
        }
    );
}

async fn an_older_value_here_gives_way(f: Fx) {
    f.save(Some(b"here")).await;
    assert!(f.other_writes(1, Some(b"newer")).await);
    assert_eq!(f.shown().await, Some(hash(b"newer")));
    f.save(Some(b"here again")).await;
    assert!(f.other_writes(2, None).await);
    assert_eq!(f.shown().await, None);
}

/// Same millisecond: a counter above 0 wins, then the greater hash. The other
/// host reaches the same answer when it holds its own stamped write and is
/// given this one with the stamp it is ordered by.
async fn equal_times_have_one_answer(f: Fx, other: Fx, value: Option<&[u8]>) {
    f.save(value).await;
    let saved_by = match value {
        Some(_) => f.current().await.invocation,
        None => f.last_deletion().await,
    };
    let own = HlcStamp {
        l: *SAVED,
        c: 0,
        h: compute_kv_op_hash(
            &f.owner.space.to_string(),
            KEY,
            if value.is_some() { "put" } else { "del" },
            &saved_by,
            value.map(hash).as_ref(),
        ),
    };
    let mut entry = other.entry(own, value);
    entry.space = f.owner.space.clone();

    // From the losing stamp to the winning ones, each on both hosts.
    for (stamp, theirs_wins) in [
        (stamp(*SAVED, 0, 0x00), false),
        (stamp(*SAVED, 0, 0xff), true),
    ] {
        let theirs = f.entry(stamp, Some(b"theirs"));
        assert_eq!(own < stamp, theirs_wins);
        let here = f.apply_at(theirs.clone(), *SAVED + 60_000).await;
        assert_eq!(
            here,
            ApplyOutcome::Applied {
                won_lww: theirs_wins
            }
        );
        let there = other.apply_at(theirs, *SAVED + 60_000).await;
        assert!(matches!(there, ApplyOutcome::Applied { .. }));
        if !theirs_wins {
            let there = other.apply_at(entry.clone(), *SAVED + 60_000).await;
            assert_eq!(there, ApplyOutcome::Applied { won_lww: true });
        }
        assert_eq!(f.shown_in(&f.owner).await, other.shown_in(&f.owner).await);
    }

    // A counter above 0 wins whatever the hash.
    f.save(value).await;
    let counted = f.entry(stamp(*SAVED, 1, 0x00), Some(b"counted"));
    let here = f.apply_at(counted, *SAVED + 60_000).await;
    assert_eq!(here, ApplyOutcome::Applied { won_lww: true });
}

impl Fx {
    /// As [`Self::shown`], in `owner`'s space.
    async fn shown_in(&self, owner: &Owner) -> Option<Hash> {
        let row = current_kv::Entity::find_by_id((
            SpaceIdWrap(owner.space.clone()),
            crate::types::Path(KEY.parse().unwrap()),
        ))
        .one(&self.db.conn)
        .await
        .unwrap()
        .unwrap();
        (!row.deleted).then_some(row.value)
    }
}

/// A clock that runs wrong orders an unstamped value as it orders a stamped
/// one: at most the drift bound ahead, and any amount behind.
async fn a_wrong_clock_is_bounded_ahead(f: Fx) {
    f.save(Some(b"here")).await;
    // The other host's clock is behind: its write counts as older.
    assert!(!f.other_writes(-3_600_000, Some(b"slow clock")).await);
    // Ahead by more than the bound: not applied, and nothing changes.
    let ahead = f.entry(
        stamp(*SAVED + MAX_FUTURE_DRIFT_MS + 1, 0, 0),
        Some(b"fast clock"),
    );
    assert_eq!(
        f.apply_at(ahead, *SAVED).await,
        ApplyOutcome::DeferredClockAhead
    );
    assert_eq!(f.shown().await, Some(hash(b"here")));
    // This host's clock was ahead when it saved: the value stays until the
    // other host's writes pass that time.
    let now = *SAVED - 3_600_000;
    let meanwhile = f.entry(stamp(now, 0, 0xff), Some(b"meanwhile"));
    assert_eq!(
        f.apply_at(meanwhile, now).await,
        ApplyOutcome::Applied { won_lww: false }
    );
    assert_eq!(f.shown().await, Some(hash(b"here")));
    // Ahead within the bound: applied.
    let bound = f.entry(
        stamp(*SAVED + MAX_FUTURE_DRIFT_MS, 0, 0),
        Some(b"within bound"),
    );
    assert_eq!(
        f.apply_at(bound, *SAVED).await,
        ApplyOutcome::Applied { won_lww: true }
    );
}

#[tokio::test]
async fn a_newer_value_here_stays_on_sqlite() {
    a_newer_value_here_stays(sqlite().await).await;
}

#[tokio::test]
async fn postgres_a_newer_value_here_stays() {
    if let Some(f) = postgres("postgres_a_newer_value_here_stays").await {
        a_newer_value_here_stays(f).await;
    }
}

#[tokio::test]
async fn a_newer_deletion_here_stays_on_sqlite() {
    a_newer_deletion_here_stays(sqlite().await).await;
}

#[tokio::test]
async fn postgres_a_newer_deletion_here_stays() {
    if let Some(f) = postgres("postgres_a_newer_deletion_here_stays").await {
        a_newer_deletion_here_stays(f).await;
    }
}

#[tokio::test]
async fn an_unstamped_deletion_of_a_stamped_row_stays_on_sqlite() {
    for deleted_before in [false, true] {
        an_unstamped_deletion_of_a_stamped_row_stays(sqlite().await, deleted_before).await;
    }
}

#[tokio::test]
async fn postgres_an_unstamped_deletion_of_a_stamped_row_stays() {
    for deleted_before in [false, true] {
        let test = "postgres_an_unstamped_deletion_of_a_stamped_row_stays";
        if let Some(f) = postgres(test).await {
            an_unstamped_deletion_of_a_stamped_row_stays(f, deleted_before).await;
        }
    }
}

#[tokio::test]
async fn a_stamped_deletion_is_ordered_by_its_stamp_on_sqlite() {
    a_stamped_deletion_is_ordered_by_its_stamp(sqlite().await).await;
}

#[tokio::test]
async fn postgres_a_stamped_deletion_is_ordered_by_its_stamp() {
    if let Some(f) = postgres("postgres_a_stamped_deletion_is_ordered_by_its_stamp").await {
        a_stamped_deletion_is_ordered_by_its_stamp(f).await;
    }
}

#[tokio::test]
async fn a_deletion_is_not_ordered_before_its_value_on_sqlite() {
    a_deletion_is_not_ordered_before_its_value(sqlite().await).await;
}

#[tokio::test]
async fn postgres_a_deletion_is_not_ordered_before_its_value() {
    if let Some(f) = postgres("postgres_a_deletion_is_not_ordered_before_its_value").await {
        a_deletion_is_not_ordered_before_its_value(f).await;
    }
}

#[tokio::test]
async fn equal_deletions_have_one_answer_on_sqlite() {
    for reversed in [false, true] {
        equal_deletions_have_one_answer(sqlite().await, reversed).await;
    }
}

#[tokio::test]
async fn postgres_equal_deletions_have_one_answer() {
    for reversed in [false, true] {
        if let Some(f) = postgres("postgres_equal_deletions_have_one_answer").await {
            equal_deletions_have_one_answer(f, reversed).await;
        }
    }
}

#[tokio::test]
async fn an_older_value_here_gives_way_on_sqlite() {
    an_older_value_here_gives_way(sqlite().await).await;
}

#[tokio::test]
async fn postgres_an_older_value_here_gives_way() {
    if let Some(f) = postgres("postgres_an_older_value_here_gives_way").await {
        an_older_value_here_gives_way(f).await;
    }
}

#[tokio::test]
async fn equal_times_have_one_answer_on_sqlite() {
    for value in [Some(&b"here"[..]), None] {
        equal_times_have_one_answer(sqlite().await, sqlite().await, value).await;
    }
}

#[tokio::test]
async fn postgres_equal_times_have_one_answer() {
    let test = "postgres_equal_times_have_one_answer";
    for value in [Some(&b"here"[..]), None] {
        let (Some(f), Some(other)) = (postgres(test).await, postgres(test).await) else {
            return;
        };
        equal_times_have_one_answer(f, other, value).await;
    }
}

#[tokio::test]
async fn a_wrong_clock_is_bounded_ahead_on_sqlite() {
    a_wrong_clock_is_bounded_ahead(sqlite().await).await;
}

#[tokio::test]
async fn postgres_a_wrong_clock_is_bounded_ahead() {
    if let Some(f) = postgres("postgres_a_wrong_clock_is_bounded_ahead").await {
        a_wrong_clock_is_bounded_ahead(f).await;
    }
}

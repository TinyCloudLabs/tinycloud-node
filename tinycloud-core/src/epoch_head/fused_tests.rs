//! TC-4642 (phase 3): on PostgreSQL `transact`'s sequence and head read is one
//! statement, and its epoch, head, epoch-order and event-order writes are one
//! statement. SQLite and MySQL keep the per-table statements.
use super::*;
use crate::hash::hash;
use crate::keys::StaticSecret;
use crate::kv_sync::tests::{host, run, Op, Owner, TestDb};
use crate::models::space;
use crate::storage::memory::MemoryStore;
use crate::test_support::PostgresTestSchema;
use crate::SpaceDatabase;
use sea_orm::{
    ActiveModelTrait, ActiveValue::Set, ConnectOptions, Database, DatabaseConnection,
    PaginatorTrait, TransactionTrait,
};
use std::sync::{Arc, Mutex};
use tinycloud_auth::resource::SpaceId;

type Log = Arc<Mutex<Vec<String>>>;

fn wrap(space: &SpaceId) -> SpaceIdWrap {
    SpaceIdWrap(space.clone())
}

fn space_of() -> SpaceId {
    Owner::generate().space
}

/// Record the text of every statement `conn` (and transactions begun on it) runs.
fn capture(conn: &mut DatabaseConnection) -> Log {
    let log = Log::default();
    let sink = log.clone();
    conn.set_metric_callback(move |info| sink.lock().unwrap().push(info.statement.sql.clone()));
    log
}

fn drain(log: &Log) -> Vec<String> {
    std::mem::take(&mut *log.lock().unwrap())
}

/// The epoch bookkeeping statements among `statements`, by what they are.
fn kinds(statements: &[String]) -> Vec<&'static str> {
    const LEADS: [(&str, &str); 10] = [
        ("SELECT v.column1 AS space", "fused read"),
        ("WITH epoch_ins", "fused write"),
        (r#"SELECT "newest"."max_seq""#, "max seq + heads"),
        (r#"SELECT MAX("event_order"."seq")"#, "max seq"),
        (r#"SELECT "epoch_head"."space""#, "heads"),
        (r#"INSERT INTO "epoch" ("#, "insert epoch"),
        (r#"INSERT INTO "epoch_head" ("#, "insert head"),
        (r#"UPDATE "epoch_head" "#, "update head"),
        (r#"INSERT INTO "epoch_order" ("#, "insert order"),
        (r#"INSERT INTO "event_order" ("#, "insert event"),
    ];
    statements
        .iter()
        .filter_map(|sql| {
            LEADS
                .iter()
                .find(|(lead, _)| sql.starts_with(lead))
                .map(|(_, kind)| *kind)
        })
        .collect()
}

fn statement<'a>(statements: &'a [String], lead: &str) -> &'a str {
    statements
        .iter()
        .find(|sql| sql.starts_with(lead))
        .unwrap_or_else(|| panic!("no statement starts with {lead}: {statements:#?}"))
}

fn ctes(sql: &str) -> usize {
    sql.matches(" AS (").count()
}

async fn postgres_db(fixture: &PostgresTestSchema) -> (TestDb, Log) {
    let mut conn = fixture.connect(15).await;
    let log = capture(&mut conn);
    let db = SpaceDatabase::new(
        conn,
        MemoryStore::default(),
        StaticSecret::new([0u8; 32].to_vec()).unwrap(),
    )
    .await
    .unwrap();
    (db, log)
}

async fn sqlite_db() -> (TestDb, Log) {
    let mut conn = Database::connect(ConnectOptions::new("sqlite::memory:".to_string()))
        .await
        .unwrap();
    let log = capture(&mut conn);
    let db = SpaceDatabase::new(
        conn,
        MemoryStore::default(),
        StaticSecret::new([0u8; 32].to_vec()).unwrap(),
    )
    .await
    .unwrap();
    (db, log)
}

async fn add_space<C: ConnectionTrait>(db: &C, space: &SpaceId) {
    space::ActiveModel {
        id: Set(wrap(space)),
    }
    .insert(db)
    .await
    .unwrap();
}

/// An epoch of `seq` with one event, as any writer leaves it, without a head.
async fn add_epoch<C: ConnectionTrait>(db: &C, space: &SpaceId, seq: i64, tag: &str) -> Hash {
    let id = hash(format!("{tag}-epoch").as_bytes());
    epoch::ActiveModel {
        seq: Set(seq),
        id: Set(id),
        space: Set(wrap(space)),
    }
    .insert(db)
    .await
    .unwrap();
    event_order::ActiveModel {
        seq: Set(seq),
        epoch: Set(id),
        epoch_seq: Set(0),
        event: Set(hash(format!("{tag}-event").as_bytes())),
        space: Set(wrap(space)),
    }
    .insert(db)
    .await
    .unwrap();
    id
}

async fn add_head<C: ConnectionTrait>(db: &C, space: &SpaceId, id: Hash, seq: i64) {
    epoch_head::ActiveModel {
        space: Set(wrap(space)),
        id: Set(id),
        seq: Set(seq),
    }
    .insert(db)
    .await
    .unwrap();
}

/// One epoch of one space with its edges from `parents` and its `events`
/// (`(event, epoch_seq)`), as `transact` builds them.
fn append(space: &SpaceId, parents: &[Hash], id: Hash, seq: i64, events: &[(Hash, i64)]) -> Append {
    Append {
        epochs: vec![epoch::Model {
            seq,
            id,
            space: wrap(space),
        }],
        epoch_orders: parents
            .iter()
            .map(|parent| epoch_order::Model {
                parent: *parent,
                child: id,
                space: wrap(space),
            })
            .collect(),
        event_orders: events
            .iter()
            .map(|(event, epoch_seq)| event_order::Model {
                seq,
                epoch: id,
                epoch_seq: *epoch_seq,
                event: *event,
                space: wrap(space),
            })
            .collect(),
    }
}

/// Row counts of the four tables an append writes.
async fn counts(db: &DatabaseConnection) -> [u64; 4] {
    [
        epoch::Entity::find().count(db).await.unwrap(),
        epoch_head::Entity::find().count(db).await.unwrap(),
        epoch_order::Entity::find().count(db).await.unwrap(),
        event_order::Entity::find().count(db).await.unwrap(),
    ]
}

type EpochShape = (i64, Vec<i64>, Vec<(i64, i64)>);

/// A space's epoch history without the (backend-specific) hashes: per epoch by
/// `seq`, its parents' seqs and its events' `(seq, epoch_seq)`; and the seqs
/// of the cached heads.
#[derive(Debug, PartialEq)]
struct Shape {
    epochs: Vec<EpochShape>,
    heads: Vec<i64>,
}

async fn shape(db: &DatabaseConnection, space: &SpaceId) -> Shape {
    let epochs = epoch::Entity::find()
        .filter(epoch::Column::Space.eq(wrap(space)))
        .order_by_asc(epoch::Column::Seq)
        .all(db)
        .await
        .unwrap();
    let seq_of: HashMap<Hash, i64> = epochs.iter().map(|e| (e.id, e.seq)).collect();
    let mut described = Vec::new();
    for epoch in &epochs {
        let mut parents: Vec<i64> = epoch_order::Entity::find()
            .filter(epoch_order::Column::Space.eq(wrap(space)))
            .filter(epoch_order::Column::Child.eq(epoch.id))
            .all(db)
            .await
            .unwrap()
            .into_iter()
            .map(|edge| seq_of[&edge.parent])
            .collect();
        parents.sort();
        let events = event_order::Entity::find()
            .filter(event_order::Column::Space.eq(wrap(space)))
            .filter(event_order::Column::Epoch.eq(epoch.id))
            .order_by_asc(event_order::Column::EpochSeq)
            .all(db)
            .await
            .unwrap()
            .into_iter()
            .map(|event| (event.seq, event.epoch_seq))
            .collect();
        described.push((epoch.seq, parents, events));
    }
    let mut heads: Vec<i64> = epoch_head::Entity::find()
        .filter(epoch_head::Column::Space.eq(wrap(space)))
        .all(db)
        .await
        .unwrap()
        .into_iter()
        .map(|head| seq_of[&head.id])
        .collect();
    heads.sort();
    Shape {
        epochs: described,
        heads,
    }
}

/// A put on PostgreSQL reads sequence and heads in one statement and writes the
/// epoch, head, edge, event, actor, invocation, ability, kv_write, ordered
/// current_kv upsert, and orphan-candidate finish in one fused statement.
/// The first put of a space has no head to move and no parent to link; later
/// puts update the head row and add an edge.
#[tokio::test]
async fn postgres_a_put_is_one_read_and_one_write_statement() {
    let Some(fixture) =
        PostgresTestSchema::new("postgres_a_put_is_one_read_and_one_write_statement").await
    else {
        return;
    };
    let (db, log) = postgres_db(&fixture).await;
    let owner = Owner::generate();
    host(&db, &owner).await;
    drain(&log);

    run(&db, &owner, &[Op::Put("a", b"1")]).await;
    let first = drain(&log);
    assert_eq!(kinds(&first), ["fused read", "fused write"], "{first:#?}");
    let write = statement(&first, "WITH epoch_ins");
    assert!(
        write.contains("head_ins AS")
            && write.contains("event_ins AS")
            && write.contains("purge_guard AS")
            && write.contains("inv AS")
            && write.contains("writes_ins AS")
            && write.contains("current_kv_ins AS")
            && write.contains("finish_removed AS"),
        "{write}"
    );
    assert!(!write.contains("head_upd AS") && !write.contains("order_ins AS"));

    run(&db, &owner, &[Op::Put("b", b"2")]).await;
    let second = drain(&log);
    assert_eq!(kinds(&second), ["fused read", "fused write"], "{second:#?}");
    let write = statement(&second, "WITH epoch_ins");
    assert!(
        write.contains("head_upd AS")
            && write.contains("order_ins AS")
            && write.contains("writes_ins AS")
            && write.contains("current_kv_ins AS")
            && write.contains("finish_removed AS"),
        "{write}"
    );
    assert!(!write.contains("head_ins AS"));
    // The read is a SELECT the pool may retry like any other read.
    let read = statement(&second, "SELECT v.column1 AS space");
    assert!(crate::db_pool::is_read_only_statement(read), "{read}");
}

/// SQLite keeps the per-table write statements (and origin/main's combined
/// `next_seq_and_cached` read), in order: max seq + heads, epoch, head, edge, event.
#[tokio::test]
async fn sqlite_a_put_keeps_the_per_table_statements() {
    let (db, log) = sqlite_db().await;
    let owner = Owner::generate();
    host(&db, &owner).await;
    drain(&log);

    run(&db, &owner, &[Op::Put("a", b"1")]).await;
    assert_eq!(
        kinds(&drain(&log)),
        [
            "max seq + heads",
            "insert epoch",
            "insert head",
            "insert event"
        ]
    );
    run(&db, &owner, &[Op::Put("b", b"2")]).await;
    assert_eq!(
        kinds(&drain(&log)),
        [
            "max seq + heads",
            "insert epoch",
            "update head",
            "insert order",
            "insert event"
        ]
    );
}

/// The fused statements leave the history the per-table statements leave: the
/// same epochs, parents, event positions and heads for the same writes.
#[tokio::test]
async fn postgres_history_matches_the_sqlite_history() {
    let Some(fixture) =
        PostgresTestSchema::new("postgres_history_matches_the_sqlite_history").await
    else {
        return;
    };
    let mut shapes = Vec::new();
    for postgres in [false, true] {
        let (db, _) = if postgres {
            postgres_db(&fixture).await
        } else {
            sqlite_db().await
        };
        let owner = Owner::generate();
        host(&db, &owner).await;
        for (key, value) in [("a", "1"), ("b", "2"), ("a", "3"), ("c", "4")] {
            run(&db, &owner, &[Op::Put(key, value.as_bytes())]).await;
        }
        shapes.push(shape(db.connection(), &owner.space).await);
    }
    assert_eq!(shapes[0].epochs.len(), 4);
    assert_eq!(shapes[0].heads, [3]);
    assert_eq!(shapes[0], shapes[1]);
}

/// Concurrent writers of one space still get one epoch each, with seqs 0..N
/// without a gap or repeat, each on the previous one, and one head: the
/// per-space sequence lock still orders them, and the fused read runs after it.
#[tokio::test]
async fn postgres_concurrent_writers_keep_seq_and_epochs_unique() {
    let Some(fixture) =
        PostgresTestSchema::new("postgres_concurrent_writers_keep_seq_and_epochs_unique").await
    else {
        return;
    };
    const WRITERS: i64 = 8;
    let (db, _) = postgres_db(&fixture).await;
    let (db, owner) = (Arc::new(db), Arc::new(Owner::generate()));
    host(&db, &owner).await;
    let mut tasks = tokio::task::JoinSet::new();
    for i in 0..WRITERS {
        let (db, owner) = (db.clone(), owner.clone());
        tasks.spawn(async move {
            let key = format!("k{i}");
            run(&db, &owner, &[Op::Put(&key, b"v")]).await;
        });
    }
    while let Some(done) = tasks.join_next().await {
        done.unwrap();
    }
    let history = shape(db.connection(), &owner.space).await;
    let expected: Vec<_> = (0..WRITERS)
        .map(|seq| {
            let parents = if seq == 0 { vec![] } else { vec![seq - 1] };
            (seq, parents, vec![(seq, 0)])
        })
        .collect();
    assert_eq!(history.epochs, expected);
    assert_eq!(history.heads, [WRITERS - 1]);
    let heads = heads_from_history(db.connection(), &[wrap(&owner.space)])
        .await
        .unwrap();
    assert_eq!(heads.len(), 1, "history has one head");
}

/// A failed fused append says which row failed as the separate statements did:
/// a duplicate epoch is the `pk-epoch` conflict a retried delegation reconciles,
/// an epoch of a missing space is an `epoch` error that is not one, and every
/// other failure is plain. The epoch wins when both it and a later row fail.
/// A failed statement writes nothing.
#[tokio::test]
async fn postgres_failed_appends_name_the_failing_row_and_write_nothing() {
    let Some(fixture) =
        PostgresTestSchema::new("postgres_failed_appends_name_the_failing_row_and_write_nothing")
            .await
    else {
        return;
    };
    let conn = &fixture.conn;
    let space = space_of();
    add_space(conn, &space).await;
    let e0 = add_epoch(conn, &space, 0, "e0").await;
    add_head(conn, &space, e0, 0).await;
    let before = counts(conn).await;
    let (_, heads) = read(conn, &[wrap(&space)]).await.unwrap();
    let (new, event) = (hash(b"e1"), hash(b"event"));
    let unhosted = space_of();

    // The row that fails, whether it is an `epoch` error, and whether that
    // error is the `pk-epoch` conflict.
    let cases = vec![
        (
            "duplicate epoch",
            append(&space, &[e0], e0, 1, &[(event, 7)]),
            Some(true),
        ),
        (
            "epoch of a space that is not there",
            append(&unhosted, &[], new, 0, &[(event, 0)]),
            Some(false),
        ),
        (
            "duplicate event ordering",
            append(&space, &[e0], new, 1, &[(event, 0), (event, 0)]),
            None,
        ),
        (
            "edge from an epoch that is not there",
            append(&space, &[hash(b"ghost")], new, 1, &[(event, 0)]),
            None,
        ),
        (
            "duplicate epoch and duplicate event ordering",
            append(&space, &[e0], e0, 1, &[(event, 0)]),
            Some(true),
        ),
    ];
    for (label, appended, epoch_error) in cases {
        let error = match appended.save_fused(conn, &heads).await {
            Ok(()) => panic!("{label}: the append succeeded"),
            Err(error) => error,
        };
        match (error, epoch_error) {
            (AppendError::Epoch(error), Some(conflict)) => assert_eq!(
                crate::db::is_pk_epoch_conflict(&error),
                conflict,
                "{label}: {error:?}"
            ),
            (AppendError::Other(_), None) => {}
            (AppendError::Epoch(error), None) => panic!("{label}: epoch error {error:?}"),
            (AppendError::Other(error), Some(_)) => panic!("{label}: plain error {error:?}"),
        }
        assert_eq!(counts(conn).await, before, "{label}: wrote rows");
    }
}

/// Fails closed on every CTE count: if a trigger drops a row from
/// `epoch_head` (insert or update), `epoch_order`, or `event_order`,
/// `save_fused` returns an error and the enclosing transaction rolls back all
/// rows.
#[tokio::test]
async fn postgres_append_verifies_all_cte_counts_and_rolls_back_on_mismatch() {
    let cases = [
        ("head insert", "epoch_head", "INSERT", false),
        ("head update", "epoch_head", "UPDATE", true),
        ("order insert", "epoch_order", "INSERT", true),
        ("event insert", "event_order", "INSERT", false),
    ];
    for (label, table, event, seed_prior) in cases {
        let Some(fixture) = PostgresTestSchema::new(
            "postgres_append_verifies_all_cte_counts_and_rolls_back_on_mismatch",
        )
        .await
        else {
            return;
        };
        let conn = &fixture.conn;
        let space = space_of();
        add_space(conn, &space).await;
        let (parents, seq) = if seed_prior {
            let e0 = add_epoch(conn, &space, 0, "e0").await;
            add_head(conn, &space, e0, 0).await;
            (vec![e0], 1)
        } else {
            (vec![], 0)
        };
        let before = counts(conn).await;
        let (_, heads) = read(conn, &[wrap(&space)]).await.unwrap();
        conn.execute_unprepared(&format!(
            "CREATE FUNCTION skip_row() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RETURN NULL; END $$; \
             CREATE TRIGGER skip_row BEFORE {event} ON {table} FOR EACH ROW EXECUTE FUNCTION skip_row()"
        ))
        .await
        .unwrap();
        let tx = conn.begin().await.unwrap();
        let appended = append(&space, &parents, hash(b"e-new"), seq, &[(hash(b"ev"), 0)]);
        let error = appended.save_fused(&tx, &heads).await;
        assert!(
            matches!(&error, Err(AppendError::Other(DbErr::Custom(_)))),
            "{label}: expected count mismatch error"
        );
        tx.rollback().await.unwrap();
        assert_eq!(
            counts(conn).await,
            before,
            "{label}: rows leaked after rollback"
        );
    }
}

/// Fails closed: if the epoch insert writes fewer rows than asked (here a
/// trigger drops it), no other row is written and the append is an error.
#[tokio::test]
async fn postgres_append_writes_nothing_when_the_epoch_is_not_inserted() {
    let Some(fixture) =
        PostgresTestSchema::new("postgres_append_writes_nothing_when_the_epoch_is_not_inserted")
            .await
    else {
        return;
    };
    let conn = &fixture.conn;
    let space = space_of();
    add_space(conn, &space).await;
    let (_, heads) = read(conn, &[wrap(&space)]).await.unwrap();
    conn.execute_unprepared(
        "CREATE FUNCTION skip_epoch_insert() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RETURN NULL; END $$; \
         CREATE TRIGGER skip_epoch_insert BEFORE INSERT ON epoch FOR EACH ROW EXECUTE FUNCTION skip_epoch_insert()",
    )
    .await
    .unwrap();
    let appended = append(&space, &[], hash(b"e0"), 0, &[(hash(b"event"), 0)]);
    let error = appended.save_fused(conn, &heads).await;
    assert!(
        matches!(&error, Err(AppendError::Other(DbErr::Custom(_)))),
        "the dropped epoch is an error"
    );
    assert_eq!(counts(conn).await, [0; 4], "nothing else was written");
}

/// The fused read agrees with the per-space reads on every state a space can
/// be in: no history, history without a head cache (an older release), a
/// current head, and a fork. It is one statement, plus the anti-join for the
/// one space whose cache is not current.
#[tokio::test]
async fn postgres_fused_read_matches_the_per_space_reads() {
    let Some(fixture) =
        PostgresTestSchema::new("postgres_fused_read_matches_the_per_space_reads").await
    else {
        return;
    };
    let seed = &fixture.conn;
    let [empty, older, current_space, fork] = [space_of(), space_of(), space_of(), space_of()];
    for space in [&empty, &older, &current_space, &fork] {
        add_space(seed, space).await;
    }
    add_epoch(seed, &older, 0, "older").await;
    let head = add_epoch(seed, &current_space, 0, "current").await;
    add_head(seed, &current_space, head, 0).await;
    for (seq, tag) in [(2, "fork-a"), (3, "fork-b")] {
        let id = add_epoch(seed, &fork, seq, tag).await;
        add_head(seed, &fork, id, seq).await;
    }

    let spaces: Vec<_> = [&empty, &older, &current_space, &fork]
        .into_iter()
        .map(wrap)
        .collect();
    let mut next_seqs = HashMap::new();
    for space in &spaces {
        if let Some(next) = next_seq(seed, space).await.unwrap() {
            next_seqs.insert(space.clone(), next);
        }
    }
    let reference = current(seed, &spaces, &next_seqs).await.unwrap();

    let mut conn = fixture.conn.clone();
    let log = capture(&mut conn);
    let (fused_seqs, fused) = read(&conn, &spaces).await.unwrap();
    assert_eq!(fused_seqs, next_seqs);
    assert_eq!(fused.parents, reference.parents);
    assert_eq!(fused.cached_rows, reference.cached_rows);
    assert_eq!(
        fused.parents[&wrap(&fork)].len(),
        2,
        "both heads of the fork"
    );
    let statements = drain(&log);
    assert_eq!(statements.len(), 2, "{statements:#?}");
    assert!(statements[0].starts_with("SELECT v.column1 AS space"));
    assert!(
        statements[1].contains("LEFT JOIN"),
        "the anti-join: {}",
        statements[1]
    );

    // With every cache current it is the one statement.
    let spaces = [wrap(&current_space), wrap(&fork), wrap(&empty)];
    read(&conn, &spaces).await.unwrap();
    assert_eq!(drain(&log).len(), 1);
}

/// One fused statement moves the head of every space by its cache: a space
/// without a cached head inserts one, a space with one updates it, and a fork
/// (several cached heads) keeps the delete-and-insert, after the statement.
#[tokio::test]
async fn postgres_one_append_moves_each_head_by_its_cached_rows() {
    let Some(fixture) =
        PostgresTestSchema::new("postgres_one_append_moves_each_head_by_its_cached_rows").await
    else {
        return;
    };
    let seed = &fixture.conn;
    let [fresh, moved, forked] = [space_of(), space_of(), space_of()];
    for space in [&fresh, &moved, &forked] {
        add_space(seed, space).await;
    }
    let one = add_epoch(seed, &moved, 0, "moved").await;
    add_head(seed, &moved, one, 0).await;
    for (seq, tag) in [(0, "fork-a"), (1, "fork-b")] {
        let id = add_epoch(seed, &forked, seq, tag).await;
        add_head(seed, &forked, id, seq).await;
    }

    let spaces: Vec<_> = [&fresh, &moved, &forked].into_iter().map(wrap).collect();
    let (seqs, heads) = read(seed, &spaces).await.unwrap();
    let mut appended = Append {
        epochs: vec![],
        epoch_orders: vec![],
        event_orders: vec![],
    };
    let mut new_ids = Vec::new();
    for (i, space) in [&fresh, &moved, &forked].into_iter().enumerate() {
        let id = hash(format!("new-{i}").as_bytes());
        let parents = heads.parents.get(&wrap(space)).cloned().unwrap_or_default();
        let seq = seqs.get(&wrap(space)).copied().unwrap_or(0);
        let one = append(
            space,
            &parents,
            id,
            seq,
            &[(hash(b"a"), 0), (hash(b"b"), 1)],
        );
        appended.epochs.extend(one.epochs);
        appended.epoch_orders.extend(one.epoch_orders);
        appended.event_orders.extend(one.event_orders);
        new_ids.push(id);
    }
    assert_eq!(appended.epochs.len(), 3);
    assert_eq!(appended.epoch_orders.len(), 3, "0 + 1 + 2 parents");
    assert_eq!(appended.event_orders.len(), 6);

    let mut conn = fixture.conn.clone();
    let log = capture(&mut conn);
    assert!(appended.fits_one_statement());
    if appended.save_fused(&conn, &heads).await.is_err() {
        panic!("the append failed");
    }
    let statements = drain(&log);
    // The fused statement, then the fork's delete and insert.
    assert_eq!(statements.len(), 3, "{statements:#?}");
    assert_eq!(
        ctes(&statements[0]),
        6,
        "epoch, done, head ins + upd, order, event"
    );

    for (space, id) in [&fresh, &moved, &forked].into_iter().zip(new_ids) {
        let cached = cached_heads(seed, &[wrap(space)]).await.unwrap();
        assert_eq!(cached[&wrap(space)], [(id, cached[&wrap(space)][0].1)]);
        let truth = heads_from_history(seed, &[wrap(space)]).await.unwrap();
        assert_eq!(
            truth.into_iter().map(|(_, id, _)| id).collect::<Vec<_>>(),
            [id]
        );
    }
    assert_eq!(counts(seed).await, [3 + 3, 3, 3, 3 + 6]);
}

/// The sequence lock is still taken by its own statement and the read runs
/// after it. A writer that waited on the lock reads the next seq and heads
/// of the holder it waited for: a read fused into the locking statement would
/// have used the snapshot taken before the wait.
#[tokio::test]
async fn postgres_read_after_the_sequence_lock_sees_the_holders_commit() {
    let Some(fixture) =
        PostgresTestSchema::new("postgres_read_after_the_sequence_lock_sees_the_holders_commit")
            .await
    else {
        return;
    };
    let conn = &fixture.conn;
    let space = space_of();
    add_space(conn, &space).await;

    let holder = conn.begin().await.unwrap();
    crate::kv_sync::lock_space_sequences(&holder, [&space])
        .await
        .unwrap();
    let waiter = {
        let (conn, space) = (conn.clone(), space.clone());
        tokio::spawn(async move {
            let tx = conn.begin().await.unwrap();
            crate::kv_sync::lock_space_sequences(&tx, [&space])
                .await
                .unwrap();
            let read = read(&tx, &[wrap(&space)]).await.unwrap();
            tx.commit().await.unwrap();
            read
        })
    };
    tokio::time::timeout(std::time::Duration::from_secs(60), async {
        loop {
            let waiting = conn
                .query_one(Statement::from_string(
                    DatabaseBackend::Postgres,
                    "SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND NOT granted"
                        .to_string(),
                ))
                .await
                .unwrap()
                .unwrap()
                .try_get_by_index::<i64>(0)
                .unwrap();
            if waiting > 0 {
                break;
            }
            assert!(!waiter.is_finished(), "the writer did not wait");
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the writer never waited on the lock");
    let committed = add_epoch(&holder, &space, 4, "holder").await;
    holder.commit().await.unwrap();

    let (next_seqs, heads) = waiter.await.unwrap();
    assert_eq!(next_seqs[&wrap(&space)], 5, "the holder's event was read");
    assert_eq!(heads.parents[&wrap(&space)], [committed]);
}

/// The append takes the per-table statements when its binds would not fit one.
#[test]
fn an_append_of_too_many_rows_is_not_one_statement() {
    let space = space_of();
    let events =
        |n: usize| -> Vec<(Hash, i64)> { (0..n).map(|i| (hash(b"e"), i as i64)).collect() };
    let id = hash(b"id");
    assert!(append(&space, &[], id, 0, &events(5_000)).fits_one_statement());
    assert!(!append(&space, &[], id, 0, &events(6_000)).fits_one_statement());
}

/// The telemetry label of what a put really sends: the fused write is
/// `insert/epoch` (not `other/other`, the bucket for unclassified statements)
/// and the fused read stays `select/event_order`. Nothing in this path is
/// `insert/event_order`, `insert/epoch_order`, `update/epoch_head`,
/// `insert/epoch_head` or `select/epoch_head` any more.
#[tokio::test]
async fn postgres_the_fused_write_is_labelled_insert_epoch() {
    let Some(fixture) =
        PostgresTestSchema::new("postgres_the_fused_write_is_labelled_insert_epoch").await
    else {
        return;
    };
    let (db, log) = postgres_db(&fixture).await;
    let owner = Owner::generate();
    host(&db, &owner).await;
    // A first put and a second, which add the head insert and the head update.
    let mut labels = Vec::new();
    for key in ["a", "b"] {
        drain(&log);
        run(&db, &owner, &[Op::Put(key, b"1")]).await;
        for sql in drain(&log) {
            let metrics = sqlx_core::request_telemetry::Metrics::default();
            metrics.record_statement(std::time::Duration::from_millis(3), &sql);
            let snapshot = metrics.snapshot();
            if let Some(kind) = kinds(std::slice::from_ref(&sql)).first() {
                labels.push((
                    *kind,
                    snapshot.slowest_stmt_op.unwrap(),
                    snapshot.slowest_stmt_table.unwrap(),
                ));
            }
        }
    }
    assert_eq!(
        labels,
        [
            ("fused read", "select", "event_order"),
            ("fused write", "insert", "epoch"),
            ("fused read", "select", "event_order"),
            ("fused write", "insert", "epoch"),
        ]
    );
}

/// What the separate `epoch` insert reported as `TxError::EpochInsert` it still
/// does: a statement timeout (57014) during the fused write is the epoch insert
/// failing, as it was when that insert was its own statement, and nothing else
/// is written. A failed edge or event row, which was plain, still is.
#[tokio::test]
async fn postgres_a_statement_timeout_in_the_fused_write_is_an_epoch_error() {
    let Some(fixture) = PostgresTestSchema::new(
        "postgres_a_statement_timeout_in_the_fused_write_is_an_epoch_error",
    )
    .await
    else {
        return;
    };
    let conn = &fixture.conn;
    let space = space_of();
    add_space(conn, &space).await;
    let (_, heads) = read(conn, &[wrap(&space)]).await.unwrap();
    conn.execute_unprepared(
        "CREATE FUNCTION cancel_insert() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN \
         RAISE EXCEPTION 'canceling statement due to statement timeout' USING ERRCODE = '57014'; END $$; \
         CREATE TRIGGER cancel_insert BEFORE INSERT ON epoch FOR EACH ROW EXECUTE FUNCTION cancel_insert()",
    )
    .await
    .unwrap();
    let appended = || append(&space, &[], hash(b"e0"), 0, &[(hash(b"event"), 0)]);
    match appended().save_fused(conn, &heads).await {
        Err(AppendError::Epoch(error)) => {
            assert!(error.to_string().contains("statement timeout"), "{error}");
            assert!(!crate::db::is_pk_epoch_conflict(&error));
        }
        Err(AppendError::Other(error)) => panic!("plain error {error:?}"),
        Ok(()) => panic!("the append succeeded"),
    }
    assert_eq!(counts(conn).await, [0; 4]);

    // The same cancel on an event row's insert, which nothing tells from the
    // epoch insert's: the statement as a whole timed out.
    conn.execute_unprepared(
        "DROP TRIGGER cancel_insert ON epoch; \
         CREATE TRIGGER cancel_insert BEFORE INSERT ON event_order FOR EACH ROW EXECUTE FUNCTION cancel_insert()",
    )
    .await
    .unwrap();
    assert!(matches!(
        appended().save_fused(conn, &heads).await,
        Err(AppendError::Epoch(_))
    ));
    assert_eq!(counts(conn).await, [0; 4]);
}

/// Errors that are not a database's report on a row (a lost connection, a pool
/// timeout) are the epoch insert failing, as before.
#[test]
fn transport_errors_are_epoch_errors() {
    use std::io::{Error, ErrorKind};
    for error in [
        DbErr::Query(RuntimeErr::SqlxError(SqlxError::Io(Error::new(
            ErrorKind::ConnectionReset,
            "connection reset",
        )))),
        DbErr::Exec(RuntimeErr::SqlxError(SqlxError::PoolTimedOut)),
        DbErr::Conn(RuntimeErr::SqlxError(SqlxError::PoolClosed)),
    ] {
        assert!(is_epoch_error(&error), "{error:?}");
    }
}

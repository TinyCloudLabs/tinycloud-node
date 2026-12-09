//! TC-4642: on PostgreSQL the live lock is one statement that ensures the
//! owner and space fence rows and locks every identity `FOR SHARE`.
use super::*;
use crate::test_support::PostgresTestSchema;
use sea_orm::{DatabaseBackend, DatabaseConnection, Statement, TransactionTrait};
use std::{collections::BTreeMap, sync::Mutex};

const SPACE: &str = "tinycloud:pkh:eip155:1:0x0000000000000000000000000000000000000003:fence";

struct Harness {
    _schema: PostgresTestSchema,
    conn: DatabaseConnection,
    fence: Arc<SpacePurgeFence>,
    space: SpaceId,
    statements: Arc<Mutex<Vec<String>>>,
}

async fn harness(test: &str) -> Option<Harness> {
    let schema = PostgresTestSchema::new(test).await?;
    let keys = Arc::new(
        LedgerKeys::new(
            "new".into(),
            BTreeMap::from([("new".into(), vec![7; 32]), ("old".into(), vec![3; 32])]),
        )
        .unwrap(),
    );
    let fence = Arc::new(SpacePurgeFence::new(keys));
    fence.set_serving_ready(true);
    let statements = Arc::new(Mutex::new(Vec::new()));
    let mut conn = schema.conn.clone();
    let captured = statements.clone();
    conn.set_metric_callback(move |info| {
        captured.lock().unwrap().push(info.statement.sql.clone());
    });
    Some(Harness {
        _schema: schema,
        conn,
        fence,
        space: SPACE.parse().unwrap(),
        statements,
    })
}

impl Harness {
    fn digest(&self, kind: &str, key_id: &str) -> Vec<u8> {
        let target = match kind {
            "owner" => self.space.did().as_str().to_owned(),
            _ => self.space.to_string(),
        };
        self.fence.keys.target_hmac(key_id, kind, &target).unwrap()
    }

    /// The statements run since the last call.
    fn take(&self) -> Vec<String> {
        std::mem::take(&mut *self.statements.lock().unwrap())
    }

    async fn lock_in_new_transaction(&self) -> Result<(), FenceError> {
        let tx = self.conn.begin().await.unwrap();
        let result = self.fence.lock_live(&tx, &self.space).await;
        tx.commit().await.unwrap();
        result
    }

    async fn rows(&self) -> Vec<(String, String, i64, bool)> {
        let mut rows = state::Entity::find()
            .all(&self.conn)
            .await
            .unwrap()
            .into_iter()
            .map(|row| (row.kind, row.hmac_key_id, row.generation, row.fenced))
            .collect::<Vec<_>>();
        rows.sort();
        rows
    }

    /// Wait until a statement of another connection is blocked on a lock and
    /// its text contains `needle`.
    async fn blocked_statement(&self, needle: &str) {
        tokio::time::timeout(std::time::Duration::from_secs(60), async {
            loop {
                let blocked = self
                    .conn
                    .query_one(Statement::from_sql_and_values(
                        DatabaseBackend::Postgres,
                        "SELECT count(*) FROM pg_stat_activity WHERE wait_event_type = 'Lock' AND query LIKE $1",
                        [format!("%{needle}%").into()],
                    ))
                    .await
                    .unwrap()
                    .unwrap()
                    .try_get_by_index::<i64>(0)
                    .unwrap();
                if blocked > 0 {
                    return;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("no statement blocked on a lock");
    }
}

/// First use of a space inserts its rows, which the statement itself cannot
/// see, so it locks them in a second statement; afterwards the whole live lock
/// is the one statement, with no separate ensure or locking read.
#[tokio::test]
async fn live_lock_is_one_statement_once_the_rows_exist() {
    let Some(h) = harness("live_lock_is_one_statement_once_the_rows_exist").await else {
        return;
    };
    h.lock_in_new_transaction().await.unwrap();
    let first = h.take();
    assert_eq!(first.len(), 2, "{first:#?}");
    assert_eq!(
        h.rows().await,
        [
            ("owner".to_string(), "new".to_string(), 0, false),
            ("space".to_string(), "new".to_string(), 0, false),
        ]
    );
    h.take();
    h.lock_in_new_transaction().await.unwrap();
    let steady = h.take();
    assert_eq!(steady.len(), 1, "{steady:#?}");
    assert!(steady[0].contains("FOR SHARE"), "{steady:#?}");
}

/// A fenced owner or space, or a generation past zero under any key, refuses
/// the lock, as the per-row path did.
#[tokio::test]
async fn live_lock_refuses_a_fenced_identity() {
    let Some(h) = harness("live_lock_refuses_a_fenced_identity").await else {
        return;
    };
    h.lock_in_new_transaction().await.unwrap();
    for (kind, key_id) in [("space", "new"), ("owner", "new")] {
        let digest = h.digest(kind, key_id);
        h.conn
            .execute(Statement::from_sql_and_values(
                DatabaseBackend::Postgres,
                "UPDATE space_purge_fence SET fenced = true WHERE kind = $1 AND target_hmac = $2 AND hmac_key_id = $3",
                [kind.into(), digest.clone().into(), key_id.into()],
            ))
            .await
            .unwrap();
        assert!(
            matches!(h.lock_in_new_transaction().await, Err(FenceError::Deleted)),
            "{kind} fenced"
        );
        h.conn
            .execute(Statement::from_sql_and_values(
                DatabaseBackend::Postgres,
                "UPDATE space_purge_fence SET fenced = false WHERE kind = $1 AND target_hmac = $2 AND hmac_key_id = $3",
                [kind.into(), digest.into(), key_id.into()],
            ))
            .await
            .unwrap();
        h.lock_in_new_transaction().await.unwrap();
    }
    // A row under the retired key that is past generation zero.
    h.conn
        .execute(Statement::from_sql_and_values(
            DatabaseBackend::Postgres,
            "INSERT INTO space_purge_fence (kind, target_hmac, hmac_key_id, generation, fenced) VALUES ('space', $1, 'old', 1, false)",
            [h.digest("space", "old").into()],
        ))
        .await
        .unwrap();
    assert!(matches!(
        h.lock_in_new_transaction().await,
        Err(FenceError::Deleted)
    ));
}

/// The rows stay locked `FOR SHARE` until the transaction ends: a purge's
/// exclusive lock on one cannot be had meanwhile.
#[tokio::test]
async fn live_lock_is_held_until_the_transaction_ends() {
    let Some(h) = harness("live_lock_is_held_until_the_transaction_ends").await else {
        return;
    };
    h.lock_in_new_transaction().await.unwrap();
    let exclusive = |digest: Vec<u8>| {
        Statement::from_sql_and_values(
            DatabaseBackend::Postgres,
            "SELECT 1 FROM space_purge_fence WHERE kind = 'space' AND target_hmac = $1 AND hmac_key_id = 'new' FOR UPDATE NOWAIT",
            [digest.into()],
        )
    };
    let writer = h.conn.begin().await.unwrap();
    h.fence.lock_live(&writer, &h.space).await.unwrap();
    let purge = h.conn.begin().await.unwrap();
    assert!(
        purge
            .execute(exclusive(h.digest("space", "new")))
            .await
            .is_err(),
        "the exclusive lock was granted while the writer held its share"
    );
    purge.rollback().await.unwrap();
    writer.commit().await.unwrap();
    let purge = h.conn.begin().await.unwrap();
    purge
        .execute(exclusive(h.digest("space", "new")))
        .await
        .expect("the share lock was released at commit");
}

/// A fence a purge commits while the live lock waits to ensure its row (the
/// row did not exist when the statement began, so its own read cannot see it)
/// still refuses the write.
#[tokio::test]
async fn live_lock_sees_a_fence_committed_while_it_waited() {
    let Some(h) = harness("live_lock_sees_a_fence_committed_while_it_waited").await else {
        return;
    };
    let purge = h.conn.begin().await.unwrap();
    h.fence
        .fence_hmac(&purge, "space", "new", &h.digest("space", "new"))
        .await
        .unwrap();
    let writer = {
        let (conn, fence, space) = (h.conn.clone(), h.fence.clone(), h.space.clone());
        tokio::spawn(async move {
            let tx = conn.begin().await.unwrap();
            let result = fence.lock_live(&tx, &space).await;
            tx.rollback().await.unwrap();
            result
        })
    };
    h.blocked_statement("fence_ensured").await;
    purge.commit().await.unwrap();
    assert!(matches!(writer.await.unwrap(), Err(FenceError::Deleted)));
}

/// If the rows the live lock ensures are still not there for its second,
/// lock-only statement, nothing is locked and the write is refused: a missing
/// row never means "not fenced". A trigger that drops every fence insert
/// forces that.
#[tokio::test]
async fn live_lock_fails_closed_when_its_rows_stay_invisible() {
    let Some(h) = harness("live_lock_fails_closed_when_its_rows_stay_invisible").await else {
        return;
    };
    h.conn
        .execute_unprepared(
            "CREATE FUNCTION skip_fence_insert() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RETURN NULL; END $$; \
             CREATE TRIGGER skip_fence_insert BEFORE INSERT ON space_purge_fence FOR EACH ROW EXECUTE FUNCTION skip_fence_insert()",
        )
        .await
        .unwrap();
    let refused = h.lock_in_new_transaction().await;
    assert!(
        matches!(refused, Err(FenceError::Unavailable)),
        "{refused:?}"
    );
    assert_eq!(h.take().len(), 2, "both statements ran before it refused");
    assert!(h.rows().await.is_empty());
}

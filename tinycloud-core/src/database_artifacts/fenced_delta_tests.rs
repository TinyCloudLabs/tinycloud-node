//! TC-4642: a purge-fenced PostgreSQL delta save is one statement.
use super::*;
use sea_orm::{ConnectionTrait, EntityTrait};
use tinycloud_auth::resource::SpaceId;

/// A purge-fenced PostgreSQL delta save, its harness.
struct FencedDelta {
    _schema: crate::test_support::PostgresTestSchema,
    conn: sea_orm::DatabaseConnection,
    fence: std::sync::Arc<crate::space_purge_fence::SpacePurgeFence>,
    keys: std::sync::Arc<crate::space_purge_ledger::LedgerKeys>,
    repo: SeaOrmDatabaseArtifactRepository,
    statements: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
    base: DatabaseArtifact,
}

const FENCED_DELTA_SPACE: &str =
    "tinycloud:pkh:eip155:1:0x0000000000000000000000000000000000000004:fenced-delta";

impl FencedDelta {
    async fn new(test: &str) -> Option<Self> {
        let schema = crate::test_support::PostgresTestSchema::new(test).await?;
        let keys = std::sync::Arc::new(
            crate::space_purge_ledger::LedgerKeys::new(
                "test".into(),
                std::collections::BTreeMap::from([("test".into(), vec![7; 32])]),
            )
            .unwrap(),
        );
        let fence =
            std::sync::Arc::new(crate::space_purge_fence::SpacePurgeFence::new(keys.clone()));
        fence.set_serving_ready(true);
        let statements = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let mut conn = schema.conn.clone();
        let captured = statements.clone();
        conn.set_metric_callback(move |info| {
            captured.lock().unwrap().push(info.statement.sql.clone());
        });
        let repo = SeaOrmDatabaseArtifactRepository::new(conn.clone())
            .with_space_purge_fence(Some(fence.clone()));
        let base = repo
            .save(
                "sql",
                FENCED_DELTA_SPACE,
                "db",
                b"checkpoint".to_vec().into(),
                ArtifactExpectation::Absent,
            )
            .await
            .unwrap();
        Some(Self {
            _schema: schema,
            conn,
            fence,
            keys,
            repo,
            statements,
            base,
        })
    }

    fn derived(&self) -> ArtifactExpectation {
        ArtifactExpectation::Derived {
            revision: self.base.revision,
            checkpoint_content_hash: self.base.checkpoint_content_hash.clone(),
        }
    }

    async fn save_delta(&self, wal: &[u8]) -> Result<DeltaSave, DatabaseArtifactError> {
        self.repo
            .save_delta(
                "sql",
                FENCED_DELTA_SPACE,
                "db",
                wal.to_vec().into(),
                self.derived(),
            )
            .await
    }

    async fn stored(&self) -> database_artifact::Model {
        database_artifact::Entity::find_by_id((
            "sql".to_string(),
            FENCED_DELTA_SPACE.to_string(),
            "db".to_string(),
        ))
        .one(&self.conn)
        .await
        .unwrap()
        .unwrap()
    }

    /// The statements run since the last call.
    fn artifact_statements(&self) -> Vec<String> {
        std::mem::take(&mut *self.statements.lock().unwrap())
    }

    /// The fence row of `kind` under the one key.
    async fn set_fenced(&self, kind: &str) {
        let space: SpaceId = FENCED_DELTA_SPACE.parse().unwrap();
        let target = if kind == "owner" {
            space.did().as_str().to_owned()
        } else {
            space.to_string()
        };
        self.conn
            .execute(sea_orm::Statement::from_sql_and_values(
                sea_orm::DatabaseBackend::Postgres,
                "UPDATE space_purge_fence SET fenced = true WHERE kind = $1 AND target_hmac = $2",
                [
                    kind.into(),
                    self.keys.target_hmac("test", kind, &target).unwrap().into(),
                ],
            ))
            .await
            .unwrap();
    }
}

/// TC-4642: with a purge fence, a PostgreSQL delta save is ONE statement:
/// no transaction, no separate fence statements, no separate mark. After
/// the fence rows were deleted it is run twice (the first run's inserted
/// rows are visible to the second) and still saves.
#[tokio::test]
async fn postgres_fenced_delta_save_is_one_statement() {
    let Some(h) = FencedDelta::new("postgres_fenced_delta_save_is_one_statement").await else {
        return;
    };
    h.artifact_statements();
    let saved = h.save_delta(b"wal").await.unwrap();
    assert_eq!(saved.revision, h.base.revision + 1);
    let statements = h.artifact_statements();
    assert_eq!(statements.len(), 1, "{statements:#?}");
    assert!(statements[0].contains("FOR SHARE"), "{statements:#?}");
    let stored = h.stored().await;
    assert_eq!(stored.delta_payload.as_deref(), Some(&b"wal"[..]));
    assert_eq!(
        sql_wal_mark::Entity::find()
            .all(&h.conn)
            .await
            .unwrap()
            .len(),
        1,
        "the mark commits with the delta"
    );

    // First use of the owner and space: the statement ensures the rows but
    // cannot see them, writes nothing, and is run again.
    h.conn
        .execute_unprepared("DELETE FROM space_purge_fence")
        .await
        .unwrap();
    h.artifact_statements();
    let next = h
        .repo
        .save_delta(
            "sql",
            FENCED_DELTA_SPACE,
            "db",
            b"second".to_vec().into(),
            ArtifactExpectation::Derived {
                revision: saved.revision,
                checkpoint_content_hash: h.base.checkpoint_content_hash.clone(),
            },
        )
        .await
        .unwrap();
    assert_eq!(next.revision, saved.revision + 1);
    let first_use = h.artifact_statements();
    assert_eq!(first_use.len(), 2, "{first_use:#?}");
}

/// A fenced space refuses the save before it reads the lineage and writes
/// nothing: the fence error comes before the stale-lineage error.
#[tokio::test]
async fn postgres_fenced_delta_save_refuses_a_fenced_space() {
    let Some(h) = FencedDelta::new("postgres_fenced_delta_save_refuses_a_fenced_space").await
    else {
        return;
    };
    h.save_delta(b"wal").await.unwrap();
    let before = h.stored().await;
    for kind in ["space", "owner"] {
        h.set_fenced(kind).await;
        // The base is stale too, and the fence is reported first.
        let refused = h.save_delta(b"refused").await;
        assert!(
            matches!(refused, Err(DatabaseArtifactError::SpaceDeleted)),
            "{kind}: {refused:?}"
        );
        assert_eq!(h.stored().await, before, "{kind}: nothing was written");
        h.conn
            .execute_unprepared("UPDATE space_purge_fence SET fenced = false")
            .await
            .unwrap();
    }
}

/// A fence a purge commits while the save waits to ensure its row (the
/// row did not exist when the statement began) still refuses the save,
/// and nothing is written.
#[tokio::test]
async fn postgres_fenced_delta_save_sees_a_fence_committed_while_it_waited() {
    use sea_orm::TransactionTrait;
    let Some(h) =
        FencedDelta::new("postgres_fenced_delta_save_sees_a_fence_committed_while_it_waited").await
    else {
        return;
    };
    let before = h.stored().await;
    h.conn
        .execute_unprepared("DELETE FROM space_purge_fence")
        .await
        .unwrap();
    let space: SpaceId = FENCED_DELTA_SPACE.parse().unwrap();
    let purge = h.conn.begin().await.unwrap();
    h.fence
        .fence_hmac(
            &purge,
            "space",
            "test",
            &h.keys
                .target_hmac("test", "space", &space.to_string())
                .unwrap(),
        )
        .await
        .unwrap();
    let saver = {
        let (repo_conn, fence, derived) = (h.conn.clone(), h.fence.clone(), h.derived());
        tokio::spawn(async move {
            SeaOrmDatabaseArtifactRepository::new(repo_conn)
                .with_space_purge_fence(Some(fence))
                .save_delta(
                    "sql",
                    FENCED_DELTA_SPACE,
                    "db",
                    b"raced".to_vec().into(),
                    derived,
                )
                .await
        })
    };
    tokio::time::timeout(std::time::Duration::from_secs(60), async {
        loop {
            let blocked = h
                .conn
                .query_one(sea_orm::Statement::from_string(
                    sea_orm::DatabaseBackend::Postgres,
                    "SELECT count(*) FROM pg_stat_activity WHERE wait_event_type = 'Lock' AND query LIKE '%fence_ensured%'"
                        .to_string(),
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
    .expect("the save never waited on the purge's fence row");
    purge.commit().await.unwrap();
    let raced = saver.await.unwrap();
    assert!(
        matches!(raced, Err(DatabaseArtifactError::SpaceDeleted)),
        "{raced:?}"
    );
    assert_eq!(h.stored().await, before, "nothing was written");
}

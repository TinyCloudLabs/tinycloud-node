//! What a store of a replicated binding checks in its transaction: the limits
//! on the number and total size of a space's functions, and the space's purge
//! fence.

use std::future::Future;

use super::*;

impl ReplicaCase {
    /// The entry for `binding_id` of the function `wasm`.
    fn payload_for(&mut self, binding_id: &str, wasm: [u8; 8]) -> ComputeBindingLogPayload {
        self.wasm = wasm.to_vec();
        self.function_cid = FunctionCid::of(&self.wasm);
        self.payload(binding_id, &self.owner_root(binding_id))
    }

    /// The CIDs of the functions the space holds.
    async fn functions(&self) -> BTreeSet<String> {
        load_space_artifact_usage(self.node.tinycloud.connection(), &self.space.to_string())
            .await
            .unwrap()
            .into_iter()
            .map(|row| row.function_cid)
            .collect()
    }
}

fn function_limits(count: usize, bytes: u64) -> ComputeConfig {
    ComputeConfig {
        max_artifacts_per_space: Some(count),
        max_space_artifact_bytes: Some(bytes),
        ..ComputeConfig::default()
    }
}

/// A replicated function is stored up to the space's limits on number and
/// total size. One beyond them is not stored, nor is its binding, and one the
/// space already holds is accepted and counted once.
#[tokio::test]
async fn replicated_functions_are_stored_within_the_space_limits() {
    for limits in [
        function_limits(2, u64::MAX),
        function_limits(usize::MAX, 16),
    ] {
        let mut case = ReplicaCase::new().await;
        for (l, binding_id) in [(1u8, "fits.v1"), (2, "fits.v2")] {
            let payload = case.payload_for(binding_id, [l; 8]);
            assert_eq!(
                case.store_within(&limits, &payload, stamp(l.into(), 0, 0))
                    .await,
                ReplicatedBindingOutcome::Applied
            );
        }
        let held = case.functions().await;
        assert_eq!(held.len(), 2);

        // A new binding, and a later version of a stored one.
        for binding_id in ["over.v1", "fits.v1"] {
            let before = case.stored(binding_id).await;
            let payload = case.payload_for(binding_id, [3; 8]);
            assert_eq!(
                case.store_within(&limits, &payload, stamp(3, 0, 0)).await,
                ReplicatedBindingOutcome::OverLimit
            );
            assert_eq!(case.stored(binding_id).await, before);
            assert!(
                compute_binding_root::Entity::find_by_id(payload.binding_root_cid)
                    .one(case.node.tinycloud.connection())
                    .await
                    .unwrap()
                    .is_none()
            );
        }
        assert_eq!(case.functions().await, held);

        // A function held here is not counted again, also once the space is
        // over limits that were lowered.
        for (l, limits) in [(4, limits), (5, function_limits(1, 8))] {
            let binding_id = format!("held.v{l}");
            let payload = case.payload_for(&binding_id, [1; 8]);
            assert_eq!(
                case.store_within(&limits, &payload, stamp(l, 0, 0)).await,
                ReplicatedBindingOutcome::Applied
            );
            assert!(case.stored(&binding_id).await.is_some());
        }
        assert_eq!(case.functions().await, held);
    }
}

/// A replicated store that meets an upload in progress waits for it and
/// counts the function it stored.
async fn assert_replicated_store_counts_an_upload_in_progress(node: FencedNode) {
    let mut case = ReplicaCase::on(node).await;
    let payload = case.payload_for("replicated.v1", [1; 8]);
    let limits = function_limits(1, u64::MAX);
    let tinycloud = &case.node.tinycloud;

    // The database locks `put_artifact` writes under. The in-process sequence
    // guard is left out, as for an upload on another process that shares the
    // database.
    let writer_lock = tinycloud.sqlite_writer_lock();
    let writer_guard = match writer_lock.as_ref() {
        Some(lock) => Some(lock.lock().await),
        None => None,
    };
    let upload = tinycloud.begin_graph_transaction().await.unwrap();
    tinycloud_core::kv_sync::lock_space_sequences(&upload, [&case.space])
        .await
        .unwrap();
    let uploaded = FunctionCid::of(&[2; 8]).to_string();
    compute_artifact::Entity::insert(compute_artifact::ActiveModel {
        space_id: Set(case.space.to_string()),
        function_cid: Set(uploaded.clone()),
        wasm_bytes: Set(vec![2; 8]),
        precompiled_tier: Set(String::new()),
        precompiled_wasmtime_version: Set(String::new()),
        precompiled_target_triple: Set(String::new()),
        precompiled_bytes: Set(Vec::new()),
        precompiled_mac: Set(Vec::new()),
        size_bytes: Set(8),
        precompiled_size_bytes: Set(0),
        created_at: Set("2026-12-20T00:00:00Z".into()),
    })
    .exec_without_returning(&upload)
    .await
    .unwrap();

    let mut store = std::pin::pin!(case.store_within(&limits, &payload, stamp(1, 0, 0)));
    assert!(
        tokio::time::timeout(Duration::from_millis(500), &mut store)
            .await
            .is_err(),
        "the store waits for the upload"
    );
    upload.commit().await.unwrap();
    drop(writer_guard);
    assert_eq!(store.await, ReplicatedBindingOutcome::OverLimit);
    assert_eq!(case.functions().await, BTreeSet::from([uploaded]));
    assert!(case.stored("replicated.v1").await.is_none());
}

#[tokio::test]
async fn sqlite_replicated_store_counts_an_upload_in_progress() {
    assert_replicated_store_counts_an_upload_in_progress(FencedNode::new().await).await;
}

#[tokio::test]
async fn postgres_replicated_store_counts_an_upload_in_progress() {
    on_postgres_schema(
        "postgres_replicated_store_counts_an_upload_in_progress",
        |database| async {
            let node = FencedNode::on(database).await;
            assert_replicated_store_counts_an_upload_in_progress(node).await;
        },
    )
    .await;
}

/// Runs `test` on a PostgreSQL schema of its own; skips without a server.
async fn on_postgres_schema<F: Future<Output = ()>>(
    name: &str,
    test: impl FnOnce(ConnectOptions) -> F,
) {
    let Some(url) = crate::test_support::postgres_test_url(name) else {
        return;
    };
    let schema = format!("tc_compute_store_{}", uuid::Uuid::new_v4().simple());
    let admin = Database::connect(url.as_str()).await.unwrap();
    admin
        .execute_unprepared(&format!("CREATE SCHEMA {schema}"))
        .await
        .unwrap();
    let mut database = ConnectOptions::new(url);
    database
        .max_connections(8)
        .sqlx_logging(false)
        .set_schema_search_path(schema.clone());
    test(database).await;
    admin
        .execute_unprepared(&format!("DROP SCHEMA {schema} CASCADE"))
        .await
        .unwrap();
    admin.close().await.unwrap();
}

impl ReplicaCase {
    async fn assert_nothing_stored(&self, payload: &ComputeBindingLogPayload) {
        assert!(self.functions().await.is_empty());
        assert!(self.stored(&payload.binding_id).await.is_none());
        assert!(
            compute_binding_root::Entity::find_by_id(payload.binding_root_cid.clone())
                .one(self.node.tinycloud.connection())
                .await
                .unwrap()
                .is_none()
        );
    }
}

/// A store checks the purge fence in its transaction, whatever was admitted
/// before it: an unavailable fence and a deleted space are both errors.
#[tokio::test]
async fn replicated_store_checks_the_purge_fence() {
    let mut case = ReplicaCase::new().await;
    let limits = ComputeConfig::default();
    let payload = case.payload_for("replicated.v1", [1; 8]);

    case.node.fence.set_serving_ready(false);
    let stored = case
        .try_store_within(&limits, &payload, stamp(1, 0, 0))
        .await;
    assert!(matches!(stored, Err(FenceError::Unavailable)), "{stored:?}");
    case.assert_nothing_stored(&payload).await;

    case.node.fence.set_serving_ready(true);
    case.node.fence(&case.space).await;
    let stored = case
        .try_store_within(&limits, &payload, stamp(1, 0, 0))
        .await;
    assert!(matches!(stored, Err(FenceError::Deleted)), "{stored:?}");
    case.assert_nothing_stored(&payload).await;
}

/// Two nodes on one database: a store that this node admitted, and that waits
/// for the space's lock while the other node purges the space, stores nothing.
#[tokio::test]
async fn postgres_replicated_store_sees_a_purge_by_another_node() {
    on_postgres_schema(
        "postgres_replicated_store_sees_a_purge_by_another_node",
        |database| async {
            let other = FencedNode::on(database.clone()).await;
            let mut case = ReplicaCase::on(FencedNode::on(database).await).await;
            let payload = case.payload_for("replicated.v1", [1; 8]);
            let limits = ComputeConfig::default();

            // The other node holds the space's lock for a write.
            let write = other.tinycloud.begin_graph_transaction().await.unwrap();
            tinycloud_core::kv_sync::lock_space_sequences(&write, [&case.space])
                .await
                .unwrap();

            let node = &case.node;
            let _operation = node
                .fence
                .admit(node.tinycloud.connection(), &case.space)
                .await
                .unwrap();
            let mut store =
                std::pin::pin!(case.try_store_within(&limits, &payload, stamp(1, 0, 0)));
            assert!(
                tokio::time::timeout(Duration::from_millis(500), &mut store)
                    .await
                    .is_err(),
                "the store waits for the other node"
            );

            // It fences the space and drains it: that waits for its own
            // operations only.
            other.fence(&case.space).await;
            let _drain = tokio::time::timeout(
                Duration::from_secs(20),
                other.fence.drain(other.tinycloud.connection(), &case.space),
            )
            .await
            .expect("the drain does not wait for another node")
            .unwrap();
            write.commit().await.unwrap();

            let stored = store.await;
            assert!(matches!(stored, Err(FenceError::Deleted)), "{stored:?}");
            case.assert_nothing_stored(&payload).await;
        },
    )
    .await;
}

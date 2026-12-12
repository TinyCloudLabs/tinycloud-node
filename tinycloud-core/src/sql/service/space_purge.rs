use super::*;

impl SqlService {
    /// Complete cache target inventory under the global restore admission barrier.
    /// Joins detached hydrations before scanning disk; never deletes cache state.
    pub async fn enumerate_cache_spaces_for_restore(
        &self,
        _drain: &crate::space_purge_fence::RestoreDrain,
    ) -> Result<Vec<SpaceId>, SqlError> {
        let (mut targets, flights): (Vec<_>, Vec<_>) = {
            let registry = self
                .hydrations
                .lock()
                .map_err(|_| SqlError::Internal("cache hydration registry unavailable".into()))?;
            registry
                .iter()
                .map(|(key, flight)| (key.0.clone(), flight.outcome.clone()))
                .unzip()
        };
        for mut outcome in flights {
            outcome
                .wait_for(Option::is_some)
                .await
                .map_err(|_| SqlError::Internal("restore hydration did not finish".into()))?;
        }
        // Store-master recoveries may still be writing a working copy; the
        // inventory starts only after every one of them has finished.
        let store_flights = self.store_hydrations_matching(|_| true);
        targets.extend(store_flights.iter().map(|(key, _)| key.0.clone()));
        super::store_master::wait_for_store_hydrations(
            store_flights.into_iter().map(|(_, done)| done).collect(),
        )
        .await;
        targets.extend(self.databases.iter().map(|entry| entry.key().0.clone()));
        targets.extend(self.lineage.iter().map(|entry| entry.key().0.clone()));
        crate::space_purge_cache::inventory(&self.base_path, targets)
            .await
            .map_err(|_| SqlError::Internal("cache inventory failed".into()))
    }

    /// Join detached hydration, close actors, then unlink every cache artifact.
    /// Caller must hold the exclusive space lifetime guard after its durable fence.
    /// This does not delete the durable artifact repository.
    pub async fn drain_and_evict_space(&self, space: &SpaceId) -> Result<(), SqlError> {
        let target = space.to_string();
        let flights: Vec<_> = {
            let registry = self
                .hydrations
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            registry
                .iter()
                .filter(|(key, _)| key.0 == target)
                .map(|(_, flight)| flight.outcome.clone())
                .collect()
        };
        for mut outcome in flights {
            outcome
                .wait_for(Option::is_some)
                .await
                .map_err(|_| SqlError::Internal("purge hydration did not finish".into()))?;
        }
        // A store-master recovery of this space that passed its fence check
        // before the fence landed finishes first, so its files and registry
        // entries are among what is removed below.
        let store_flights = self.store_hydrations_matching(|key| key.0 == target);
        super::store_master::wait_for_store_hydrations(
            store_flights.into_iter().map(|(_, done)| done).collect(),
        )
        .await;
        // Never hold a DashMap reference while waiting on an actor: it deregisters
        // itself after connection close and before its shutdown acknowledgement.
        let actors: Vec<_> = self
            .databases
            .iter()
            .filter(|entry| entry.key().0 == target)
            .map(|entry| (entry.key().clone(), entry.value().clone()))
            .collect();
        for (key, handle) in actors {
            let lock = self.operation_lock(space, &key.1).await;
            let _operation = lock.lock().await;
            handle.shutdown().await?;
        }
        self.lineage.retain(|key, _| key.0 != target);
        self.suspect_working_copies.retain(|key, _| key.0 != target);
        // A store-master database's working copy is its only copy, and a
        // purge deletes it on purpose (below), under the caller's exclusive
        // lifetime guard and after its durable fence. What the uploader's
        // registry remembers about it goes too, so a space created later under
        // the same id starts from nothing. The store objects are not deleted
        // here (P4.2c, design 8b), and neither actor nor registry can bring
        // the copy back: a store-master actor is only opened on a file that
        // exists.
        let removed = crate::space_purge_cache::remove_directory(&self.base_path, &target)
            .await
            .map_err(|_| SqlError::Internal("space cache removal failed".into()));
        self.local.forget_space(&target);
        if let Some(gate) = &self.store_gate {
            gate.invalidate_space(&target);
        }
        if let Some(sizes) = &self.sql_sizes {
            sizes.remove_space(&target).await;
        }
        removed
    }
}

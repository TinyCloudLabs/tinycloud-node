//! TinyCloud patch (TC-4464): per-pool, data-free acquisition counters.
//!
//! The node reads them once a minute and ships the deltas as counts and
//! durations only. Nothing here holds SQL, connection options or errors.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use crate::error::Error;

/// Cumulative acquisition counts since the pool was built.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PoolAcquireStats {
    /// Acquisitions that returned a connection.
    pub acquired: u64,
    /// Acquisitions that ended in [`Error::PoolTimedOut`].
    pub timed_out: u64,
    /// Acquisitions whose future was dropped before it finished (a caller's
    /// deadline or a cancelled request).
    pub cancelled: u64,
    /// Acquisitions that ended in any other error (a closed pool, a failed
    /// connect).
    pub failed: u64,
    /// Total time spent in every acquisition that ended, whatever its outcome:
    /// queueing for a permit plus opening or checking the connection.
    pub wait: Duration,
    /// Acquisitions in progress when read.
    pub waiting: u64,
}

#[derive(Default)]
pub(crate) struct AcquireCounters {
    acquired: AtomicU64,
    timed_out: AtomicU64,
    cancelled: AtomicU64,
    failed: AtomicU64,
    wait_ns: AtomicU64,
    wait_max_ns: AtomicU64,
    waiting: AtomicU64,
}

impl AcquireCounters {
    pub(crate) fn snapshot(&self) -> PoolAcquireStats {
        PoolAcquireStats {
            acquired: self.acquired.load(Ordering::Relaxed),
            timed_out: self.timed_out.load(Ordering::Relaxed),
            cancelled: self.cancelled.load(Ordering::Relaxed),
            failed: self.failed.load(Ordering::Relaxed),
            wait: Duration::from_nanos(self.wait_ns.load(Ordering::Relaxed)),
            waiting: self.waiting.load(Ordering::Relaxed),
        }
    }

    /// The longest acquisition that ended since the previous call, resetting
    /// it. Meant for one periodic reader.
    pub(crate) fn take_wait_max(&self) -> Duration {
        Duration::from_nanos(self.wait_max_ns.swap(0, Ordering::Relaxed))
    }
}

#[derive(Clone, Copy)]
enum Outcome {
    Cancelled,
    Acquired,
    TimedOut,
    Failed,
}

/// One acquisition in progress. Counted as cancelled unless [`finish`] saw
/// its result before the drop.
///
/// [`finish`]: AcquireAttempt::finish
pub(crate) struct AcquireAttempt<'a> {
    counters: &'a AcquireCounters,
    started: Instant,
    outcome: Outcome,
}

impl<'a> AcquireAttempt<'a> {
    pub(crate) fn new(counters: &'a AcquireCounters) -> Self {
        counters.waiting.fetch_add(1, Ordering::Relaxed);
        Self {
            counters,
            started: Instant::now(),
            outcome: Outcome::Cancelled,
        }
    }

    pub(crate) fn finish<T>(&mut self, result: &Result<T, Error>) {
        self.outcome = match result {
            Ok(_) => Outcome::Acquired,
            Err(Error::PoolTimedOut) => Outcome::TimedOut,
            Err(_) => Outcome::Failed,
        };
    }
}

impl Drop for AcquireAttempt<'_> {
    fn drop(&mut self) {
        let counters = self.counters;
        let elapsed = u64::try_from(self.started.elapsed().as_nanos()).unwrap_or(u64::MAX);
        counters.wait_ns.fetch_add(elapsed, Ordering::Relaxed);
        counters.wait_max_ns.fetch_max(elapsed, Ordering::Relaxed);
        let outcome = match self.outcome {
            Outcome::Cancelled => &counters.cancelled,
            Outcome::Acquired => &counters.acquired,
            Outcome::TimedOut => &counters.timed_out,
            Outcome::Failed => &counters.failed,
        };
        outcome.fetch_add(1, Ordering::Relaxed);
        counters.waiting.fetch_sub(1, Ordering::Relaxed);
    }
}

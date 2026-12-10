//! TinyCloud patch: ask a driver whose plain `BEGIN` is deferred to take its
//! write lock at `BEGIN` instead (SQLite: `BEGIN IMMEDIATE`).
//!
//! sea-orm 1.1 begins every SQLite transaction with `TransactionManager::begin(
//! conn, None)` and offers no way to pass a custom statement. A caller that is
//! about to write wraps the future that begins its transaction in [`scope`];
//! while that future is polled, [`requested`] is true, and a driver that
//! supports it begins an outermost transaction with its immediate form. Nested
//! transactions (savepoints) and drivers without the notion are unaffected.
//!
//! The flag is thread-local and set only for the duration of one poll, like
//! [`crate::request_telemetry::scope`], so it never leaks into another task.

use std::cell::Cell;
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};

use pin_project::pin_project;

thread_local! {
    static REQUESTED: Cell<bool> = const { Cell::new(false) };
}

/// Whether the future being polled asked for a write-locking `BEGIN`.
pub fn requested() -> bool {
    REQUESTED.with(Cell::get)
}

/// A future whose polls request a write-locking `BEGIN`.
#[pin_project]
pub struct Scope<F> {
    #[pin]
    future: F,
}

/// Begin any outermost transaction started while `future` is polled with the
/// driver's write-locking form.
pub fn scope<F: Future>(future: F) -> Scope<F> {
    Scope { future }
}

impl<F: Future> Future for Scope<F> {
    type Output = F::Output;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.project();
        let previous = REQUESTED.with(|requested| requested.replace(true));
        let result = this.future.poll(cx);
        REQUESTED.with(|requested| requested.set(previous));
        result
    }
}

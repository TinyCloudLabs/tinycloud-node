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
        let _guard = Requested::enter();
        this.future.poll(cx)
    }
}

/// Sets the flag for one poll and restores the previous value when dropped,
/// including when the inner poll unwinds.
struct Requested {
    previous: bool,
}

impl Requested {
    fn enter() -> Self {
        let previous = REQUESTED.with(|requested| requested.replace(true));
        Self { previous }
    }
}

impl Drop for Requested {
    fn drop(&mut self) {
        REQUESTED.with(|requested| requested.set(self.previous));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::panic::{catch_unwind, AssertUnwindSafe};
    use std::task::Waker;

    struct Probe<'a>(&'a Cell<Option<bool>>);

    impl Future for Probe<'_> {
        type Output = ();

        fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<()> {
            self.0.set(Some(requested()));
            Poll::Ready(())
        }
    }

    struct Panics;

    impl Future for Panics {
        type Output = ();

        fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<()> {
            assert!(requested());
            panic!("poll panicked");
        }
    }

    fn poll_once<F: Future>(future: F) -> Poll<F::Output> {
        let mut future = std::pin::pin!(future);
        let mut cx = Context::from_waker(Waker::noop());
        future.as_mut().poll(&mut cx)
    }

    #[test]
    fn flag_is_set_only_while_polled() {
        let seen = Cell::new(None);
        assert!(!requested());
        assert!(poll_once(scope(Probe(&seen))).is_ready());
        assert_eq!(seen.get(), Some(true));
        assert!(!requested());
    }

    #[test]
    fn flag_is_restored_when_a_poll_panics() {
        assert!(!requested());
        let result = catch_unwind(AssertUnwindSafe(|| poll_once(scope(Panics))));
        assert!(result.is_err());
        assert!(!requested());

        let seen = Cell::new(None);
        assert!(poll_once(Probe(&seen)).is_ready());
        assert_eq!(seen.get(), Some(false));
    }
}

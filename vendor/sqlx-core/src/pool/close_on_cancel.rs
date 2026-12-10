//! Opt-in cancellation scope for callers whose operation must never reuse a timed-out socket.

use std::cell::RefCell;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};

use pin_project::pin_project;

/// An operation-local cancellation flag. A nested scope has its own token and retains its
/// parent, so cancelling a child leaves its owner able to retry, but cancelling the owner
/// invalidates connections retained by completed children.
#[doc(hidden)]
#[derive(Default)]
pub struct CancelToken {
    poisoned: AtomicBool,
    completed: AtomicBool,
    parent: Option<Arc<CancelToken>>,
}

impl CancelToken {
    /// True if this operation or any enclosing operation was cancelled.
    pub fn is_poisoned(&self) -> bool {
        let mut token = Some(self);
        while let Some(active) = token {
            if active.poisoned.load(Ordering::Acquire) {
                return true;
            }
            token = active.parent.as_deref();
        }
        false
    }

    /// True only when this scope and all enclosing scopes are done. A driver may forget a
    /// completed child token only then: its parent can still cancel a held connection.
    pub fn is_complete(&self) -> bool {
        let mut token = Some(self);
        while let Some(active) = token {
            if !active.completed.load(Ordering::Acquire) {
                return false;
            }
            token = active.parent.as_deref();
        }
        true
    }
}

thread_local! {
    // Installed only while polling the scoped operation. Unlike a pool-wide flag, this cannot
    // poison another request's connection merely because it uses the same pool or worker thread.
    static CURRENT: RefCell<Option<Arc<CancelToken>>> = const { RefCell::new(None) };
}

/// Token attached to a connection currently used by a scoped operation.
#[doc(hidden)]
pub fn current() -> Option<Arc<CancelToken>> {
    CURRENT.with(|current| current.borrow().clone())
}

struct EnterGuard(Option<Arc<CancelToken>>);

impl Drop for EnterGuard {
    fn drop(&mut self) {
        CURRENT.with(|current| {
            current.replace(self.0.take());
        });
    }
}

struct PoisonOnDrop {
    token: Arc<CancelToken>,
    completed: bool,
    linked: bool,
}

impl Drop for PoisonOnDrop {
    fn drop(&mut self) {
        if !self.completed {
            self.token.poisoned.store(true, Ordering::Release);
        }
        self.token.completed.store(true, Ordering::Release);
    }
}

/// A future whose connections checked out inside its scope are closed if cancelled.
///
/// Wrap the inner SeaORM/SQLx operation in this scope *before* passing it to a timeout.
/// Cancellation poisons the token before dropping the operation's future; release checks
/// it after the ping, so a delayed ping response cannot re-pool the socket. PostgreSQL
/// also tags connections already held by a transaction when they perform I/O in scope;
/// SQLite/MySQL direct transaction statements do not gain that guarantee.
#[pin_project]
pub struct CloseOnCancel<F> {
    // Rust drops fields in declaration order: poison first, then drop the inner future and its
    // borrowed connection(s). This ordering also covers cancellation before the first poll.
    guard: PoisonOnDrop,
    #[pin]
    future: F,
}

/// The scope is installed per poll and restored before returning to the executor, so unrelated
/// tasks on the same thread cannot inherit it. Connections acquired in the scope, and PostgreSQL
/// connections already held by a transaction but used in the scope, are marked on cancellation.
/// Nested scopes have separate tokens linked to their parent: cancelling an inner attempt
/// does not invalidate its outer retry owner, while cancelling that owner invalidates any
/// connection retained by the child. Keep the scope around work that must be cancelled
/// together; a future returning a live connection before its work ends needs an enclosing scope.
#[doc(hidden)]
pub fn close_on_cancel<F: Future>(future: F) -> CloseOnCancel<F> {
    CloseOnCancel {
        guard: PoisonOnDrop {
            token: Arc::new(CancelToken::default()),
            completed: false,
            linked: false,
        },
        future,
    }
}

impl<F: Future> Future for CloseOnCancel<F> {
    type Output = F::Output;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.project();
        // Link once, on the first poll. A child's cancellation must not poison its parent
        // (which may retry), but the child connection must observe a later parent cancellation.
        let previous = CURRENT.with(|current| {
            let mut active = current.borrow_mut();
            if !this.guard.linked {
                if let Some(outer) = active.as_ref() {
                    Arc::get_mut(&mut this.guard.token)
                        .expect("a cancellation token is not shared before its first poll")
                        .parent = Some(outer.clone());
                }
                this.guard.linked = true;
            }
            active.replace(this.guard.token.clone())
        });
        let _entered = EnterGuard(previous);
        let result = this.future.poll(cx);
        if result.is_ready() {
            this.guard.completed = true;
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::future::{pending, poll_fn};
    use std::task::{Wake, Waker};

    struct NoopWake;

    impl Wake for NoopWake {
        fn wake(self: Arc<Self>) {}
    }

    #[test]
    fn cancelling_inner_attempt_preserves_outer_retry_but_outer_cancel_poison_child() {
        let first = RefCell::new(None);
        let second = RefCell::new(None);
        let mut outer = Box::pin(close_on_cancel(async {
            let mut first_attempt = Box::pin(close_on_cancel(async {
                *first.borrow_mut() = current();
                pending::<()>().await;
            }));
            poll_fn(|cx| {
                assert!(first_attempt.as_mut().poll(cx).is_pending());
                Poll::Ready(())
            })
            .await;
            drop(first_attempt);
            assert!(first.borrow().as_ref().unwrap().is_poisoned());
            assert!(!current().unwrap().is_poisoned());

            close_on_cancel(async {
                *second.borrow_mut() = current();
            })
            .await;
            pending::<()>().await;
        }));
        let waker = Waker::from(Arc::new(NoopWake));
        let mut cx = Context::from_waker(&waker);
        assert!(outer.as_mut().poll(&mut cx).is_pending());

        let held_child_token = second.borrow().as_ref().unwrap().clone();
        assert!(!held_child_token.is_poisoned());
        // Even a completed child cannot be pruned while its owning operation is live.
        assert!(!held_child_token.is_complete());
        drop(outer);
        // The pool and PostgreSQL driver consult this token before returning a held socket.
        assert!(held_child_token.is_poisoned());
        assert!(held_child_token.is_complete());
    }
}

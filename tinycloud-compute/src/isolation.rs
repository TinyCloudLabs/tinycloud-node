//! Process isolation for `compute-worker`, applied before the worker reads
//! its request or starts any thread.

use rustix::process::{setrlimit, Resource, Rlimit};

use crate::worker::{IsolationReport, NetworkIsolation, WorkerError};

/// File descriptors a worker may hold.
const MAX_OPEN_FILES: u64 = 64;

pub(crate) fn apply(policy: NetworkIsolation) -> Result<IsolationReport, WorkerError> {
    let network_namespace = enter_empty_namespaces();
    if !network_namespace && policy == NetworkIsolation::Required {
        return Err(WorkerError::Isolation(
            "network namespace isolation is required and could not be entered".into(),
        ));
    }
    let no_new_privs = set_no_new_privs();
    for (resource, limit) in [(Resource::Core, 0), (Resource::Nofile, MAX_OPEN_FILES)] {
        setrlimit(
            resource,
            Rlimit {
                current: Some(limit),
                maximum: Some(limit),
            },
        )
        .map_err(|e| WorkerError::Isolation(format!("setrlimit {resource:?}: {e}")))?;
    }
    Ok(IsolationReport {
        network_namespace,
        no_new_privs,
        rlimits: true,
    })
}

#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
fn enter_empty_namespaces() -> bool {
    use rustix::thread::UnshareFlags;
    // SAFETY: `unshare` with CLONE_NEWUSER requires a single-threaded caller
    // and changes process-wide state other threads could observe. The worker
    // calls this first thing in `serve_stdio`, before it starts any thread,
    // and it holds no file descriptors besides stdio that a namespace change
    // affects.
    unsafe { rustix::thread::unshare_unsafe(UnshareFlags::NEWUSER | UnshareFlags::NEWNET) }.is_ok()
}

#[cfg(not(target_os = "linux"))]
fn enter_empty_namespaces() -> bool {
    false
}

#[cfg(target_os = "linux")]
fn set_no_new_privs() -> bool {
    rustix::thread::set_no_new_privs(true).is_ok()
}

#[cfg(not(target_os = "linux"))]
fn set_no_new_privs() -> bool {
    false
}

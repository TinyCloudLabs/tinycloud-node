//! Standalone `compute-worker`. `tinycloud-node compute-worker` runs the same
//! code; this binary serves tests and benchmarks of the crate on its own.
//!
//! Usage: `tinycloud-compute-worker [--network-isolation required|best-effort]`
//!
//! Only a `WorkerSupervisor` starts it: the request on stdin carries compiled
//! code that the process loads.

fn main() {
    // SAFETY: a `WorkerSupervisor` starts this process and writes its stdin.
    let code = unsafe { tinycloud_compute::worker::worker_main(std::env::args_os().skip(1)) };
    std::process::exit(code);
}

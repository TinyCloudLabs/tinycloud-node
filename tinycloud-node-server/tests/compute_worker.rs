//! `tinycloud-node compute-worker` runs a call end to end through the
//! supervisor, with the same arguments the node passes.

use tinycloud_compute::worker::{WorkerOutcome, WorkerRequest, WorkerSupervisor};
use tinycloud_compute::{ComputeConfig, ComputeLimits, ComputeRuntime, ExecutionTier, NodeProfile};

/// `(module (memory (export "memory") 1) (func (export "_start")))`.
const EMPTY_START: &[u8] = &[
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, // magic, version
    0x01, 0x04, 0x01, 0x60, 0x00, 0x00, // type: () -> ()
    0x03, 0x02, 0x01, 0x00, // func 0: type 0
    0x05, 0x03, 0x01, 0x00, 0x01, // memory: min 1 page
    0x07, 0x13, 0x02, // exports: 2
    0x06, b'_', b's', b't', b'a', b'r', b't', 0x00, 0x00, // "_start" func 0
    0x06, b'm', b'e', b'm', b'o', b'r', b'y', 0x02, 0x00, // "memory" memory 0
    0x0a, 0x04, 0x01, 0x02, 0x00, 0x0b, // code: empty body
];

fn node_worker(config: &ComputeConfig) -> WorkerSupervisor {
    WorkerSupervisor::new(
        env!("CARGO_BIN_EXE_tinycloud-node"),
        tinycloud::compute::worker_command_args(config),
    )
}

#[test]
fn node_binary_serves_a_call_as_compute_worker() {
    let config = ComputeConfig {
        enabled: true,
        profile: NodeProfile::Local,
        ..ComputeConfig::default()
    };
    let runtime = ComputeRuntime::new().unwrap();
    let tier = config.effective_execution_tier();
    let artifact = runtime.precompile(tier, EMPTY_START).unwrap();
    let request = WorkerRequest::new(&artifact, ComputeLimits::FREE, 1_765_000_000);
    let call = node_worker(&config).run(&request, &artifact, b"").unwrap();
    assert!(
        matches!(call.response.outcome, WorkerOutcome::Completed { .. }),
        "{:?}",
        call.response.outcome
    );
    assert!(call.response.isolation.no_new_privs);
    assert!(call.output.is_empty());
}

#[test]
fn node_binary_refuses_unknown_worker_arguments() {
    let status = std::process::Command::new(env!("CARGO_BIN_EXE_tinycloud-node"))
        .args(["compute-worker", "--network-isolation", "off"])
        .stdin(std::process::Stdio::null())
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(2));
}

#[test]
fn execution_tier_defaults_to_cranelift() {
    assert_eq!(
        ComputeConfig::default().effective_execution_tier(),
        ExecutionTier::Cranelift
    );
}

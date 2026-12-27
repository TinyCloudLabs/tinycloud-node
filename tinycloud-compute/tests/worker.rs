//! End-to-end calls through the `tinycloud-compute-worker` subprocess.

use std::time::{Duration, Instant, SystemTime};

use serde_json::json;
use tinycloud_compute::binding::{AdmissionContext, CustomCodeConfirmation, NoTemplates};
use tinycloud_compute::credential::NoCredentialBinding;
use tinycloud_compute::limits::{ComputeLimits, DailyCallLimit, FuelLimit, ResourceRequest};
use tinycloud_compute::quota::SqliteQuotaLedger;
use tinycloud_compute::routing::{GateDecision, InvocationGate};
use tinycloud_compute::runtime::{
    ComputeRuntime, ExecutionError, ExecutionTier, PrecompiledArtifact,
};
use tinycloud_compute::worker::{
    CompileLimits, CompileOutcome, NetworkIsolation, WorkerError, WorkerOutcome, WorkerRequest,
    WorkerSupervisor,
};
use tinycloud_compute::{
    BindingSpec, ComputeRouting, FunctionCid, HostCallError, HostCallHandler, NodeDid,
    OutputSchema, Provenance,
};

const WORKER: &str = env!("CARGO_BIN_EXE_tinycloud-compute-worker");

/// Reads its input and answers a fixed, loosely formatted
/// `{ "present" : true }`, which the host re-serializes canonically.
const GEOFENCE_STUB: &str = r#"
(module
  (import "wasi_snapshot_preview1" "fd_read" (func $read (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 1)
  (data (i32.const 256) "{ \"present\" : true }")
  (func (export "_start")
    (i32.store (i32.const 0) (i32.const 512))
    (i32.store (i32.const 4) (i32.const 1024))
    (drop (call $read (i32.const 0) (i32.const 0) (i32.const 1) (i32.const 16)))
    (i32.store (i32.const 0) (i32.const 256))
    (i32.store (i32.const 4) (i32.const 20))
    (drop (call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 16)))))
"#;

const SPIN: &str =
    r#"(module (memory (export "memory") 1) (func (export "_start") (loop (br 0))))"#;

fn supervisor(policy: NetworkIsolation) -> WorkerSupervisor {
    let policy = match policy {
        NetworkIsolation::Required => "required",
        NetworkIsolation::BestEffort => "best-effort",
    };
    WorkerSupervisor::new(WORKER, ["--network-isolation", policy])
}

fn request(artifact: &PrecompiledArtifact, limits: ComputeLimits) -> WorkerRequest {
    WorkerRequest::new(artifact, limits, 1_765_000_000)
}

#[test]
fn admitted_binding_runs_in_a_worker_and_the_answer_is_clamped() {
    let wasm = wat::parse_str(GEOFENCE_STUB).unwrap();
    let node: NodeDid = "did:web:node-a.example".parse().unwrap();
    let schema: OutputSchema = serde_json::from_value(json!({
        "type":"object","required":["present"],
        "properties":{"present":{"type":"boolean"}},
        "additionalProperties":false
    }))
    .unwrap();
    let spec = BindingSpec {
        space: "space-1".into(),
        binding_id: "geofence.sf-bay".into(),
        function_cid: FunctionCid::of(&wasm),
        output_schema: schema.clone(),
        input_schema: None,
        provenance: Provenance::Custom,
        routing: ComputeRouting::PinnedPrimary {
            primary: node.clone(),
        },
        resource_limits: ResourceRequest {
            max_daily_calls: Some(2),
            ..ResourceRequest::default()
        },
        reads_presentation: false,
        credential_policy: None,
    };
    let confirmation = CustomCodeConfirmation {
        function_cid: spec.function_cid,
        output_schema_hash_hex: schema.hash_hex(),
        confirmed_by: "did:key:z6MkOwner".into(),
    };
    let binding = spec
        .admit(
            &wasm,
            &AdmissionContext {
                owner_did: "did:key:z6MkOwner",
                limits: &ComputeLimits::FREE,
                templates: &NoTemplates,
                credentials: &NoCredentialBinding,
                witness_audiences: &[],
                confirmation: Some(&confirmation),
            },
        )
        .unwrap();

    let dir = tempfile::tempdir().unwrap();
    let gate = InvocationGate::new(
        node,
        SqliteQuotaLedger::open(dir.path().join("q.db")).unwrap(),
    );
    let runtime = ComputeRuntime::new().unwrap();
    let tier = runtime.default_tier();
    let artifact = runtime.precompile(tier, &wasm).unwrap();
    let sup = supervisor(NetworkIsolation::BestEffort);

    for call in 0..3 {
        let decision = gate
            .admit_call(
                &binding,
                "did:key:z6MkCaller",
                DailyCallLimit::Limited(1_000),
                DailyCallLimit::Unlimited,
                false,
                SystemTime::now(),
            )
            .unwrap();
        if call == 2 {
            assert!(matches!(
                decision,
                GateDecision::QuotaExhausted { limit: 2, .. }
            ));
            break;
        }
        assert!(matches!(decision, GateDecision::Execute { .. }));
        let input = binding
            .prepare_input(br#"{ "lat": 37.78, "lon": -122.41 }"#)
            .unwrap();
        let result = sup
            .run(&request(&artifact, *binding.limits()), &artifact, &input)
            .unwrap();
        assert!(matches!(
            result.response.outcome,
            WorkerOutcome::Completed { .. }
        ));
        assert_eq!(result.output, b"{ \"present\" : true }");
        assert_eq!(
            binding.clamp_output(&result.output).unwrap(),
            br#"{"present":true}"#
        );
    }
}

#[test]
fn required_network_isolation_is_entered_or_refused() {
    let runtime = ComputeRuntime::new().unwrap();
    let wasm = wat::parse_str(GEOFENCE_STUB).unwrap();
    let artifact = runtime.precompile(ExecutionTier::Cranelift, &wasm).unwrap();
    let req = request(&artifact, ComputeLimits::FREE);
    let call = supervisor(NetworkIsolation::Required)
        .run(&req, &artifact, b"{}")
        .unwrap();
    match call.response.outcome {
        WorkerOutcome::Completed { .. } => {
            assert!(call.response.isolation.network_namespace);
            assert!(call.response.isolation.rlimits);
            #[cfg(target_os = "linux")]
            assert!(call.response.isolation.filesystem_isolated);
        }
        WorkerOutcome::Setup { message } => assert!(message.contains("isolation"), "{message}"),
        other => panic!("{other:?}"),
    }
}

/// The worker holds only its standard streams before it reads a request.
#[cfg(target_os = "linux")]
#[test]
fn worker_keeps_only_the_standard_streams_open() {
    use std::os::fd::AsRawFd;
    use std::process::{Command, Stdio};

    let file = tempfile::tempfile().unwrap();
    let socket = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    for fd in [file.as_raw_fd(), socket.as_raw_fd()] {
        // SAFETY: clears the flags of a descriptor this test owns.
        assert_eq!(unsafe { libc::fcntl(fd, libc::F_SETFD, 0) }, 0);
    }

    // The descriptors of a child waiting on stdin, once `done` accepts them.
    let descriptors = |program: &str, args: &[&str], done: &dyn Fn(&[i32]) -> bool| {
        let mut child = Command::new(program)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        let open = loop {
            let mut open: Vec<i32> = std::fs::read_dir(format!("/proc/{}/fd", child.id()))
                .unwrap()
                .map(|entry| {
                    entry
                        .unwrap()
                        .file_name()
                        .to_str()
                        .unwrap()
                        .parse()
                        .unwrap()
                })
                .collect();
            open.sort_unstable();
            if done(&open) || Instant::now() > deadline {
                break open;
            }
            std::thread::sleep(Duration::from_millis(5));
        };
        child.kill().unwrap();
        child.wait().unwrap();
        open
    };

    let inherited = [file.as_raw_fd(), socket.as_raw_fd()];
    let control = descriptors("cat", &[], &|_| true);
    assert!(
        inherited.iter().all(|fd| control.contains(fd)),
        "{control:?} lacks {inherited:?}"
    );
    for mode in ["compile", "execute"] {
        let args = ["--network-isolation", "best-effort", "--mode", mode];
        let open = descriptors(WORKER, &args, &|open| open == [0, 1, 2]);
        assert_eq!(open, [0, 1, 2], "{mode}");
    }
}

#[test]
fn worker_reports_ceilings_and_digest_mismatch() {
    let runtime = ComputeRuntime::new().unwrap();
    let sup = supervisor(NetworkIsolation::BestEffort);
    let spin = runtime
        .precompile(ExecutionTier::Pulley, &wat::parse_str(SPIN).unwrap())
        .unwrap();
    // Cranelift burns the Free fuel ceiling in a few milliseconds, so fuel,
    // not the 100 ms clock, ends the call.
    let native_spin = runtime
        .precompile(ExecutionTier::Cranelift, &wat::parse_str(SPIN).unwrap())
        .unwrap();
    let call = sup
        .run(
            &request(&native_spin, ComputeLimits::FREE),
            &native_spin,
            b"",
        )
        .unwrap();
    assert_eq!(
        call.response.outcome,
        WorkerOutcome::Failed {
            error: ExecutionError::FuelExhausted { fuel: 25_000_000 }
        }
    );

    let mut unmetered = ComputeLimits::LOCAL_SOVEREIGN_DEFAULT;
    unmetered.max_fuel = FuelLimit::Unmetered;
    unmetered.max_duration_ms = 100;
    let call = sup.run(&request(&spin, unmetered), &spin, b"").unwrap();
    assert_eq!(
        call.response.outcome,
        WorkerOutcome::Failed {
            error: ExecutionError::DeadlineExceeded {
                max_duration_ms: 100
            }
        }
    );

    let mut req = request(&spin, ComputeLimits::FREE);
    req.artifact_blake3_hex = "00".repeat(32);
    let call = sup.run(&req, &spin, b"").unwrap();
    assert_eq!(
        call.response.outcome,
        WorkerOutcome::Failed {
            error: ExecutionError::ArtifactDigestMismatch
        }
    );
}

fn spin_artifact() -> PrecompiledArtifact {
    ComputeRuntime::new()
        .unwrap()
        .precompile(ExecutionTier::Pulley, &wat::parse_str(SPIN).unwrap())
        .unwrap()
}

#[test]
fn supervisor_refuses_a_worker_that_writes_past_the_cap() {
    let artifact = spin_artifact();
    let limits = ComputeLimits::FREE;
    let run = |program: &str, args: &[&str]| {
        WorkerSupervisor::new(program, args)
            .with_grace(Duration::from_secs(20))
            .run(&request(&artifact, limits), &artifact, b"")
    };
    let expect_over_cap = |result| match result {
        Err(WorkerError::Protocol(message)) => {
            assert!(message.starts_with("worker wrote more than"), "{message}")
        }
        other => panic!("{other:?}"),
    };

    // Endless output: the supervisor stops the worker itself.
    let t = Instant::now();
    expect_over_cap(run("cat", &["/dev/zero"]));
    assert!(t.elapsed() < Duration::from_secs(10));

    // A complete response is accepted on its own, and refused once the same
    // worker keeps writing past the cap.
    let header = serde_json::to_vec(&json!({
        "isolation": {"networkNamespace": false, "noNewPrivs": false, "rlimits": false},
        "outcome": {"status": "completed", "fuelConsumed": 1, "loadMicros": 1,
                    "instantiateMicros": 1, "runMicros": 1},
    }))
    .unwrap();
    let mut response = (header.len() as u32).to_le_bytes().to_vec();
    response.extend_from_slice(&header);
    response.extend_from_slice(&0u32.to_le_bytes());
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("response");
    std::fs::write(&file, &response).unwrap();
    let file = file.to_str().unwrap();
    let call = run("cat", &[file]).unwrap();
    assert!(matches!(
        call.response.outcome,
        WorkerOutcome::Completed { .. }
    ));
    expect_over_cap(run("cat", &[file, "/dev/zero"]));
}

#[test]
fn worker_refuses_limits_a_call_cannot_run_under() {
    let artifact = spin_artifact();
    let mut limits = ComputeLimits::FREE;
    limits.max_memory_bytes = 65_535;
    let call = supervisor(NetworkIsolation::BestEffort)
        .run(&request(&artifact, limits), &artifact, b"")
        .unwrap();
    match call.response.outcome {
        WorkerOutcome::Setup { message } => {
            assert!(message.contains("limits: "), "{message}")
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn supervisor_stops_a_worker_that_overruns() {
    let sleeper = WorkerSupervisor::new("sleep", ["30"]).with_grace(Duration::from_millis(200));
    let artifact = spin_artifact();
    let req = request(&artifact, ComputeLimits::FREE);
    let t = Instant::now();
    match sleeper.run(&req, &artifact, b"{}") {
        Err(WorkerError::Timeout(limit)) => assert_eq!(limit, Duration::from_millis(300)),
        other => panic!("{other:?}"),
    }
    assert!(t.elapsed() < Duration::from_secs(5));
}

#[test]
fn compile_worker_precompiles_both_tiers_and_enforces_limits() {
    let sup = supervisor(NetworkIsolation::BestEffort);
    let wasm = wat::parse_str(GEOFENCE_STUB).unwrap();
    for tier in [ExecutionTier::Pulley, ExecutionTier::Cranelift] {
        let compiled = sup
            .precompile(tier, &wasm, CompileLimits::default())
            .unwrap();
        assert!(
            matches!(compiled.response.outcome, CompileOutcome::Compiled { .. }),
            "{:?}",
            compiled.response
        );
        assert!(compiled.response.isolation.rlimits);
        #[cfg(target_os = "linux")]
        assert!(compiled.response.isolation.filesystem_isolated);
        let artifact = compiled.artifact.expect("compiled artifact");
        let call = sup
            .run(&request(&artifact, ComputeLimits::FREE), &artifact, b"{}")
            .unwrap();
        assert!(matches!(
            call.response.outcome,
            WorkerOutcome::Completed { .. }
        ));
        assert_eq!(call.output, b"{ \"present\" : true }");
    }

    // Invalid WASM fails cleanly inside the compile worker.
    let bad = sup
        .precompile(
            ExecutionTier::Cranelift,
            b"not-wasm",
            CompileLimits::default(),
        )
        .unwrap();
    assert!(matches!(
        bad.response.outcome,
        CompileOutcome::Failed {
            error: ExecutionError::Compile { .. }
        }
    ));

    // Unsupported import is rejected by the compile worker.
    let bad_import = wat::parse_str(
        r#"(module (import "wasi_snapshot_preview1" "path_open" (func (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32))) (memory (export "memory") 1) (func (export "_start")))"#,
    )
    .unwrap();
    let bad_shape = sup
        .precompile(ExecutionTier::Pulley, &bad_import, CompileLimits::default())
        .unwrap();
    assert!(matches!(
        bad_shape.response.outcome,
        CompileOutcome::Failed {
            error: ExecutionError::ModuleShape { .. }
        }
    ));

    // Oversized WASM is refused before spawning.
    let small = CompileLimits {
        max_wasm_bytes: 8,
        ..CompileLimits::default()
    };
    assert!(matches!(
        sup.precompile(ExecutionTier::Pulley, &wasm, small),
        Err(WorkerError::Protocol(_))
    ));

    // Timeout watchdog stops an overrunning compile worker.
    let sleeper =
        WorkerSupervisor::new("sh", ["-c", "exec sleep 30"]).with_grace(Duration::from_millis(100));
    let short = CompileLimits {
        max_duration_ms: 100,
        ..CompileLimits::default()
    };
    let t = Instant::now();
    assert!(matches!(
        sleeper.precompile(ExecutionTier::Pulley, &wasm, short),
        Err(WorkerError::Timeout(_))
    ));
    assert!(t.elapsed() < Duration::from_secs(5));
}

#[test]
fn worker_runs_host_calls_through_supervisor() {
    struct MockProxy {
        calls: usize,
    }
    impl HostCallHandler for MockProxy {
        fn call(&mut self, request: &[u8]) -> Result<Vec<u8>, HostCallError> {
            self.calls += 1;
            if request == br#"{"op":"allow"}"# {
                Ok(br#"{"present":true}"#.to_vec())
            } else {
                Err(HostCallError::CapabilityDenied)
            }
        }
    }

    let wat = r#"
    (module
      (import "tinycloud_compute_v1" "host_call" (func $hc (param i32 i32 i32) (result i32)))
      (import "tinycloud_compute_v1" "host_read_response" (func $hr (param i32 i32) (result i32)))
      (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
      (memory (export "memory") 1)
      (data (i32.const 64) "{\"op\":\"allow\"}")
      (data (i32.const 96) "{\"op\":\"deny\"}")
      (func (export "_start")
        ;; denied call returns 3 (CapabilityDenied)
        (if (i32.ne (call $hc (i32.const 96) (i32.const 13) (i32.const 128)) (i32.const 3))
          (then (unreachable)))
        ;; allowed call returns 0
        (if (i32.ne (call $hc (i32.const 64) (i32.const 14) (i32.const 128)) (i32.const 0))
          (then (unreachable)))
        (if (i32.ne (call $hr (i32.const 256) (i32.load (i32.const 128))) (i32.const 0))
          (then (unreachable)))
        (i32.store (i32.const 0) (i32.const 256))
        (i32.store (i32.const 4) (i32.load (i32.const 128)))
        (drop (call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 16)))
      ))
    "#;
    let sup = supervisor(NetworkIsolation::BestEffort);
    let wasm = wat::parse_str(wat).unwrap();
    let compiled = sup
        .precompile(ExecutionTier::Cranelift, &wasm, CompileLimits::default())
        .unwrap();
    let artifact = compiled.artifact.unwrap();
    let mut proxy = MockProxy { calls: 0 };
    let call = sup
        .run_with_host(
            &request(&artifact, ComputeLimits::FREE),
            &artifact,
            b"",
            &mut proxy,
        )
        .unwrap();
    assert!(matches!(
        call.response.outcome,
        WorkerOutcome::Completed { .. }
    ));
    assert_eq!(proxy.calls, 2);
    assert_eq!(call.output, br#"{"present":true}"#);
}

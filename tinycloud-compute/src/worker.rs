//! The `compute-worker` subprocess.
//!
//! The node compiles a function once with [`ComputeRuntime::precompile`] and
//! runs every call in a fresh worker process. The worker enters empty user
//! and network namespaces (Linux), sets `no_new_privs` and rlimits, then reads
//! one request from stdin, runs it and writes one response to stdout. The
//! parent ([`WorkerSupervisor`]) starts it with an empty environment and a
//! closed stderr, and kills it when the call's wall-clock ceiling plus a grace
//! period passes.
//!
//! Wire format, both directions: a sequence of frames, each a little-endian
//! `u32` length followed by that many bytes.
//!
//! - Request: JSON [`WorkerRequest`], precompiled artifact, input.
//! - Response: JSON [`WorkerResponse`], output (empty unless completed).

use std::ffi::OsString;
use std::io::{self, Read, Write};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Mutex};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::limits::ComputeLimits;
use crate::runtime::{ComputeRuntime, ExecutionError, ExecutionTier, PrecompiledArtifact};

/// Largest JSON header frame.
pub const MAX_HEADER_BYTES: u32 = 64 * 1024;
/// Largest precompiled artifact frame.
pub const MAX_PRECOMPILED_BYTES: u64 = 256 * crate::limits::MIB;
/// Default time the supervisor allows beyond the call's own ceiling for
/// process start-up and artifact loading.
pub const DEFAULT_GRACE: Duration = Duration::from_millis(500);

/// Network namespace policy for workers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum NetworkIsolation {
    /// The worker refuses to run unless it entered an empty network
    /// namespace.
    Required,
    /// The worker enters an empty network namespace when the host allows it
    /// and runs either way. The function has no network imports in both
    /// cases.
    BestEffort,
}

impl NetworkIsolation {
    /// The value as written in configuration and on the worker command line.
    pub fn as_str(self) -> &'static str {
        match self {
            NetworkIsolation::Required => "required",
            NetworkIsolation::BestEffort => "best-effort",
        }
    }
}

impl FromStr for NetworkIsolation {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "required" => Ok(NetworkIsolation::Required),
            "best-effort" => Ok(NetworkIsolation::BestEffort),
            other => Err(format!("unknown network isolation {other:?}")),
        }
    }
}

/// What isolation the worker applied.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IsolationReport {
    pub network_namespace: bool,
    pub no_new_privs: bool,
    pub rlimits: bool,
}

/// One call.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WorkerRequest {
    pub tier: ExecutionTier,
    /// Blake3 of the precompiled artifact frame.
    pub artifact_blake3_hex: String,
    pub limits: ComputeLimits,
    /// The time every guest clock reads.
    pub invocation_unix_secs: u64,
}

impl WorkerRequest {
    /// A request for `artifact`, with its tier and digest filled in.
    pub fn new(
        artifact: &PrecompiledArtifact,
        limits: ComputeLimits,
        invocation_unix_secs: u64,
    ) -> Self {
        WorkerRequest {
            tier: artifact.tier(),
            artifact_blake3_hex: hex::encode(artifact.blake3()),
            limits,
            invocation_unix_secs,
        }
    }
}

/// How the call ended.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "kebab-case")]
pub enum WorkerOutcome {
    #[serde(rename_all = "camelCase")]
    Completed {
        fuel_consumed: u64,
        load_micros: u64,
        instantiate_micros: u64,
        run_micros: u64,
    },
    Failed {
        error: ExecutionError,
    },
    /// The worker could not set up (isolation, protocol).
    Setup {
        message: String,
    },
}

/// The worker's answer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkerResponse {
    pub isolation: IsolationReport,
    pub outcome: WorkerOutcome,
}

/// Worker or supervisor failure.
#[derive(Debug, thiserror::Error)]
pub enum WorkerError {
    #[error("isolation: {0}")]
    Isolation(String),
    #[error("protocol: {0}")]
    Protocol(String),
    #[error("io: {0}")]
    Io(#[from] io::Error),
    #[error("worker passed the {0:?} wall-clock limit and was stopped")]
    Timeout(Duration),
    #[error("worker ended without a response ({0})")]
    NoResponse(String),
}

fn write_frame(w: &mut impl Write, bytes: &[u8]) -> io::Result<()> {
    let len = u32::try_from(bytes.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "frame above 4 GiB"))?;
    w.write_all(&len.to_le_bytes())?;
    w.write_all(bytes)
}

fn read_frame(r: &mut impl Read, max: u64) -> Result<Vec<u8>, WorkerError> {
    let mut len = [0u8; 4];
    r.read_exact(&mut len)?;
    let len = u64::from(u32::from_le_bytes(len));
    if len > max {
        return Err(WorkerError::Protocol(format!(
            "frame of {len} bytes above {max}"
        )));
    }
    let mut buf = vec![0u8; len as usize];
    r.read_exact(&mut buf)?;
    Ok(buf)
}

fn parse_hex32(s: &str) -> Option<[u8; 32]> {
    let bytes = hex::decode(s).ok()?;
    bytes.try_into().ok()
}

/// Worker command-line arguments after the command name:
/// `[--network-isolation required|best-effort]`. Absent means `required`.
pub fn parse_worker_args<I, S>(args: I) -> Result<NetworkIsolation, String>
where
    I: IntoIterator<Item = S>,
    S: Into<OsString>,
{
    let mut policy = NetworkIsolation::Required;
    let mut args = args.into_iter().map(Into::into);
    while let Some(arg) = args.next() {
        if arg != "--network-isolation" {
            return Err(format!("unknown argument {arg:?}"));
        }
        let value = args
            .next()
            .ok_or_else(|| "--network-isolation needs a value".to_owned())?;
        policy = value
            .to_str()
            .ok_or_else(|| "--network-isolation value is not UTF-8".to_owned())?
            .parse()?;
    }
    Ok(policy)
}

/// Process entry point for `compute-worker`: parses the arguments after the
/// command name, then calls [`serve_stdio`]. Returns the exit code: 0 after a
/// response was written, 1 when writing it failed, 2 for bad arguments.
///
/// # Safety
///
/// As for [`serve_stdio`].
#[allow(unsafe_code)]
pub unsafe fn worker_main<I, S>(args: I) -> i32
where
    I: IntoIterator<Item = S>,
    S: Into<OsString>,
{
    match parse_worker_args(args) {
        Err(_) => 2,
        // SAFETY: the caller upholds the requirement of `serve_stdio`.
        Ok(policy) => match unsafe { serve_stdio(policy) } {
            Ok(()) => 0,
            Err(_) => 1,
        },
    }
}

/// The worker entry point: applies isolation, then serves one request from
/// stdin to stdout. Call it before the process starts any other thread.
///
/// # Safety
///
/// The request on stdin carries compiled code that this process loads. Stdin
/// must be the pipe of a [`WorkerSupervisor`], or carry an artifact that
/// meets the requirement of [`PrecompiledArtifact::from_trusted_bytes`].
#[allow(unsafe_code)]
pub unsafe fn serve_stdio(policy: NetworkIsolation) -> Result<(), WorkerError> {
    #[cfg(unix)]
    let isolation = crate::isolation::apply(policy);
    #[cfg(not(unix))]
    let isolation: Result<IsolationReport, WorkerError> = match policy {
        NetworkIsolation::Required => Err(WorkerError::Isolation(
            "network namespace isolation needs Linux".into(),
        )),
        NetworkIsolation::BestEffort => Ok(IsolationReport::default()),
    };
    let stdout = io::stdout();
    let mut out = stdout.lock();
    let (report, outcome, output) = match isolation {
        Err(e) => (
            IsolationReport::default(),
            WorkerOutcome::Setup {
                message: e.to_string(),
            },
            Vec::new(),
        ),
        Ok(report) => {
            let stdin = io::stdin();
            let mut input = stdin.lock();
            // SAFETY: the caller upholds the requirement on stdin.
            let served = unsafe { serve_one(&mut input) };
            let (outcome, output) = match served {
                Ok(pair) => pair,
                Err(e) => (
                    WorkerOutcome::Setup {
                        message: e.to_string(),
                    },
                    Vec::new(),
                ),
            };
            (report, outcome, output)
        }
    };
    let header = serde_json::to_vec(&WorkerResponse {
        isolation: report,
        outcome,
    })
    .map_err(|e| WorkerError::Protocol(e.to_string()))?;
    write_frame(&mut out, &header)?;
    write_frame(&mut out, &output)?;
    out.flush()?;
    Ok(())
}

/// Serves one request.
///
/// # Safety
///
/// The artifact frame in `r` must meet the requirement of
/// [`PrecompiledArtifact::from_trusted_bytes`].
#[allow(unsafe_code)]
unsafe fn serve_one(r: &mut impl Read) -> Result<(WorkerOutcome, Vec<u8>), WorkerError> {
    let header = read_frame(r, u64::from(MAX_HEADER_BYTES))?;
    let request: WorkerRequest =
        serde_json::from_slice(&header).map_err(|e| WorkerError::Protocol(e.to_string()))?;
    request
        .limits
        .validate()
        .map_err(|e| WorkerError::Protocol(format!("limits: {e}")))?;
    let digest = parse_hex32(&request.artifact_blake3_hex)
        .ok_or_else(|| WorkerError::Protocol("artifact digest must be 32 hex bytes".into()))?;
    let artifact = read_frame(r, MAX_PRECOMPILED_BYTES)?;
    let input = read_frame(r, request.limits.max_input_bytes)?;

    let runtime = ComputeRuntime::new().map_err(|e| WorkerError::Protocol(e.to_string()))?;
    let started = Instant::now();
    // SAFETY: the caller upholds the requirement on the artifact frame.
    let artifact =
        unsafe { PrecompiledArtifact::from_trusted_bytes(request.tier, artifact, &digest) };
    let function = match artifact.and_then(|artifact| runtime.load_precompiled(&artifact)) {
        Ok(f) => f,
        Err(error) => return Ok((WorkerOutcome::Failed { error }, Vec::new())),
    };
    let load_micros = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
    Ok(
        match runtime.execute(
            &function,
            &input,
            &request.limits,
            request.invocation_unix_secs,
        ) {
            Ok(report) => (
                WorkerOutcome::Completed {
                    fuel_consumed: report.fuel_consumed,
                    load_micros,
                    instantiate_micros: report.instantiate_micros,
                    run_micros: report.run_micros,
                },
                report.output,
            ),
            Err(error) => (WorkerOutcome::Failed { error }, Vec::new()),
        },
    )
}

/// A finished worker call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkerCall {
    pub response: WorkerResponse,
    /// Raw stdout of the function; clamp it before use.
    pub output: Vec<u8>,
    /// Spawn to exit, measured by the parent.
    pub wall_micros: u64,
}

/// Starts worker processes and enforces their wall-clock limit.
#[derive(Clone, Debug)]
pub struct WorkerSupervisor {
    program: PathBuf,
    args: Vec<OsString>,
    grace: Duration,
}

impl WorkerSupervisor {
    /// Runs `program args…` per call (for the node: its own executable with
    /// `compute-worker --network-isolation <policy>`).
    pub fn new(
        program: impl Into<PathBuf>,
        args: impl IntoIterator<Item = impl Into<OsString>>,
    ) -> Self {
        WorkerSupervisor {
            program: program.into(),
            args: args.into_iter().map(Into::into).collect(),
            grace: DEFAULT_GRACE,
        }
    }

    /// Sets the time allowed beyond the call's own ceiling.
    pub fn with_grace(mut self, grace: Duration) -> Self {
        self.grace = grace;
        self
    }

    /// Runs one call in a new worker. A worker that writes more than the
    /// response frames can hold is stopped, and the call is a
    /// [`WorkerError::Protocol`] whatever it wrote first.
    pub fn run(
        &self,
        request: &WorkerRequest,
        artifact: &PrecompiledArtifact,
        input: &[u8],
    ) -> Result<WorkerCall, WorkerError> {
        let header =
            serde_json::to_vec(request).map_err(|e| WorkerError::Protocol(e.to_string()))?;
        let limit =
            Duration::from_millis(request.limits.max_duration_ms).saturating_add(self.grace);
        // Two frames, each with a 4-byte length.
        let cap = u64::from(MAX_HEADER_BYTES)
            .saturating_add(request.limits.max_output_bytes)
            .saturating_add(8);

        let started = Instant::now();
        let mut child = Command::new(&self.program)
            .args(&self.args)
            .env_clear()
            .current_dir("/")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?;
        let mut stdin = child
            .stdin
            .take()
            .ok_or_else(|| WorkerError::Protocol("no stdin".into()))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| WorkerError::Protocol("no stdout".into()))?;
        let child = Mutex::new(child);
        let timed_out = AtomicBool::new(false);
        let (done_tx, done_rx) = mpsc::channel::<()>();

        let read = std::thread::scope(|s| {
            s.spawn(move || {
                // A worker that exits early closes the pipe; its response
                // explains why, so write errors here are not reported.
                let _ = write_frame(&mut stdin, &header)
                    .and_then(|_| write_frame(&mut stdin, artifact.as_bytes()))
                    .and_then(|_| write_frame(&mut stdin, input));
            });
            let (child, timed_out) = (&child, &timed_out);
            s.spawn(move || {
                if let Err(mpsc::RecvTimeoutError::Timeout) = done_rx.recv_timeout(limit) {
                    timed_out.store(true, Ordering::SeqCst);
                    if let Ok(mut c) = child.lock() {
                        let _ = c.kill();
                    }
                }
            });
            let mut buf = Vec::new();
            let result = stdout.take(cap.saturating_add(1)).read_to_end(&mut buf);
            if buf.len() as u64 > cap {
                if let Ok(mut c) = child.lock() {
                    let _ = c.kill();
                }
            }
            let _ = done_tx.send(());
            result.map(|_| buf)
        });
        let status = child
            .into_inner()
            .map_err(|_| WorkerError::Protocol("supervisor lock poisoned".into()))
            .and_then(|mut c: Child| c.wait().map_err(WorkerError::from))?;
        let wall_micros = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
        if matches!(&read, Ok(buf) if buf.len() as u64 > cap) {
            return Err(WorkerError::Protocol(format!(
                "worker wrote more than {cap} bytes"
            )));
        }
        if timed_out.load(Ordering::SeqCst) {
            return Err(WorkerError::Timeout(limit));
        }
        let buf = read?;
        let mut cursor = io::Cursor::new(buf.as_slice());
        let header = read_frame(&mut cursor, u64::from(MAX_HEADER_BYTES))
            .map_err(|_| WorkerError::NoResponse(status.to_string()))?;
        let response: WorkerResponse =
            serde_json::from_slice(&header).map_err(|e| WorkerError::Protocol(e.to_string()))?;
        let output = read_frame(&mut cursor, request.limits.max_output_bytes)?;
        Ok(WorkerCall {
            response,
            output,
            wall_micros,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames_round_trip_and_respect_caps() {
        let mut buf = Vec::new();
        write_frame(&mut buf, b"hello").unwrap();
        write_frame(&mut buf, b"").unwrap();
        let mut r = io::Cursor::new(buf.as_slice());
        assert_eq!(read_frame(&mut r, 5).unwrap(), b"hello");
        assert_eq!(read_frame(&mut r, 5).unwrap(), b"");
        let mut big = Vec::new();
        write_frame(&mut big, &[0u8; 10]).unwrap();
        assert!(matches!(
            read_frame(&mut io::Cursor::new(big.as_slice()), 9),
            Err(WorkerError::Protocol(_))
        ));
    }

    #[test]
    #[allow(unsafe_code)]
    fn limits_a_call_cannot_run_under_are_refused_before_the_artifact_is_read() {
        let refused = |limits: ComputeLimits| {
            let header = serde_json::to_vec(&WorkerRequest {
                tier: ExecutionTier::Cranelift,
                artifact_blake3_hex: "00".repeat(32),
                limits,
                invocation_unix_secs: 0,
            })
            .unwrap();
            let mut buf = Vec::new();
            // No artifact or input frame follows.
            write_frame(&mut buf, &header).unwrap();
            // SAFETY: the request carries no artifact.
            match unsafe { serve_one(&mut io::Cursor::new(buf.as_slice())) } {
                Err(WorkerError::Protocol(message)) => message,
                other => panic!("{other:?}"),
            }
        };
        for (limits, expected) in [
            (
                ComputeLimits {
                    max_memory_bytes: 65_535,
                    ..ComputeLimits::FREE
                },
                "one WebAssembly page",
            ),
            (
                ComputeLimits {
                    max_duration_ms: 0,
                    ..ComputeLimits::FREE
                },
                "maxDurationMs",
            ),
            (
                ComputeLimits {
                    max_memory_bytes: u64::MAX,
                    ..ComputeLimits::FREE
                },
                "maxMemoryBytes",
            ),
        ] {
            let message = refused(limits);
            assert!(
                message.starts_with("limits: ") && message.contains(expected),
                "{message}"
            );
        }
    }

    #[test]
    fn policy_parsing() {
        assert_eq!(
            "required".parse::<NetworkIsolation>(),
            Ok(NetworkIsolation::Required)
        );
        assert_eq!(
            "best-effort".parse::<NetworkIsolation>(),
            Ok(NetworkIsolation::BestEffort)
        );
        assert!("off".parse::<NetworkIsolation>().is_err());
        assert_eq!(
            serde_json::to_value(NetworkIsolation::BestEffort).unwrap(),
            "best-effort"
        );
        for p in [NetworkIsolation::Required, NetworkIsolation::BestEffort] {
            assert_eq!(p.as_str().parse::<NetworkIsolation>(), Ok(p));
        }
    }

    #[test]
    #[allow(unsafe_code)]
    fn worker_arguments() {
        let none: [&str; 0] = [];
        assert_eq!(parse_worker_args(none), Ok(NetworkIsolation::Required));
        assert_eq!(
            parse_worker_args(["--network-isolation", "best-effort"]),
            Ok(NetworkIsolation::BestEffort)
        );
        assert!(parse_worker_args(["--network-isolation"]).is_err());
        assert!(parse_worker_args(["--network-isolation", "off"]).is_err());
        assert!(parse_worker_args(["--other"]).is_err());
        // SAFETY: bad arguments end the call before stdin is read.
        assert_eq!(unsafe { worker_main(["--bad"]) }, 2);
    }
}

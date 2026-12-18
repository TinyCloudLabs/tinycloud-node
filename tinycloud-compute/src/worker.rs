//! The `compute-worker` subprocess.
//!
//! The node compiles untrusted WebAssembly modules in a bounded compile worker
//! (`--mode compile`) and runs every call in a fresh execution worker
//! (`--mode execute`). On Linux the worker enters empty user and network
//! namespaces, sets `no_new_privs` and resource limits, and applies a deny-all
//! filesystem ruleset (Landlock or seccomp-bpf syscall allowlist). The parent
//! ([`WorkerSupervisor`]) starts it with an empty environment and a closed
//! stderr, and stops it when the wall-clock ceiling plus a grace period passes.
//!
//! Wire format, both directions: a sequence of frames, each a little-endian
//! `u32` length followed by that many bytes.
//!
//! - Execute request: JSON [`WorkerRequest`], precompiled artifact, input.
//! - Execute host call (worker -> parent -> worker): header `{"hostCallBytes": n}`,
//!   request bytes, reply header `{"ok": bool, ...}`, reply bytes.
//! - Execute response: JSON [`WorkerResponse`], output (empty unless completed).
//! - Compile request: JSON [`CompileRequest`], WebAssembly bytes.
//! - Compile response: JSON [`CompileResponse`], precompiled artifact (empty unless compiled).

use std::ffi::OsString;
use std::io::{self, Read, Write};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::limits::{ComputeLimits, MIB};
use crate::runtime::{
    ComputeRuntime, ExecutionError, ExecutionTier, HostCallError, HostCallHandler,
    PrecompiledArtifact,
};

/// Largest JSON header frame.
pub const MAX_HEADER_BYTES: u32 = 64 * 1024;
/// Largest precompiled artifact frame.
pub const MAX_PRECOMPILED_BYTES: u64 = 256 * MIB;
/// Largest WebAssembly module accepted by [`WorkerSupervisor::precompile`].
pub const MAX_COMPILE_WASM_BYTES: u64 = 32 * MIB;
/// Default wall-clock ceiling for compiling a module.
pub const DEFAULT_COMPILE_TIMEOUT_MS: u64 = 15_000;
/// Default address-space cap for a compile worker (1 GiB).
pub const DEFAULT_COMPILE_MEMORY_BYTES: u64 = 1024 * MIB;
/// Smallest address-space cap accepted for a compile worker (64 MiB).
pub const MIN_COMPILE_MEMORY_BYTES: u64 = 64 * MIB;
/// Default time the supervisor allows beyond the call's own ceiling for
/// process start-up and artifact loading.
pub const DEFAULT_GRACE: Duration = Duration::from_millis(500);

/// Subprocess execution mode.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum WorkerMode {
    /// Load a precompiled artifact and run one invocation.
    #[default]
    Execute,
    /// Validate and precompile untrusted WebAssembly bytes under resource caps.
    Compile,
}

impl FromStr for WorkerMode {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "execute" => Ok(WorkerMode::Execute),
            "compile" => Ok(WorkerMode::Compile),
            other => Err(format!("unknown worker mode {other:?}")),
        }
    }
}

/// Parsed worker CLI options.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WorkerArgs {
    pub mode: WorkerMode,
    pub policy: NetworkIsolation,
}

/// Network namespace policy for workers.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum NetworkIsolation {
    /// The worker refuses to run unless it entered an empty network
    /// namespace. On Linux, filesystem and syscall lockdown is always
    /// enforced regardless of this policy.
    #[default]
    Required,
    /// The worker enters an empty network namespace when the host allows it
    /// and runs if namespace entry is unavailable. On Linux, filesystem and
    /// syscall lockdown is still enforced fail-closed.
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
    #[serde(default)]
    pub filesystem_isolated: bool,
    /// The kernel accepted the deny-all Landlock ruleset.
    #[serde(default)]
    pub landlock: bool,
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

/// Resource bounds for compiling one WebAssembly module.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CompileLimits {
    pub max_wasm_bytes: u64,
    pub max_duration_ms: u64,
    pub max_memory_bytes: u64,
}

impl Default for CompileLimits {
    fn default() -> Self {
        CompileLimits {
            max_wasm_bytes: MAX_COMPILE_WASM_BYTES,
            max_duration_ms: DEFAULT_COMPILE_TIMEOUT_MS,
            max_memory_bytes: DEFAULT_COMPILE_MEMORY_BYTES,
        }
    }
}

impl CompileLimits {
    /// Checks that the compile bounds are nonzero and within worker limits.
    pub fn validate(&self) -> Result<(), WorkerError> {
        if self.max_wasm_bytes == 0 || self.max_wasm_bytes > MAX_COMPILE_WASM_BYTES {
            return Err(WorkerError::Protocol(format!(
                "compile limits: maxWasmBytes must be 1..={MAX_COMPILE_WASM_BYTES}"
            )));
        }
        if self.max_duration_ms == 0 {
            return Err(WorkerError::Protocol(
                "compile limits: maxDurationMs must be greater than zero".into(),
            ));
        }
        if self.max_memory_bytes < MIN_COMPILE_MEMORY_BYTES {
            return Err(WorkerError::Protocol(format!(
                "compile limits: maxMemoryBytes must be at least {MIN_COMPILE_MEMORY_BYTES}"
            )));
        }
        Ok(())
    }
}

/// Request sent to `compute-worker --mode compile`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CompileRequest {
    pub tier: ExecutionTier,
    pub limits: CompileLimits,
}

/// Outcome of a bounded compile worker call.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "kebab-case")]
pub enum CompileOutcome {
    #[serde(rename_all = "camelCase")]
    Compiled {
        artifact_blake3_hex: String,
        compile_micros: u64,
    },
    Failed {
        error: ExecutionError,
    },
    Setup {
        message: String,
    },
}

/// Header frame returned by `compute-worker --mode compile`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CompileResponse {
    pub isolation: IsolationReport,
    pub outcome: CompileOutcome,
}

/// Result of [`WorkerSupervisor::precompile`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompileCall {
    pub response: CompileResponse,
    pub artifact: Option<PrecompiledArtifact>,
    pub wall_micros: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct HostCallHeader {
    host_call_bytes: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct HostCallReplyHeader {
    ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    error: Option<HostCallError>,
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

struct BoundedReader<R> {
    inner: R,
    remaining: u64,
    exceeded: bool,
}

impl<R: Read> BoundedReader<R> {
    fn new(inner: R, cap: u64) -> Self {
        BoundedReader {
            inner,
            remaining: cap.saturating_add(1),
            exceeded: false,
        }
    }

    fn drain_check(&mut self) -> io::Result<bool> {
        let mut sink = [0u8; 4096];
        while !self.exceeded {
            let n = self.read(&mut sink)?;
            if n == 0 {
                break;
            }
        }
        Ok(self.exceeded)
    }
}

impl<R: Read> Read for BoundedReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.remaining == 0 {
            self.exceeded = true;
            return Ok(0);
        }
        let max = usize::try_from(self.remaining).unwrap_or(usize::MAX);
        let limit = buf.len().min(max);
        let n = self.inner.read(&mut buf[..limit])?;
        self.remaining -= n as u64;
        if self.remaining == 0 && n > 0 {
            // Check whether at least one byte beyond cap follows if we read
            // right up to the extra sentinel byte.
            self.exceeded = true;
        }
        Ok(n)
    }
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

/// Worker command-line arguments after the command name:
/// `[--network-isolation required|best-effort] [--mode execute|compile]`.
pub fn parse_worker_cli_args<I, S>(args: I) -> Result<WorkerArgs, String>
where
    I: IntoIterator<Item = S>,
    S: Into<OsString>,
{
    let mut parsed = WorkerArgs::default();
    let mut args = args.into_iter().map(Into::into);
    while let Some(arg) = args.next() {
        if arg == "--network-isolation" {
            let value = args
                .next()
                .ok_or_else(|| "--network-isolation needs a value".to_owned())?;
            parsed.policy = value
                .to_str()
                .ok_or_else(|| "--network-isolation value is not UTF-8".to_owned())?
                .parse()?;
        } else if arg == "--mode" {
            let value = args
                .next()
                .ok_or_else(|| "--mode needs a value".to_owned())?;
            parsed.mode = value
                .to_str()
                .ok_or_else(|| "--mode value is not UTF-8".to_owned())?
                .parse()?;
        } else {
            return Err(format!("unknown argument {arg:?}"));
        }
    }
    Ok(parsed)
}

/// Process entry point for `compute-worker`: parses the arguments after the
/// command name, then calls [`serve_stdio`] or [`serve_compile_stdio`]. Returns
/// the exit code: 0 after a response was written, 1 when writing it failed,
/// 2 for bad arguments.
///
/// # Safety
///
/// As for [`serve_stdio`]: the caller must invoke this before any other thread
/// starts, and in execute mode stdin must come from a [`WorkerSupervisor`] or
/// carry an artifact meeting [`PrecompiledArtifact::from_trusted_bytes`].
#[allow(unsafe_code)]
pub unsafe fn worker_main<I, S>(args: I) -> i32
where
    I: IntoIterator<Item = S>,
    S: Into<OsString>,
{
    match parse_worker_cli_args(args) {
        Err(_) => 2,
        Ok(WorkerArgs {
            mode: WorkerMode::Execute,
            policy,
        }) => {
            // SAFETY: the caller upholds the requirements of `serve_stdio`.
            match unsafe { serve_stdio(policy) } {
                Ok(()) => 0,
                Err(_) => 1,
            }
        }
        Ok(WorkerArgs {
            mode: WorkerMode::Compile,
            policy,
        }) => {
            // SAFETY: the caller invokes this before starting any other thread.
            match unsafe { serve_compile_stdio(policy) } {
                Ok(()) => 0,
                Err(_) => 1,
            }
        }
    }
}

/// The execution worker entry point: applies isolation, then serves one
/// request from stdin to stdout.
///
/// # Safety
///
/// 1. The caller must invoke `serve_stdio` while this process is single-threaded
///    (before spawning any other thread), because Linux namespace setup calls
///    `unshare(CLONE_NEWUSER | CLONE_NEWNET)`.
/// 2. The request on stdin carries compiled code that this process loads.
///    Stdin must be the pipe of a [`WorkerSupervisor`], or carry an artifact
///    that meets the requirement of [`PrecompiledArtifact::from_trusted_bytes`].
#[allow(unsafe_code)]
pub unsafe fn serve_stdio(policy: NetworkIsolation) -> Result<(), WorkerError> {
    let isolation = apply_initial_isolation(policy);
    let reader = Arc::new(Mutex::new(io::stdin()));
    let writer = Arc::new(Mutex::new(io::stdout()));
    let (report, outcome, output) = match isolation {
        Err(e) => (
            IsolationReport::default(),
            WorkerOutcome::Setup {
                message: e.to_string(),
            },
            Vec::new(),
        ),
        Ok(mut report) => {
            // SAFETY: the caller upholds the requirement on stdin.
            let served = unsafe { serve_one(reader, writer.clone(), Some(policy), &mut report) };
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
    let mut out = writer
        .lock()
        .map_err(|_| WorkerError::Protocol("stdout lock poisoned".into()))?;
    write_frame(&mut *out, &header)?;
    write_frame(&mut *out, &output)?;
    out.flush()?;
    Ok(())
}

/// The compile worker entry point: applies process and filesystem isolation,
/// validates and compiles one WebAssembly module from stdin, and writes the
/// serialized artifact to stdout.
///
/// # Safety
///
/// The caller must invoke `serve_compile_stdio` while this process is
/// single-threaded (before spawning any other thread), because Linux namespace
/// setup calls `unshare(CLONE_NEWUSER | CLONE_NEWNET)`.
#[allow(unsafe_code)]
pub unsafe fn serve_compile_stdio(policy: NetworkIsolation) -> Result<(), WorkerError> {
    let isolation = apply_initial_isolation(policy);
    let mut stdin = io::stdin().lock();
    let mut stdout = io::stdout().lock();
    let (report, outcome, artifact_bytes) = match isolation {
        Err(e) => (
            IsolationReport::default(),
            CompileOutcome::Setup {
                message: e.to_string(),
            },
            Vec::new(),
        ),
        Ok(mut report) => match serve_compile_one(&mut stdin, policy, &mut report) {
            Ok((outcome, bytes)) => (report, outcome, bytes),
            Err(e) => (
                report,
                CompileOutcome::Setup {
                    message: e.to_string(),
                },
                Vec::new(),
            ),
        },
    };
    let header = serde_json::to_vec(&CompileResponse {
        isolation: report,
        outcome,
    })
    .map_err(|e| WorkerError::Protocol(e.to_string()))?;
    write_frame(&mut stdout, &header)?;
    write_frame(&mut stdout, &artifact_bytes)?;
    stdout.flush()?;
    Ok(())
}

fn apply_initial_isolation(policy: NetworkIsolation) -> Result<IsolationReport, WorkerError> {
    #[cfg(unix)]
    {
        crate::isolation::apply(policy)
    }
    #[cfg(not(unix))]
    {
        match policy {
            NetworkIsolation::Required => Err(WorkerError::Isolation(
                "network namespace isolation needs Linux".into(),
            )),
            NetworkIsolation::BestEffort => Ok(IsolationReport::default()),
        }
    }
}

fn serve_compile_one(
    r: &mut impl Read,
    policy: NetworkIsolation,
    report: &mut IsolationReport,
) -> Result<(CompileOutcome, Vec<u8>), WorkerError> {
    let header = read_frame(r, u64::from(MAX_HEADER_BYTES))?;
    let request: CompileRequest =
        serde_json::from_slice(&header).map_err(|e| WorkerError::Protocol(e.to_string()))?;
    request.limits.validate()?;
    #[cfg(unix)]
    crate::isolation::apply_compile_rlimits(
        request.limits.max_memory_bytes,
        request.limits.max_duration_ms,
    )?;
    #[cfg(unix)]
    {
        crate::isolation::lock_filesystem(policy, false)?.record(report);
    }
    #[cfg(not(unix))]
    {
        if policy == NetworkIsolation::Required {
            return Err(WorkerError::Isolation(
                "filesystem isolation needs Linux".into(),
            ));
        }
    }
    let wasm = read_frame(r, request.limits.max_wasm_bytes)?;
    let started = Instant::now();
    match ComputeRuntime::precompile_isolated(request.tier, &wasm) {
        Ok(artifact) => {
            let compile_micros = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
            let blake3_hex = hex::encode(artifact.blake3());
            Ok((
                CompileOutcome::Compiled {
                    artifact_blake3_hex: blake3_hex,
                    compile_micros,
                },
                artifact.as_bytes().to_vec(),
            ))
        }
        Err(error) => Ok((CompileOutcome::Failed { error }, Vec::new())),
    }
}

struct PipeHostClient<R, W> {
    reader: Arc<Mutex<R>>,
    writer: Arc<Mutex<W>>,
    max_response_bytes: u64,
}

impl<R: Read + Send, W: Write + Send> HostCallHandler for PipeHostClient<R, W> {
    fn call(&mut self, request: &[u8]) -> Result<Vec<u8>, HostCallError> {
        let Ok(len) = u32::try_from(request.len()) else {
            return Err(HostCallError::InvalidArgument);
        };
        let Ok(hdr) = serde_json::to_vec(&HostCallHeader {
            host_call_bytes: len,
        }) else {
            return Err(HostCallError::InternalError);
        };
        {
            let Ok(mut out) = self.writer.lock() else {
                return Err(HostCallError::InternalError);
            };
            if write_frame(&mut *out, &hdr).is_err()
                || write_frame(&mut *out, request).is_err()
                || out.flush().is_err()
            {
                return Err(HostCallError::InternalError);
            }
        }
        let mut inp = match self.reader.lock() {
            Ok(g) => g,
            Err(_) => return Err(HostCallError::InternalError),
        };
        let reply_hdr_bytes = read_frame(&mut *inp, u64::from(MAX_HEADER_BYTES))
            .map_err(|_| HostCallError::InternalError)?;
        let reply_hdr: HostCallReplyHeader =
            serde_json::from_slice(&reply_hdr_bytes).map_err(|_| HostCallError::InternalError)?;
        let payload = read_frame(&mut *inp, self.max_response_bytes)
            .map_err(|_| HostCallError::BudgetExceeded)?;
        if reply_hdr.ok {
            Ok(payload)
        } else {
            Err(reply_hdr.error.unwrap_or(HostCallError::InternalError))
        }
    }
}

/// Serves one execution request.
///
/// # Safety
///
/// The artifact frame in `reader` must meet the requirement of
/// [`PrecompiledArtifact::from_trusted_bytes`].
#[allow(unsafe_code)]
unsafe fn serve_one<R: Read + Send + 'static, W: Write + Send + 'static>(
    reader: Arc<Mutex<R>>,
    writer: Arc<Mutex<W>>,
    policy: Option<NetworkIsolation>,
    report: &mut IsolationReport,
) -> Result<(WorkerOutcome, Vec<u8>), WorkerError> {
    let (request, digest, artifact, input) = {
        let mut r = reader
            .lock()
            .map_err(|_| WorkerError::Protocol("stdin lock poisoned".into()))?;
        let header = read_frame(&mut *r, u64::from(MAX_HEADER_BYTES))?;
        let request: WorkerRequest =
            serde_json::from_slice(&header).map_err(|e| WorkerError::Protocol(e.to_string()))?;
        request
            .limits
            .validate()
            .map_err(|e| WorkerError::Protocol(format!("limits: {e}")))?;
        let digest = parse_hex32(&request.artifact_blake3_hex)
            .ok_or_else(|| WorkerError::Protocol("artifact digest must be 32 hex bytes".into()))?;
        let artifact = read_frame(&mut *r, MAX_PRECOMPILED_BYTES)?;
        let input = read_frame(&mut *r, request.limits.max_input_bytes)?;
        (request, digest, artifact, input)
    };

    if let Some(p) = policy {
        #[cfg(unix)]
        {
            crate::isolation::lock_filesystem(p, true)?.record(report);
        }
        #[cfg(not(unix))]
        if p == NetworkIsolation::Required {
            return Err(WorkerError::Isolation(
                "filesystem isolation needs Linux".into(),
            ));
        }
    }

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
    let host_client = PipeHostClient {
        reader,
        writer,
        max_response_bytes: request.limits.max_host_response_bytes,
    };
    Ok(
        match runtime.execute_with_host(
            &function,
            &input,
            &request.limits,
            request.invocation_unix_secs,
            Box::new(host_client),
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

    /// Validates and compiles `wasm` for `tier` inside a bounded `compute-worker`
    /// subprocess.
    #[allow(unsafe_code)]
    pub fn precompile(
        &self,
        tier: ExecutionTier,
        wasm: &[u8],
        limits: CompileLimits,
    ) -> Result<CompileCall, WorkerError> {
        limits.validate()?;
        if wasm.len() as u64 > limits.max_wasm_bytes {
            return Err(WorkerError::Protocol(format!(
                "wasm module is {} bytes, above the {} limit",
                wasm.len(),
                limits.max_wasm_bytes
            )));
        }
        let header = serde_json::to_vec(&CompileRequest { tier, limits })
            .map_err(|e| WorkerError::Protocol(e.to_string()))?;
        let limit = Duration::from_millis(limits.max_duration_ms).saturating_add(self.grace);
        let cap = u64::from(MAX_HEADER_BYTES)
            .saturating_add(MAX_PRECOMPILED_BYTES)
            .saturating_add(8);

        let mut args = self.args.clone();
        args.push(OsString::from("--mode"));
        args.push(OsString::from("compile"));

        let started = Instant::now();
        let mut child = Command::new(&self.program)
            .args(&args)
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
                let _ =
                    write_frame(&mut stdin, &header).and_then(|_| write_frame(&mut stdin, wasm));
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
            let mut bounded = BoundedReader::new(stdout, cap);
            let mut buf = Vec::new();
            let result = bounded.read_to_end(&mut buf);
            if bounded.exceeded {
                if let Ok(mut c) = child.lock() {
                    let _ = c.kill();
                }
            }
            let _ = done_tx.send(());
            result.map(|_| (buf, bounded.exceeded))
        });
        let status = child
            .into_inner()
            .map_err(|_| WorkerError::Protocol("supervisor lock poisoned".into()))
            .and_then(|mut c: Child| c.wait().map_err(WorkerError::from))?;
        let wall_micros = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
        let (buf, exceeded) = read?;
        if exceeded {
            return Err(WorkerError::Protocol(format!(
                "worker wrote more than {cap} bytes"
            )));
        }
        if timed_out.load(Ordering::SeqCst) {
            return Err(WorkerError::Timeout(limit));
        }
        let mut cursor = io::Cursor::new(buf.as_slice());
        let header = read_frame(&mut cursor, u64::from(MAX_HEADER_BYTES))
            .map_err(|_| WorkerError::NoResponse(status.to_string()))?;
        let response: CompileResponse =
            serde_json::from_slice(&header).map_err(|e| WorkerError::Protocol(e.to_string()))?;
        let artifact_bytes = read_frame(&mut cursor, MAX_PRECOMPILED_BYTES)?;
        let artifact = match &response.outcome {
            CompileOutcome::Compiled {
                artifact_blake3_hex,
                ..
            } => {
                let digest = parse_hex32(artifact_blake3_hex).ok_or_else(|| {
                    WorkerError::Protocol("compile artifact digest must be 32 hex bytes".into())
                })?;
                // SAFETY: bytes were produced by this supervisor's own compile-worker
                // subprocess and verified against the reported Blake3 digest.
                let art = unsafe {
                    PrecompiledArtifact::from_trusted_bytes(tier, artifact_bytes, &digest)
                }
                .map_err(|e| WorkerError::Protocol(e.to_string()))?;
                Some(art)
            }
            CompileOutcome::Failed { .. } | CompileOutcome::Setup { .. } => None,
        };
        Ok(CompileCall {
            response,
            artifact,
            wall_micros,
        })
    }

    /// Runs one call in a new worker without host capability calls. A worker
    /// that writes more than the response frames can hold is stopped, and the
    /// call is a [`WorkerError::Protocol`] whatever it wrote first.
    pub fn run(
        &self,
        request: &WorkerRequest,
        artifact: &PrecompiledArtifact,
        input: &[u8],
    ) -> Result<WorkerCall, WorkerError> {
        self.run_inner(request, artifact, input, None)
    }

    /// Runs one call in a new worker, dispatching `tinycloud_compute_v1` host
    /// capability requests through `host`.
    pub fn run_with_host(
        &self,
        request: &WorkerRequest,
        artifact: &PrecompiledArtifact,
        input: &[u8],
        host: &mut dyn HostCallHandler,
    ) -> Result<WorkerCall, WorkerError> {
        self.run_inner(request, artifact, input, Some(host))
    }

    fn run_inner(
        &self,
        request: &WorkerRequest,
        artifact: &PrecompiledArtifact,
        input: &[u8],
        mut host: Option<&mut dyn HostCallHandler>,
    ) -> Result<WorkerCall, WorkerError> {
        let header =
            serde_json::to_vec(request).map_err(|e| WorkerError::Protocol(e.to_string()))?;
        let limit =
            Duration::from_millis(request.limits.max_duration_ms).saturating_add(self.grace);
        let base_cap = u64::from(MAX_HEADER_BYTES)
            .saturating_add(request.limits.max_output_bytes)
            .saturating_add(8);
        let host_cap = if host.is_some() {
            u64::from(request.limits.max_host_calls).saturating_mul(
                u64::from(MAX_HEADER_BYTES)
                    .saturating_add(request.limits.max_host_request_bytes)
                    .saturating_add(8),
            )
        } else {
            0
        };
        let cap = base_cap.saturating_add(host_cap);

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
        let (stdin_tx, stdin_rx) = mpsc::channel::<Vec<Vec<u8>>>();

        let read: Result<(WorkerResponse, Vec<u8>), WorkerError> = std::thread::scope(|s| {
            s.spawn(move || {
                // A worker that exits early closes the pipe; its response
                // explains why, so write errors here are not reported.
                if write_frame(&mut stdin, &header)
                    .and_then(|_| write_frame(&mut stdin, artifact.as_bytes()))
                    .and_then(|_| write_frame(&mut stdin, input))
                    .and_then(|_| stdin.flush())
                    .is_err()
                {
                    return;
                }
                while let Ok(frames) = stdin_rx.recv() {
                    let mut ok = true;
                    for frame in frames {
                        if write_frame(&mut stdin, &frame).is_err() {
                            ok = false;
                            break;
                        }
                    }
                    if !ok || stdin.flush().is_err() {
                        break;
                    }
                }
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

            let mut bounded = BoundedReader::new(stdout, cap);
            let mut host_calls_seen: u32 = 0;
            let outcome = loop {
                let frame = match read_frame(&mut bounded, u64::from(MAX_HEADER_BYTES)) {
                    Ok(frame) => frame,
                    Err(WorkerError::Io(_)) if bounded.exceeded => {
                        if let Ok(mut c) = child.lock() {
                            let _ = c.kill();
                        }
                        break Err(WorkerError::Protocol(format!(
                            "worker wrote more than {cap} bytes"
                        )));
                    }
                    Err(WorkerError::Protocol(msg)) => {
                        if bounded.drain_check().unwrap_or(false) {
                            if let Ok(mut c) = child.lock() {
                                let _ = c.kill();
                            }
                            break Err(WorkerError::Protocol(format!(
                                "worker wrote more than {cap} bytes"
                            )));
                        }
                        break Err(WorkerError::Protocol(msg));
                    }
                    Err(err) => break Err(err),
                };
                if bounded.exceeded {
                    if let Ok(mut c) = child.lock() {
                        let _ = c.kill();
                    }
                    break Err(WorkerError::Protocol(format!(
                        "worker wrote more than {cap} bytes"
                    )));
                }
                if let Ok(host_hdr) = serde_json::from_slice::<HostCallHeader>(&frame) {
                    if host.is_none() || host_calls_seen >= request.limits.max_host_calls {
                        if let Ok(mut c) = child.lock() {
                            let _ = c.kill();
                        }
                        break Err(WorkerError::Protocol("host call budget exceeded".into()));
                    }
                    if u64::from(host_hdr.host_call_bytes) > request.limits.max_host_request_bytes {
                        if let Ok(mut c) = child.lock() {
                            let _ = c.kill();
                        }
                        break Err(WorkerError::Protocol(
                            "host call payload above limit".into(),
                        ));
                    }
                    let req_payload =
                        match read_frame(&mut bounded, request.limits.max_host_request_bytes) {
                            Ok(bytes) => bytes,
                            Err(err) => {
                                if bounded.exceeded {
                                    if let Ok(mut c) = child.lock() {
                                        let _ = c.kill();
                                    }
                                    break Err(WorkerError::Protocol(format!(
                                        "worker wrote more than {cap} bytes"
                                    )));
                                }
                                break Err(err);
                            }
                        };
                    if req_payload.len() != host_hdr.host_call_bytes as usize {
                        if let Ok(mut c) = child.lock() {
                            let _ = c.kill();
                        }
                        break Err(WorkerError::Protocol("host call length mismatch".into()));
                    }
                    host_calls_seen += 1;
                    let Some(handler) = host.as_deref_mut() else {
                        if let Ok(mut c) = child.lock() {
                            let _ = c.kill();
                        }
                        break Err(WorkerError::Protocol("host call budget exceeded".into()));
                    };
                    let reply_frames = match handler.call(&req_payload) {
                        Ok(resp) if resp.len() as u64 <= request.limits.max_host_response_bytes => {
                            let hdr = serde_json::to_vec(&HostCallReplyHeader {
                                ok: true,
                                error: None,
                            })
                            .map_err(|e| WorkerError::Protocol(e.to_string()));
                            match hdr {
                                Ok(hdr) => vec![hdr, resp],
                                Err(err) => break Err(err),
                            }
                        }
                        Ok(_) => {
                            let hdr = serde_json::to_vec(&HostCallReplyHeader {
                                ok: false,
                                error: Some(HostCallError::BudgetExceeded),
                            })
                            .map_err(|e| WorkerError::Protocol(e.to_string()));
                            match hdr {
                                Ok(hdr) => vec![hdr, Vec::new()],
                                Err(err) => break Err(err),
                            }
                        }
                        Err(err) => {
                            let hdr = serde_json::to_vec(&HostCallReplyHeader {
                                ok: false,
                                error: Some(err),
                            })
                            .map_err(|e| WorkerError::Protocol(e.to_string()));
                            match hdr {
                                Ok(hdr) => vec![hdr, Vec::new()],
                                Err(err) => break Err(err),
                            }
                        }
                    };
                    if stdin_tx.send(reply_frames).is_err() {
                        break Err(WorkerError::Protocol("worker closed stdin".into()));
                    }
                    continue;
                }
                let response: WorkerResponse = match serde_json::from_slice(&frame) {
                    Ok(resp) => resp,
                    Err(e) => {
                        if bounded.drain_check().unwrap_or(false) {
                            if let Ok(mut c) = child.lock() {
                                let _ = c.kill();
                            }
                            break Err(WorkerError::Protocol(format!(
                                "worker wrote more than {cap} bytes"
                            )));
                        }
                        break Err(WorkerError::Protocol(e.to_string()));
                    }
                };
                let output = match read_frame(&mut bounded, request.limits.max_output_bytes) {
                    Ok(out) => out,
                    Err(err) => {
                        if bounded.exceeded {
                            if let Ok(mut c) = child.lock() {
                                let _ = c.kill();
                            }
                            break Err(WorkerError::Protocol(format!(
                                "worker wrote more than {cap} bytes"
                            )));
                        }
                        break Err(err);
                    }
                };
                if bounded.drain_check().unwrap_or(false) {
                    if let Ok(mut c) = child.lock() {
                        let _ = c.kill();
                    }
                    break Err(WorkerError::Protocol(format!(
                        "worker wrote more than {cap} bytes"
                    )));
                }
                break Ok((response, output));
            };
            drop(stdin_tx);
            let _ = done_tx.send(());
            outcome
        });

        let status = child
            .into_inner()
            .map_err(|_| WorkerError::Protocol("supervisor lock poisoned".into()))
            .and_then(|mut c: Child| c.wait().map_err(WorkerError::from))?;
        let wall_micros = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
        if timed_out.load(Ordering::SeqCst) {
            return Err(WorkerError::Timeout(limit));
        }
        let (response, output) = match read {
            Ok(pair) => pair,
            Err(WorkerError::Io(_)) => return Err(WorkerError::NoResponse(status.to_string())),
            Err(err) => return Err(err),
        };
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
            let reader = Arc::new(Mutex::new(io::Cursor::new(buf)));
            let writer = Arc::new(Mutex::new(Vec::<u8>::new()));
            let mut report = IsolationReport::default();
            // SAFETY: the request carries no artifact.
            match unsafe { serve_one(reader, writer, None, &mut report) } {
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
        assert_eq!(
            parse_worker_cli_args(["--mode", "compile", "--network-isolation", "best-effort"]),
            Ok(WorkerArgs {
                mode: WorkerMode::Compile,
                policy: NetworkIsolation::BestEffort,
            })
        );
        assert!(parse_worker_args(["--network-isolation"]).is_err());
        assert!(parse_worker_args(["--network-isolation", "off"]).is_err());
        assert!(parse_worker_args(["--other"]).is_err());
        assert!(parse_worker_cli_args(["--mode", "other"]).is_err());
        // SAFETY: bad arguments end the call before stdin is read.
        assert_eq!(unsafe { worker_main(["--bad"]) }, 2);
    }

    #[test]
    fn compile_limits_validation() {
        CompileLimits::default().validate().unwrap();
        let bad = CompileLimits {
            max_wasm_bytes: MAX_COMPILE_WASM_BYTES + 1,
            ..CompileLimits::default()
        };
        assert!(bad.validate().is_err());
        let tiny_mem = CompileLimits {
            max_memory_bytes: 1024,
            ..CompileLimits::default()
        };
        assert!(tiny_mem.validate().is_err());
    }
}

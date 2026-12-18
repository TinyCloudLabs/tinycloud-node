//! The Wasmtime execution engine.
//!
//! Two tiers share one configuration apart from the code generator:
//!
//! - [`ExecutionTier::Cranelift`] (default): ahead-of-time native code with
//!   speculative-load hardening for heap and table accesses and guard-page
//!   bounds checks. A Free call's 25M fuel ceiling takes about 4 ms on a
//!   2.5 GHz server core, so fuel, not the wall clock, decides when a call
//!   stops.
//! - [`ExecutionTier::Pulley`]: Wasmtime's portable interpreter. Functions
//!   are Pulley bytecode, so no guest-derived machine code is mapped
//!   executable. 25M fuel takes about 120 ms on the same core. Operators
//!   select it with `[compute] execution_tier = "pulley"`.
//!
//! Every store gets instruction fuel, an epoch deadline driven by a ticker
//! thread, and a [`ResourceLimiter`] for linear memory and tables. The only
//! imports a function can link against are the WASI preview 1 calls in the
//! `wasi` module.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use wasmtime::{
    Config, Engine, ExternType, Linker, Module, OptLevel, ResourceLimiter, Store, Trap,
    WasmFeatures,
};

use crate::limits::ComputeLimits;
use crate::wasi::{self, NoHostCalls, OutputOverflow, ProcExit, WasiCtx};

pub use crate::wasi::{HostCallError, HostCallHandler};

/// The default epoch tick.
pub const DEFAULT_EPOCH_TICK: Duration = Duration::from_millis(10);
/// Pinned Wasmtime version recorded in precompiled artifact cache metadata.
pub const WASMTIME_VERSION: &str = "51.0.2";
const MAX_TABLES: usize = 4;

/// The code generator a call runs on.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ExecutionTier {
    /// The Pulley interpreter.
    Pulley,
    /// Ahead-of-time Cranelift native code.
    #[default]
    Cranelift,
}

/// Engine construction options.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RuntimeOptions {
    /// How often the epoch advances; deadlines are accurate to one tick.
    pub epoch_tick: Duration,
    /// The tier [`ComputeRuntime::default_tier`] reports.
    pub default_tier: ExecutionTier,
    /// When set, Cranelift linear memories get no virtual reservation beyond
    /// `memory_reservation_bytes` and no guard pages, so every access carries
    /// an explicit bounds check.
    pub cranelift_explicit_bounds_checks: bool,
    /// The reservation used with explicit bounds checks.
    pub memory_reservation_bytes: u64,
}

impl Default for RuntimeOptions {
    fn default() -> Self {
        RuntimeOptions {
            epoch_tick: DEFAULT_EPOCH_TICK,
            default_tier: ExecutionTier::Cranelift,
            cranelift_explicit_bounds_checks: false,
            memory_reservation_bytes: 256 * crate::limits::MIB,
        }
    }
}

/// Why a call did not produce output.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum ExecutionError {
    #[error("engine setup: {message}")]
    Engine { message: String },
    #[error("module does not compile: {message}")]
    Compile { message: String },
    #[error("module shape: {message}")]
    ModuleShape { message: String },
    #[error("precompiled artifact digest does not match")]
    ArtifactDigestMismatch,
    #[error("precompiled artifact is not loadable by this engine: {message}")]
    IncompatibleArtifact { message: String },
    #[error("input is {len} bytes, above the {max}-byte limit")]
    InputTooLarge { len: u64, max: u64 },
    #[error("instantiation: {message}")]
    Instantiate { message: String },
    #[error("fuel ceiling {fuel} reached")]
    FuelExhausted { fuel: u64 },
    #[error("wall-clock ceiling {max_duration_ms} ms reached")]
    DeadlineExceeded { max_duration_ms: u64 },
    #[error("memory ceiling {max_memory_bytes} bytes reached")]
    MemoryLimit { max_memory_bytes: u64 },
    #[error("output above {max_output_bytes} bytes")]
    OutputTooLarge { max_output_bytes: u64 },
    #[error("function exited with code {code}")]
    GuestExit { code: i32 },
    #[error("function trapped: {message}")]
    GuestTrap { message: String },
}

/// A successful call.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExecutionReport {
    /// Raw stdout; clamp it with the binding's output schema before use.
    pub output: Vec<u8>,
    pub fuel_consumed: u64,
    pub instantiate_micros: u64,
    pub run_micros: u64,
}

/// A function compiled for one tier.
#[derive(Clone)]
pub struct CompiledFunction {
    tier: ExecutionTier,
    module: Module,
}

impl CompiledFunction {
    pub fn tier(&self) -> ExecutionTier {
        self.tier
    }
}

/// A compiled function in Wasmtime's serialized form.
///
/// Loading one runs its code, so a value exists only when its bytes came from
/// [`ComputeRuntime::precompile`], either in this process or, through
/// [`Self::from_trusted_bytes`], in the process that handed them over.
#[derive(Clone, PartialEq, Eq)]
pub struct PrecompiledArtifact {
    tier: ExecutionTier,
    bytes: Vec<u8>,
    blake3: [u8; 32],
}

impl std::fmt::Debug for PrecompiledArtifact {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PrecompiledArtifact")
            .field("tier", &self.tier)
            .field("len", &self.bytes.len())
            .field("blake3", &hex::encode(self.blake3))
            .finish()
    }
}

impl PrecompiledArtifact {
    fn new(tier: ExecutionTier, bytes: Vec<u8>) -> Self {
        let blake3 = *blake3::hash(&bytes).as_bytes();
        PrecompiledArtifact {
            tier,
            bytes,
            blake3,
        }
    }

    /// Takes back bytes that left the process, for example over a pipe, after
    /// checking that their Blake3 digest is `expected_blake3`.
    ///
    /// # Safety
    ///
    /// `bytes` must be the unmodified [`Self::as_bytes`] of an artifact that
    /// [`ComputeRuntime::precompile`] produced, received from a source the
    /// caller trusts to hand over only such artifacts. The digest shows that
    /// the bytes are the ones the sender named; it says nothing about who
    /// produced them.
    #[allow(unsafe_code)]
    pub unsafe fn from_trusted_bytes(
        tier: ExecutionTier,
        bytes: Vec<u8>,
        expected_blake3: &[u8; 32],
    ) -> Result<Self, ExecutionError> {
        let artifact = Self::new(tier, bytes);
        if artifact.blake3 != *expected_blake3 {
            return Err(ExecutionError::ArtifactDigestMismatch);
        }
        Ok(artifact)
    }

    /// The tier the artifact was compiled for.
    pub fn tier(&self) -> ExecutionTier {
        self.tier
    }

    /// The serialized code.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Blake3 of [`Self::as_bytes`].
    pub fn blake3(&self) -> &[u8; 32] {
        &self.blake3
    }
}

/// Computes the Blake3-256 digest of `bytes`.
pub fn blake3_digest(bytes: &[u8]) -> [u8; 32] {
    *blake3::hash(bytes).as_bytes()
}

struct EpochTicker {
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl Drop for EpochTicker {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            // Wake the ticker so shutdown does not wait out a tick.
            handle.thread().unpark();
            let _ = handle.join();
        }
    }
}

/// Engines for both tiers plus the shared epoch ticker.
pub struct ComputeRuntime {
    pulley: Engine,
    cranelift: Engine,
    options: RuntimeOptions,
    _ticker: EpochTicker,
}

fn engine_error(e: impl std::fmt::Display) -> ExecutionError {
    ExecutionError::Engine {
        message: e.to_string(),
    }
}

/// The settings both engines share. Each one the runtime relies on is set
/// here rather than left to the Wasmtime default.
fn base_config() -> Config {
    let mut config = Config::new();
    config.consume_fuel(true);
    config.epoch_interruption(true);
    config.wasm_memory64(false);
    config.wasm_multi_memory(false);
    // `Config::wasm_threads(false)`; that method exists only with Wasmtime's
    // `threads` crate feature, which this crate leaves out.
    config.wasm_features(WasmFeatures::THREADS, false);
    config.parallel_compilation(false);
    // Keep seccomp-bpf denying `SYS_memfd_create` while allowing module instantiation.
    config.memory_init_cow(false);
    config.cranelift_opt_level(OptLevel::Speed);
    config
}

/// The Cranelift engine's settings: [`base_config`] with speculative-load
/// hardening on for heap and table accesses. The settings apply to native
/// code; Wasmtime does not accept them for the Pulley target.
#[allow(unsafe_code)]
fn native_config() -> Config {
    let mut config = base_config();
    for setting in [
        "enable_heap_access_spectre_mitigation",
        "enable_table_access_spectre_mitigation",
    ] {
        // SAFETY: a flag must not break an invariant of the generated code.
        // Both settings only add instructions to bounds checks, and `true` is
        // Cranelift's own default for them.
        unsafe { config.cranelift_flag_set(setting, "true") };
    }
    config
}

impl ComputeRuntime {
    /// Engines with [`RuntimeOptions::default`].
    pub fn new() -> Result<Self, ExecutionError> {
        Self::with_options(RuntimeOptions::default())
    }

    /// Engines with `options`. Starts the epoch ticker thread.
    pub fn with_options(options: RuntimeOptions) -> Result<Self, ExecutionError> {
        let mut pulley = base_config();
        pulley.target("pulley64").map_err(engine_error)?;
        let pulley = Engine::new(&pulley).map_err(engine_error)?;

        let mut native = native_config();
        if options.cranelift_explicit_bounds_checks {
            native.memory_reservation(options.memory_reservation_bytes);
            native.memory_guard_size(0);
            native.memory_reservation_for_growth(0);
        }
        let cranelift = Engine::new(&native).map_err(engine_error)?;

        let stop = Arc::new(AtomicBool::new(false));
        let handle = {
            let stop = stop.clone();
            let engines = [pulley.clone(), cranelift.clone()];
            let tick = options.epoch_tick;
            std::thread::Builder::new()
                .name("compute-epoch".into())
                .spawn(move || {
                    let mut next = Instant::now() + tick;
                    while !stop.load(Ordering::Relaxed) {
                        let now = Instant::now();
                        if now < next {
                            std::thread::park_timeout(next - now);
                            continue;
                        }
                        next += tick;
                        for engine in &engines {
                            engine.increment_epoch();
                        }
                    }
                })
                .map_err(engine_error)?
        };
        Ok(ComputeRuntime {
            pulley,
            cranelift,
            options,
            _ticker: EpochTicker {
                stop,
                handle: Some(handle),
            },
        })
    }

    /// The tier the node compiles functions for.
    pub fn default_tier(&self) -> ExecutionTier {
        self.options.default_tier
    }

    /// The engine for `tier`.
    pub fn engine(&self, tier: ExecutionTier) -> &Engine {
        match tier {
            ExecutionTier::Pulley => &self.pulley,
            ExecutionTier::Cranelift => &self.cranelift,
        }
    }

    /// Validates and compiles `wasm` for `tier`.
    pub fn compile(
        &self,
        tier: ExecutionTier,
        wasm: &[u8],
    ) -> Result<CompiledFunction, ExecutionError> {
        let module = Module::new(self.engine(tier), wasm).map_err(|e| ExecutionError::Compile {
            message: format!("{e:#}"),
        })?;
        check_shape(&module)?;
        Ok(CompiledFunction { tier, module })
    }

    /// Compiles `wasm` for `tier` and serializes the result for
    /// [`Self::load_precompiled`] (in a worker process).
    pub fn precompile(
        &self,
        tier: ExecutionTier,
        wasm: &[u8],
    ) -> Result<PrecompiledArtifact, ExecutionError> {
        let bytes =
            self.compile(tier, wasm)?
                .module
                .serialize()
                .map_err(|e| ExecutionError::Compile {
                    message: format!("{e:#}"),
                })?;
        Ok(PrecompiledArtifact::new(tier, bytes))
    }

    /// Compiles `wasm` for `tier` inside a single-threaded, ticker-free
    /// engine for worker-isolated compilation.
    pub fn precompile_isolated(
        tier: ExecutionTier,
        wasm: &[u8],
    ) -> Result<PrecompiledArtifact, ExecutionError> {
        let mut config = match tier {
            ExecutionTier::Pulley => {
                let mut c = base_config();
                c.target("pulley64").map_err(engine_error)?;
                c
            }
            ExecutionTier::Cranelift => native_config(),
        };
        config.parallel_compilation(false);
        let engine = Engine::new(&config).map_err(engine_error)?;
        let module = Module::new(&engine, wasm).map_err(|e| ExecutionError::Compile {
            message: format!("{e:#}"),
        })?;
        check_shape(&module)?;
        let bytes = module.serialize().map_err(|e| ExecutionError::Compile {
            message: format!("{e:#}"),
        })?;
        Ok(PrecompiledArtifact::new(tier, bytes))
    }

    /// Loads an artifact from [`Self::precompile`].
    pub fn load_precompiled(
        &self,
        artifact: &PrecompiledArtifact,
    ) -> Result<CompiledFunction, ExecutionError> {
        let tier = artifact.tier;
        let module = deserialize(self.engine(tier), artifact)?;
        check_shape(&module)?;
        Ok(CompiledFunction { tier, module })
    }

    /// Runs `function` once with `input` on stdin under `limits`.
    /// `invocation_unix_secs` is the time every guest clock reads.
    pub fn execute(
        &self,
        function: &CompiledFunction,
        input: &[u8],
        limits: &ComputeLimits,
        invocation_unix_secs: u64,
    ) -> Result<ExecutionReport, ExecutionError> {
        self.execute_with_host(
            function,
            input,
            limits,
            invocation_unix_secs,
            Box::new(NoHostCalls),
        )
    }

    /// Runs `function` once with `input` on stdin and `host` serving
    /// `tinycloud_compute_v1` capability calls under `limits`.
    pub fn execute_with_host(
        &self,
        function: &CompiledFunction,
        input: &[u8],
        limits: &ComputeLimits,
        invocation_unix_secs: u64,
        host: Box<dyn HostCallHandler>,
    ) -> Result<ExecutionReport, ExecutionError> {
        if input.len() as u64 > limits.max_input_bytes {
            return Err(ExecutionError::InputTooLarge {
                len: input.len() as u64,
                max: limits.max_input_bytes,
            });
        }
        let engine = self.engine(function.tier);
        let state = HostState {
            wasi: WasiCtx::new(input.to_vec(), limits, invocation_unix_secs, host),
            limiter: Limiter {
                max_memory: usize::try_from(limits.max_memory_bytes).unwrap_or(usize::MAX),
                max_table_elements: usize::try_from(limits.max_table_elements)
                    .unwrap_or(usize::MAX),
                memory_hit: false,
                table_hit: false,
            },
        };
        let mut store = Store::new(engine, state);
        store.limiter(|s| &mut s.limiter);
        let fuel = limits.fuel_budget();
        store.set_fuel(fuel).map_err(engine_error)?;
        let tick_ms = u64::try_from(self.options.epoch_tick.as_millis())
            .unwrap_or(u64::MAX)
            .max(1);
        // The call stops within one tick before its ceiling, never after it.
        store.set_epoch_deadline(limits.max_duration_ms.div_ceil(tick_ms).max(1));
        store.epoch_deadline_trap();

        let mut linker: Linker<HostState> = Linker::new(engine);
        wasi::add_to_linker(&mut linker, |s: &mut HostState| &mut s.wasi).map_err(engine_error)?;

        let started = Instant::now();
        let instance = match linker.instantiate(&mut store, &function.module) {
            Ok(i) => i,
            Err(e) => {
                return Err(classify(e, &store, fuel, limits, |m| {
                    ExecutionError::Instantiate { message: m }
                }))
            }
        };
        let instantiated = Instant::now();
        let start = instance
            .get_typed_func::<(), ()>(&mut store, "_start")
            .map_err(|e| ExecutionError::ModuleShape {
                message: format!("{e:#}"),
            })?;
        let outcome = start.call(&mut store, ());
        let finished = Instant::now();
        match outcome {
            Ok(()) => {}
            Err(e) if matches!(e.downcast_ref::<ProcExit>(), Some(ProcExit(0))) => {}
            Err(e) => {
                return Err(classify(e, &store, fuel, limits, |m| {
                    ExecutionError::GuestTrap { message: m }
                }))
            }
        }
        let remaining = store.get_fuel().unwrap_or(0);
        let output = store.data_mut().wasi.take_output();
        Ok(ExecutionReport {
            output,
            fuel_consumed: fuel.saturating_sub(remaining),
            instantiate_micros: micros(instantiated - started),
            run_micros: micros(finished - instantiated),
        })
    }
}

fn micros(d: Duration) -> u64 {
    u64::try_from(d.as_micros()).unwrap_or(u64::MAX)
}

#[allow(unsafe_code)]
fn deserialize(engine: &Engine, artifact: &PrecompiledArtifact) -> Result<Module, ExecutionError> {
    // SAFETY: `Module::deserialize` requires bytes produced by
    // `Module::serialize`/`Engine::precompile_module` with a compatible
    // engine. A `PrecompiledArtifact` holds only bytes that
    // `ComputeRuntime::precompile` serialized: `new` is called there, and
    // `from_trusted_bytes` puts the same requirement on its caller. Wasmtime
    // itself refuses artifacts built for another engine configuration or
    // version.
    unsafe { Module::deserialize(engine, artifact.as_bytes()) }.map_err(|e| {
        ExecutionError::IncompatibleArtifact {
            message: format!("{e:#}"),
        }
    })
}

fn check_shape(module: &Module) -> Result<(), ExecutionError> {
    for import in module.imports() {
        let allowed_wasi =
            import.module() == wasi::MODULE && wasi::PROVIDED.contains(&import.name());
        let allowed_host =
            import.module() == wasi::HOST_MODULE && wasi::HOST_PROVIDED.contains(&import.name());
        let allowed = (allowed_wasi || allowed_host) && matches!(import.ty(), ExternType::Func(_));
        if !allowed {
            return Err(ExecutionError::ModuleShape {
                message: format!("unsupported import {}::{}", import.module(), import.name()),
            });
        }
    }
    match module.get_export("_start") {
        Some(ExternType::Func(_)) => {}
        _ => {
            return Err(ExecutionError::ModuleShape {
                message: "missing exported function _start".into(),
            })
        }
    }
    match module.get_export("memory") {
        Some(ExternType::Memory(_)) => Ok(()),
        _ => Err(ExecutionError::ModuleShape {
            message: "missing exported memory".into(),
        }),
    }
}

fn classify(
    err: wasmtime::Error,
    store: &Store<HostState>,
    fuel: u64,
    limits: &ComputeLimits,
    other: impl FnOnce(String) -> ExecutionError,
) -> ExecutionError {
    if let Some(ProcExit(code)) = err.downcast_ref::<ProcExit>() {
        return ExecutionError::GuestExit { code: *code };
    }
    if err.downcast_ref::<OutputOverflow>().is_some() {
        return ExecutionError::OutputTooLarge {
            max_output_bytes: limits.max_output_bytes,
        };
    }
    match err.downcast_ref::<Trap>() {
        Some(Trap::OutOfFuel) => return ExecutionError::FuelExhausted { fuel },
        Some(Trap::Interrupt) => {
            return ExecutionError::DeadlineExceeded {
                max_duration_ms: limits.max_duration_ms,
            }
        }
        _ => {}
    }
    let limiter = &store.data().limiter;
    if limiter.memory_hit || limiter.table_hit {
        return ExecutionError::MemoryLimit {
            max_memory_bytes: limits.max_memory_bytes,
        };
    }
    other(format!("{err:#}"))
}

struct HostState {
    wasi: WasiCtx,
    limiter: Limiter,
}

struct Limiter {
    max_memory: usize,
    max_table_elements: usize,
    memory_hit: bool,
    table_hit: bool,
}

impl ResourceLimiter for Limiter {
    fn memory_growing(
        &mut self,
        _current: usize,
        desired: usize,
        _maximum: Option<usize>,
    ) -> wasmtime::Result<bool> {
        if desired > self.max_memory {
            self.memory_hit = true;
            return Ok(false);
        }
        Ok(true)
    }

    fn table_growing(
        &mut self,
        _current: usize,
        desired: usize,
        _maximum: Option<usize>,
    ) -> wasmtime::Result<bool> {
        if desired > self.max_table_elements {
            self.table_hit = true;
            return Ok(false);
        }
        Ok(true)
    }

    fn instances(&self) -> usize {
        1
    }

    fn tables(&self) -> usize {
        MAX_TABLES
    }

    fn memories(&self) -> usize {
        1
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::limits::{FuelLimit, MIB};

    #[test]
    fn wasmtime_version_matches_the_pinned_dependency() {
        let manifest = include_str!("../Cargo.toml");
        let pin = format!("wasmtime = {{ version = \"={WASMTIME_VERSION}\"");
        assert!(
            manifest.lines().any(|line| line.starts_with(&pin)),
            "tinycloud-compute/Cargo.toml must pin wasmtime to ={WASMTIME_VERSION}"
        );

        let lock_path = concat!(env!("CARGO_MANIFEST_DIR"), "/../Cargo.lock");
        let lock = std::fs::read_to_string(lock_path).expect("read workspace Cargo.lock");
        let locked: Vec<&str> = lock
            .split("[[package]]")
            .filter(|entry| entry.lines().any(|line| line == "name = \"wasmtime\""))
            .filter_map(|entry| {
                entry
                    .lines()
                    .find_map(|line| line.strip_prefix("version = \""))
                    .and_then(|v| v.strip_suffix('"'))
            })
            .collect();
        assert_eq!(
            locked,
            vec![WASMTIME_VERSION],
            "Cargo.lock wasmtime version"
        );
    }

    const ECHO: &str = r#"
    (module
      (import "wasi_snapshot_preview1" "fd_read" (func $read (param i32 i32 i32 i32) (result i32)))
      (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
      (memory (export "memory") 1)
      (func (export "_start")
        ;; iovec at 0: buf=64 len=1024; nread at 16
        (i32.store (i32.const 0) (i32.const 64))
        (i32.store (i32.const 4) (i32.const 1024))
        (drop (call $read (i32.const 0) (i32.const 0) (i32.const 1) (i32.const 16)))
        (i32.store (i32.const 4) (i32.load (i32.const 16)))
        (drop (call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 20)))))
    "#;

    fn limits() -> ComputeLimits {
        ComputeLimits::FREE
    }

    fn run(
        tier: ExecutionTier,
        wat: &str,
        input: &[u8],
        limits: &ComputeLimits,
    ) -> Result<ExecutionReport, ExecutionError> {
        let rt = ComputeRuntime::new().unwrap();
        let wasm = wat::parse_str(wat).unwrap();
        let f = rt.compile(tier, &wasm)?;
        rt.execute(&f, input, limits, 1_700_000_000)
    }

    const TIERS: [ExecutionTier; 2] = [ExecutionTier::Pulley, ExecutionTier::Cranelift];

    #[test]
    fn echo_on_both_tiers() {
        for tier in TIERS {
            let r = run(tier, ECHO, br#"{"x":1}"#, &limits()).unwrap();
            assert_eq!(r.output, br#"{"x":1}"#);
            assert!(r.fuel_consumed > 0);
        }
    }

    #[test]
    fn default_tier_and_prompt_shutdown() {
        let rt = ComputeRuntime::new().unwrap();
        assert_eq!(rt.default_tier(), ExecutionTier::Cranelift);
        let slow_tick = ComputeRuntime::with_options(RuntimeOptions {
            epoch_tick: Duration::from_secs(5),
            default_tier: ExecutionTier::Pulley,
            ..RuntimeOptions::default()
        })
        .unwrap();
        assert_eq!(slow_tick.default_tier(), ExecutionTier::Pulley);
        let t = Instant::now();
        drop(slow_tick);
        assert!(t.elapsed() < Duration::from_secs(1));
    }

    #[test]
    fn fuel_ceiling_stops_a_spin() {
        let spin =
            r#"(module (memory (export "memory") 1) (func (export "_start") (loop (br 0))))"#;
        let mut l = limits();
        l.max_fuel = FuelLimit::Metered(100_000);
        l.max_duration_ms = 10_000;
        for tier in TIERS {
            assert_eq!(
                run(tier, spin, b"", &l),
                Err(ExecutionError::FuelExhausted { fuel: 100_000 })
            );
        }
    }

    #[test]
    fn deadline_stops_a_spin_without_fuel() {
        let spin =
            r#"(module (memory (export "memory") 1) (func (export "_start") (loop (br 0))))"#;
        let mut l = ComputeLimits::LOCAL_SOVEREIGN_DEFAULT;
        l.max_fuel = FuelLimit::Unmetered;
        l.max_duration_ms = 50;
        for tier in TIERS {
            let t = Instant::now();
            assert_eq!(
                run(tier, spin, b"", &l),
                Err(ExecutionError::DeadlineExceeded {
                    max_duration_ms: 50
                })
            );
            assert!(t.elapsed() < Duration::from_millis(1_000));
        }
    }

    #[test]
    fn memory_ceiling_refuses_growth() {
        let grow = r#"(module (memory (export "memory") 1)
          (func (export "_start") (if (i32.eq (memory.grow (i32.const 512)) (i32.const -1)) (then unreachable))))"#;
        let l = limits(); // 16 MiB = 256 pages; growing by 512 is refused
        for tier in TIERS {
            assert_eq!(
                run(tier, grow, b"", &l),
                Err(ExecutionError::MemoryLimit {
                    max_memory_bytes: 16 * MIB
                })
            );
        }
        let big_initial = r#"(module (memory (export "memory") 300) (func (export "_start")))"#;
        assert_eq!(
            run(ExecutionTier::Pulley, big_initial, b"", &l),
            Err(ExecutionError::MemoryLimit {
                max_memory_bytes: 16 * MIB
            })
        );
    }

    #[test]
    fn output_ceiling_and_exit_codes() {
        let mut l = limits();
        l.max_output_bytes = 4;
        assert_eq!(
            run(ExecutionTier::Pulley, ECHO, b"12345", &l),
            Err(ExecutionError::OutputTooLarge {
                max_output_bytes: 4
            })
        );
        let exit = |code: i32| {
            format!(
                r#"(module (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
                  (memory (export "memory") 1) (func (export "_start") (call $exit (i32.const {code}))))"#
            )
        };
        assert!(run(ExecutionTier::Pulley, &exit(0), b"", &limits()).is_ok());
        assert_eq!(
            run(ExecutionTier::Pulley, &exit(3), b"", &limits()),
            Err(ExecutionError::GuestExit { code: 3 })
        );
        let mut tiny = limits();
        tiny.max_input_bytes = 2;
        assert_eq!(
            run(ExecutionTier::Pulley, ECHO, b"123", &tiny),
            Err(ExecutionError::InputTooLarge { len: 3, max: 2 })
        );
    }

    #[test]
    fn imports_outside_the_shim_are_refused() {
        for wat in [
            r#"(module (import "wasi_snapshot_preview1" "path_open" (func (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
                 (memory (export "memory") 1) (func (export "_start")))"#,
            r#"(module (import "wasi_snapshot_preview1" "sock_accept" (func (param i32 i32 i32) (result i32)))
                 (memory (export "memory") 1) (func (export "_start")))"#,
            r#"(module (import "env" "memory" (memory 1)) (func (export "_start")))"#,
            r#"(module (memory (export "memory") 1))"#,
            r#"(module (func (export "_start")))"#,
        ] {
            assert!(
                matches!(
                    run(ExecutionTier::Pulley, wat, b"", &limits()),
                    Err(ExecutionError::ModuleShape { .. })
                ),
                "{wat}"
            );
        }
    }

    #[test]
    fn clocks_are_frozen_to_the_invocation_second() {
        let wat = r#"(module
          (import "wasi_snapshot_preview1" "clock_time_get" (func $now (param i32 i64 i32) (result i32)))
          (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
          (memory (export "memory") 1)
          (func (export "_start")
            (drop (call $now (i32.const 1) (i64.const 1) (i32.const 64)))
            (i32.store (i32.const 0) (i32.const 64))
            (i32.store (i32.const 4) (i32.const 8))
            (drop (call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 16)))))"#;
        let r = run(ExecutionTier::Cranelift, wat, b"", &limits()).unwrap();
        assert_eq!(r.output, (1_700_000_000u64 * 1_000_000_000).to_le_bytes());
    }

    #[test]
    #[allow(unsafe_code)]
    fn precompiled_artifacts_round_trip_with_digest_check() {
        let rt = ComputeRuntime::new().unwrap();
        let wasm = wat::parse_str(ECHO).unwrap();
        for tier in TIERS {
            let art = rt.precompile(tier, &wasm).unwrap();
            assert_eq!(art.tier(), tier);
            let digest = *art.blake3();
            assert_eq!(digest, *blake3::hash(art.as_bytes()).as_bytes());
            // SAFETY: the bytes come from `precompile` above.
            let received = unsafe {
                PrecompiledArtifact::from_trusted_bytes(tier, art.as_bytes().to_vec(), &digest)
            }
            .unwrap();
            assert_eq!(received, art);
            let f = rt.load_precompiled(&received).unwrap();
            let r = rt.execute(&f, b"hi", &limits(), 0).unwrap();
            assert_eq!(r.output, b"hi");
            let mut changed = art.as_bytes().to_vec();
            let last = changed.len() - 1;
            changed[last] ^= 1;
            // SAFETY: the digest check refuses the bytes, so no artifact is
            // built from them.
            let refused =
                unsafe { PrecompiledArtifact::from_trusted_bytes(tier, changed, &digest) };
            assert_eq!(refused, Err(ExecutionError::ArtifactDigestMismatch));
        }
        // An artifact for one tier does not load on the other.
        let art = rt.precompile(ExecutionTier::Pulley, &wasm).unwrap();
        let relabelled = PrecompiledArtifact {
            tier: ExecutionTier::Cranelift,
            ..art
        };
        assert!(matches!(
            rt.load_precompiled(&relabelled),
            Err(ExecutionError::IncompatibleArtifact { .. })
        ));
    }

    #[test]
    fn shared_memory_and_atomics_do_not_compile() {
        let rt = ComputeRuntime::new().unwrap();
        for wat in [
            r#"(module (memory (export "memory") 1 1 shared) (func (export "_start")))"#,
            r#"(module (memory (export "memory") 1)
                 (func (export "_start") (drop (i32.atomic.load (i32.const 0)))))"#,
        ] {
            let wasm = wat::parse_str(wat).unwrap();
            for tier in TIERS {
                assert!(
                    matches!(rt.compile(tier, &wasm), Err(ExecutionError::Compile { .. })),
                    "{wat}"
                );
            }
        }
    }

    #[test]
    fn speculative_load_hardening_is_set_explicitly() {
        // Wasmtime turns the hardening off by itself when signals-based traps
        // are off, and refuses the engine only when the caller set it to
        // `true`. So this fails if `native_config` relies on the default.
        let mut plain = Config::new();
        plain.signals_based_traps(false);
        assert!(Engine::new(&plain).is_ok());
        let mut config = native_config();
        config.signals_based_traps(false);
        let error = Engine::new(&config).err().unwrap();
        assert!(format!("{error:#}").contains("spectre"), "{error:#}");
    }

    #[test]
    fn isolated_precompile_artifacts_load_and_run_in_runtime() {
        let rt = ComputeRuntime::new().unwrap();
        let wasm = wat::parse_str(ECHO).unwrap();
        for tier in TIERS {
            let art = ComputeRuntime::precompile_isolated(tier, &wasm).unwrap();
            let f = rt.load_precompiled(&art).unwrap();
            let r = rt
                .execute(&f, br#"{"isolated":true}"#, &limits(), 0)
                .unwrap();
            assert_eq!(r.output, br#"{"isolated":true}"#);
        }
    }

    #[test]
    fn host_call_bridge_executes_and_enforces_budget() {
        struct EchoHost;
        impl HostCallHandler for EchoHost {
            fn call(&mut self, request: &[u8]) -> Result<Vec<u8>, HostCallError> {
                Ok(request.to_vec())
            }
        }
        let wat = r#"
        (module
          (import "tinycloud_compute_v1" "host_call" (func $hc (param i32 i32 i32) (result i32)))
          (import "tinycloud_compute_v1" "host_read_response" (func $hr (param i32 i32) (result i32)))
          (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
          (memory (export "memory") 1)
          (data (i32.const 64) "{\"op\":\"ping\"}")
          (func (export "_start")
            ;; call host_call(64, 13, 128)
            (if (i32.ne (call $hc (i32.const 64) (i32.const 13) (i32.const 128)) (i32.const 0))
              (then (unreachable)))
            ;; read response into 256
            (if (i32.ne (call $hr (i32.const 256) (i32.load (i32.const 128))) (i32.const 0))
              (then (unreachable)))
            ;; write response to stdout
            (i32.store (i32.const 0) (i32.const 256))
            (i32.store (i32.const 4) (i32.load (i32.const 128)))
            (drop (call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 16)))
            ;; second call exceeds max_host_calls=1 when configured
            (drop (call $hc (i32.const 64) (i32.const 13) (i32.const 128)))
          ))
        "#;
        let rt = ComputeRuntime::new().unwrap();
        let wasm = wat::parse_str(wat).unwrap();
        for tier in TIERS {
            let func = rt.compile(tier, &wasm).unwrap();
            let mut l = limits();
            l.max_host_calls = 1;
            let r = rt
                .execute_with_host(&func, b"", &l, 0, Box::new(EchoHost))
                .unwrap();
            assert_eq!(r.output, br#"{"op":"ping"}"#);
        }
    }
}

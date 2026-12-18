//! The WASI preview 1 surface a function may import.
//!
//! Only the calls below exist; a module that imports anything else fails to
//! link. There is no filesystem, no network, no arguments and no environment.
//! stdin (fd 0) reads the call input, stdout (fd 1) collects the answer up to
//! the output limit, stderr (fd 2) is discarded. Every clock reads the same
//! invocation time rounded down to the second, and `random_get` draws from
//! the OS under a per-call byte budget.

use serde::{Deserialize, Serialize};
use wasmtime::{Caller, Extern, Linker};

pub(crate) const MODULE: &str = "wasi_snapshot_preview1";
pub(crate) const HOST_MODULE: &str = "tinycloud_compute_v1";

/// The functions [`add_to_linker`] defines.
pub(crate) const PROVIDED: &[&str] = &[
    "args_get",
    "args_sizes_get",
    "environ_get",
    "environ_sizes_get",
    "clock_res_get",
    "clock_time_get",
    "fd_close",
    "fd_fdstat_get",
    "fd_fdstat_set_flags",
    "fd_prestat_get",
    "fd_prestat_dir_name",
    "fd_read",
    "fd_seek",
    "fd_write",
    "proc_exit",
    "random_get",
    "sched_yield",
];

/// The host-call functions [`add_to_linker`] defines on [`HOST_MODULE`].
pub(crate) const HOST_PROVIDED: &[&str] = &["host_call", "host_read_response"];

/// Coarse errors returned to guest code from `tinycloud_compute_v1` host calls.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HostCallError {
    InvalidArgument,
    CapabilityDenied,
    CaveatViolation,
    ResourceNotFound,
    BudgetExceeded,
    InternalError,
}

impl HostCallError {
    /// Numeric error code returned from `tinycloud_compute_v1::host_call`.
    pub const fn code(self) -> i32 {
        match self {
            HostCallError::InvalidArgument => 2,
            HostCallError::CapabilityDenied => 3,
            HostCallError::CaveatViolation => 4,
            HostCallError::ResourceNotFound => 5,
            HostCallError::BudgetExceeded => 6,
            HostCallError::InternalError => 7,
        }
    }
}

/// Host capability handler invoked when a guest module calls `tinycloud_compute_v1::host_call`.
pub trait HostCallHandler: Send {
    fn call(&mut self, request: &[u8]) -> Result<Vec<u8>, HostCallError>;
}

/// Default handler used when host capability calls are not enabled.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoHostCalls;

impl HostCallHandler for NoHostCalls {
    fn call(&mut self, _request: &[u8]) -> Result<Vec<u8>, HostCallError> {
        Err(HostCallError::CapabilityDenied)
    }
}

const HOST_ERR_FAULT: i32 = 1;

const ERRNO_SUCCESS: i32 = 0;
const ERRNO_BADF: i32 = 8;
const ERRNO_FAULT: i32 = 21;
const ERRNO_INVAL: i32 = 28;
const ERRNO_NOTSUP: i32 = 58;
const ERRNO_SPIPE: i32 = 70;
const ERRNO_NOTCAPABLE: i32 = 76;

const FILETYPE_CHARACTER_DEVICE: u8 = 2;
const RIGHT_FD_READ: u64 = 1 << 1;
const RIGHT_FD_WRITE: u64 = 1 << 6;
const NANOS_PER_SEC: u64 = 1_000_000_000;

/// Per-call WASI state.
pub(crate) struct WasiCtx {
    input: Vec<u8>,
    input_pos: usize,
    output: Vec<u8>,
    max_output: usize,
    /// Invocation time, nanoseconds since the epoch, whole seconds.
    clock_ns: u64,
    random_budget: u64,
    host_calls_used: u32,
    max_host_calls: u32,
    max_host_request_bytes: usize,
    max_host_response_bytes: usize,
    last_host_response: Vec<u8>,
    host_handler: Box<dyn HostCallHandler>,
}

/// The guest called `proc_exit`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("guest exited with code {0}")]
pub(crate) struct ProcExit(pub i32);

/// The guest wrote more than the output limit to stdout.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("output above {0} bytes")]
pub(crate) struct OutputOverflow(pub u64);

impl WasiCtx {
    pub(crate) fn new(
        input: Vec<u8>,
        limits: &crate::limits::ComputeLimits,
        invocation_unix_secs: u64,
        host_handler: Box<dyn HostCallHandler>,
    ) -> Self {
        WasiCtx {
            input,
            input_pos: 0,
            output: Vec::new(),
            max_output: usize::try_from(limits.max_output_bytes).unwrap_or(usize::MAX),
            clock_ns: invocation_unix_secs.saturating_mul(NANOS_PER_SEC),
            random_budget: limits.max_random_bytes,
            host_calls_used: 0,
            max_host_calls: limits.max_host_calls,
            max_host_request_bytes: usize::try_from(limits.max_host_request_bytes)
                .unwrap_or(usize::MAX),
            max_host_response_bytes: usize::try_from(limits.max_host_response_bytes)
                .unwrap_or(usize::MAX),
            last_host_response: Vec::new(),
            host_handler,
        }
    }

    pub(crate) fn take_output(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.output)
    }
}

fn read_u32(mem: &[u8], ptr: u32) -> Option<u32> {
    let start = ptr as usize;
    let bytes = mem.get(start..start.checked_add(4)?)?;
    Some(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn write_bytes(mem: &mut [u8], ptr: u32, value: &[u8]) -> bool {
    let start = ptr as usize;
    match start
        .checked_add(value.len())
        .and_then(|end| mem.get_mut(start..end))
    {
        Some(slot) => {
            slot.copy_from_slice(value);
            true
        }
        None => false,
    }
}

fn write_u32(mem: &mut [u8], ptr: u32, value: u32) -> bool {
    write_bytes(mem, ptr, &value.to_le_bytes())
}

fn write_u64(mem: &mut [u8], ptr: u32, value: u64) -> bool {
    write_bytes(mem, ptr, &value.to_le_bytes())
}

/// The (ptr, len) pairs of an iovec array.
fn iovecs(mem: &[u8], iovs: u32, count: u32) -> Option<Vec<(u32, u32)>> {
    if count > 1024 {
        return None;
    }
    (0..count)
        .map(|i| {
            let at = iovs.checked_add(i.checked_mul(8)?)?;
            Some((read_u32(mem, at)?, read_u32(mem, at.checked_add(4)?)?))
        })
        .collect()
}

fn memory<T>(caller: &mut Caller<'_, T>) -> Option<wasmtime::Memory> {
    match caller.get_export("memory") {
        Some(Extern::Memory(m)) => Some(m),
        _ => None,
    }
}

/// Defines the functions in [`PROVIDED`] on `linker`; `get` finds the
/// [`WasiCtx`] in the store data.
pub(crate) fn add_to_linker<T: 'static>(
    linker: &mut Linker<T>,
    get: fn(&mut T) -> &mut WasiCtx,
) -> wasmtime::Result<()> {
    // Arguments and environment are empty.
    linker.func_wrap(
        MODULE,
        "args_sizes_get",
        |mut c: Caller<'_, T>, count: u32, size: u32| -> i32 { zero_pair(&mut c, count, size) },
    )?;
    linker.func_wrap(
        MODULE,
        "environ_sizes_get",
        |mut c: Caller<'_, T>, count: u32, size: u32| -> i32 { zero_pair(&mut c, count, size) },
    )?;
    linker.func_wrap(
        MODULE,
        "args_get",
        |_: Caller<'_, T>, _: u32, _: u32| -> i32 { ERRNO_SUCCESS },
    )?;
    linker.func_wrap(
        MODULE,
        "environ_get",
        |_: Caller<'_, T>, _: u32, _: u32| -> i32 { ERRNO_SUCCESS },
    )?;

    linker.func_wrap(
        MODULE,
        "clock_res_get",
        |mut c: Caller<'_, T>, id: u32, out: u32| -> i32 {
            if id > 3 {
                return ERRNO_INVAL;
            }
            let Some(mem) = memory(&mut c) else {
                return ERRNO_FAULT;
            };
            if write_u64(mem.data_mut(&mut c), out, NANOS_PER_SEC) {
                ERRNO_SUCCESS
            } else {
                ERRNO_FAULT
            }
        },
    )?;
    linker.func_wrap(
        MODULE,
        "clock_time_get",
        move |mut c: Caller<'_, T>, id: u32, _precision: u64, out: u32| -> i32 {
            if id > 3 {
                return ERRNO_INVAL;
            }
            let Some(mem) = memory(&mut c) else {
                return ERRNO_FAULT;
            };
            let (data, state) = mem.data_and_store_mut(&mut c);
            let now = get(state).clock_ns;
            if write_u64(data, out, now) {
                ERRNO_SUCCESS
            } else {
                ERRNO_FAULT
            }
        },
    )?;

    linker.func_wrap(MODULE, "fd_close", |_: Caller<'_, T>, fd: u32| -> i32 {
        if fd <= 2 {
            ERRNO_SUCCESS
        } else {
            ERRNO_BADF
        }
    })?;
    linker.func_wrap(
        MODULE,
        "fd_fdstat_get",
        |mut c: Caller<'_, T>, fd: u32, out: u32| -> i32 {
            let rights = match fd {
                0 => RIGHT_FD_READ,
                1 | 2 => RIGHT_FD_WRITE,
                _ => return ERRNO_BADF,
            };
            let mut stat = [0u8; 24];
            stat[0] = FILETYPE_CHARACTER_DEVICE;
            stat[8..16].copy_from_slice(&rights.to_le_bytes());
            let Some(mem) = memory(&mut c) else {
                return ERRNO_FAULT;
            };
            if write_bytes(mem.data_mut(&mut c), out, &stat) {
                ERRNO_SUCCESS
            } else {
                ERRNO_FAULT
            }
        },
    )?;
    linker.func_wrap(
        MODULE,
        "fd_fdstat_set_flags",
        |_: Caller<'_, T>, fd: u32, _: u32| -> i32 {
            if fd <= 2 {
                ERRNO_NOTSUP
            } else {
                ERRNO_BADF
            }
        },
    )?;
    linker.func_wrap(
        MODULE,
        "fd_prestat_get",
        |_: Caller<'_, T>, _: u32, _: u32| -> i32 { ERRNO_BADF },
    )?;
    linker.func_wrap(
        MODULE,
        "fd_prestat_dir_name",
        |_: Caller<'_, T>, _: u32, _: u32, _: u32| -> i32 { ERRNO_BADF },
    )?;
    linker.func_wrap(
        MODULE,
        "fd_seek",
        |_: Caller<'_, T>, fd: u32, _: i64, _: u32, _: u32| -> i32 {
            if fd <= 2 {
                ERRNO_SPIPE
            } else {
                ERRNO_BADF
            }
        },
    )?;

    linker.func_wrap(
        MODULE,
        "fd_read",
        move |mut c: Caller<'_, T>, fd: u32, iovs: u32, count: u32, nread: u32| -> i32 {
            if fd != 0 {
                return ERRNO_BADF;
            }
            let Some(mem) = memory(&mut c) else {
                return ERRNO_FAULT;
            };
            let (data, state) = mem.data_and_store_mut(&mut c);
            let ctx = get(state);
            let Some(vecs) = iovecs(data, iovs, count) else {
                return ERRNO_FAULT;
            };
            let mut total: u32 = 0;
            for (ptr, len) in vecs {
                let remaining = &ctx.input[ctx.input_pos..];
                if remaining.is_empty() {
                    break;
                }
                let n = remaining.len().min(len as usize);
                if !write_bytes(data, ptr, &remaining[..n]) {
                    return ERRNO_FAULT;
                }
                ctx.input_pos += n;
                total = total.saturating_add(n as u32);
            }
            if write_u32(data, nread, total) {
                ERRNO_SUCCESS
            } else {
                ERRNO_FAULT
            }
        },
    )?;
    linker.func_wrap(
        MODULE,
        "fd_write",
        move |mut c: Caller<'_, T>,
              fd: u32,
              iovs: u32,
              count: u32,
              nwritten: u32|
              -> wasmtime::Result<i32> {
            if fd != 1 && fd != 2 {
                return Ok(ERRNO_BADF);
            }
            let Some(mem) = memory(&mut c) else {
                return Ok(ERRNO_FAULT);
            };
            let (data, state) = mem.data_and_store_mut(&mut c);
            let ctx = get(state);
            let Some(vecs) = iovecs(data, iovs, count) else {
                return Ok(ERRNO_FAULT);
            };
            let mut total: u32 = 0;
            for (ptr, len) in vecs {
                let start = ptr as usize;
                let Some(bytes) = start
                    .checked_add(len as usize)
                    .and_then(|end| data.get(start..end))
                else {
                    return Ok(ERRNO_FAULT);
                };
                if fd == 1 {
                    if ctx.output.len().saturating_add(bytes.len()) > ctx.max_output {
                        return Err(OutputOverflow(ctx.max_output as u64).into());
                    }
                    ctx.output.extend_from_slice(bytes);
                }
                total = total.saturating_add(len);
            }
            Ok(if write_u32(data, nwritten, total) {
                ERRNO_SUCCESS
            } else {
                ERRNO_FAULT
            })
        },
    )?;

    linker.func_wrap(
        MODULE,
        "proc_exit",
        |_: Caller<'_, T>, code: i32| -> wasmtime::Result<()> { Err(ProcExit(code).into()) },
    )?;
    linker.func_wrap(
        MODULE,
        "random_get",
        move |mut c: Caller<'_, T>, buf: u32, len: u32| -> i32 {
            let Some(mem) = memory(&mut c) else {
                return ERRNO_FAULT;
            };
            let (data, state) = mem.data_and_store_mut(&mut c);
            let ctx = get(state);
            if u64::from(len) > ctx.random_budget {
                return ERRNO_NOTCAPABLE;
            }
            let start = buf as usize;
            let Some(slot) = start
                .checked_add(len as usize)
                .and_then(|end| data.get_mut(start..end))
            else {
                return ERRNO_FAULT;
            };
            if getrandom::fill(slot).is_err() {
                return ERRNO_NOTCAPABLE;
            }
            ctx.random_budget -= u64::from(len);
            ERRNO_SUCCESS
        },
    )?;
    linker.func_wrap(MODULE, "sched_yield", |_: Caller<'_, T>| -> i32 {
        ERRNO_SUCCESS
    })?;
    linker.func_wrap(
        HOST_MODULE,
        "host_call",
        move |mut c: Caller<'_, T>, req_ptr: u32, req_len: u32, out_len_ptr: u32| -> i32 {
            let Some(mem) = memory(&mut c) else {
                return HOST_ERR_FAULT;
            };
            let (data, state) = mem.data_and_store_mut(&mut c);
            let ctx = get(state);
            if ctx.host_calls_used >= ctx.max_host_calls {
                return HostCallError::BudgetExceeded.code();
            }
            let req_len = req_len as usize;
            if req_len > ctx.max_host_request_bytes {
                return HostCallError::InvalidArgument.code();
            }
            let Some(req_end) = (req_ptr as usize).checked_add(req_len) else {
                return HOST_ERR_FAULT;
            };
            let Some(req_slice) = data.get(req_ptr as usize..req_end) else {
                return HOST_ERR_FAULT;
            };
            let req_bytes = req_slice.to_vec();
            ctx.host_calls_used += 1;
            ctx.last_host_response.clear();
            match ctx.host_handler.call(&req_bytes) {
                Ok(resp) => {
                    if resp.len() > ctx.max_host_response_bytes {
                        return HostCallError::BudgetExceeded.code();
                    }
                    let Ok(resp_len) = u32::try_from(resp.len()) else {
                        return HostCallError::BudgetExceeded.code();
                    };
                    if !write_u32(data, out_len_ptr, resp_len) {
                        return HOST_ERR_FAULT;
                    }
                    ctx.last_host_response = resp;
                    0
                }
                Err(err) => err.code(),
            }
        },
    )?;
    linker.func_wrap(
        HOST_MODULE,
        "host_read_response",
        move |mut c: Caller<'_, T>, dst_ptr: u32, dst_len: u32| -> i32 {
            let Some(mem) = memory(&mut c) else {
                return HOST_ERR_FAULT;
            };
            let (data, state) = mem.data_and_store_mut(&mut c);
            let ctx = get(state);
            if dst_len as usize != ctx.last_host_response.len() {
                return HostCallError::InvalidArgument.code();
            }
            let bytes = std::mem::take(&mut ctx.last_host_response);
            if !write_bytes(data, dst_ptr, &bytes) {
                return HOST_ERR_FAULT;
            }
            0
        },
    )?;
    Ok(())
}

fn zero_pair<T>(c: &mut Caller<'_, T>, a: u32, b: u32) -> i32 {
    let Some(mem) = memory(c) else {
        return ERRNO_FAULT;
    };
    let data = mem.data_mut(c);
    if write_u32(data, a, 0) && write_u32(data, b, 0) {
        ERRNO_SUCCESS
    } else {
        ERRNO_FAULT
    }
}

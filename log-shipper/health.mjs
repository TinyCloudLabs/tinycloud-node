/**
 * TC-4464: the node's once-a-minute health lines (tinycloud-node-server/src/node_health.rs, target
 * `tinycloud::node_health`, info). `node health` carries process CPU and RSS, the tokio runtime, the requests in
 * flight and the main database pool; `node job health` carries one background job's passes. Each ships as an
 * individual event with exactly these integer fields, or not at all. Both are fixed-rate: no cap or reducer.
 * The counter lists are one-line JSON arrays: the node's tests read them to check it logs exactly these fields.
 */
export const NODE_HEALTH_TARGET = 'tinycloud::node_health';
export const NODE_HEALTH_EVENT = 'node_health';
export const NODE_HEALTH_MESSAGE = 'node health';
export const NODE_HEALTH_COUNTERS = Object.freeze(["interval_ms", "cpu_user_ms", "cpu_sys_ms", "rss_bytes", "tokio_workers", "tokio_tasks", "tokio_global_queue", "tokio_busy_ms", "in_flight", "in_flight_max", "pool_max", "pool_size", "pool_idle", "pool_in_use", "pool_waiting", "pool_acquired", "pool_timed_out", "pool_cancelled", "pool_failed", "pool_wait_total_ms", "pool_wait_max_ms"]);
export const NODE_JOB_EVENT = 'node_job_health';
export const NODE_JOB_MESSAGE = 'node job health';
export const NODE_JOB_COUNTERS = Object.freeze(["runs", "failures", "last_ms", "max_ms", "running_ms"]);
// TC-4519: the guest host's CPU split and run queue, one third line a minute. A separate line, so `node health` keeps its
// shape: an older node still ships its health line under this config, and this line is dropped by an older config.
export const NODE_HOST_EVENT = 'node_host_health';
export const NODE_HOST_MESSAGE = 'node host health';
export const NODE_HOST_COUNTERS = Object.freeze(["interval_ms", "host_cpus", "host_cpu_user_permille", "host_cpu_system_permille", "host_cpu_iowait_permille", "host_cpu_steal_permille", "host_cpu_idle_permille", "host_procs_running", "host_procs_blocked", "proc_threads"]);

/**
 * The retention sweep's one summary line per sweep (tinycloud-node-server/src/lib.rs, target
 * `tinycloud::retention_sweep`): info, or warn when a step failed. It carries the sweep's wall time and, for each step
 * in the order it runs, the step's wall time, the rows it deleted and how it ended (`skipped` when the step is not
 * configured). `delegation_set_aside` counts the delegation families the sweep put off because their deletion reached its
 * time limit. Aggregate counts, durations and fixed outcomes only. One line per sweep (every 5 minutes): no cap or
 * reducer. The lists are one-line JSON arrays: the node's tests read them to check it logs exactly these fields.
 */
export const RETENTION_SWEEP_LOG_TARGET = 'tinycloud::retention_sweep';
export const RETENTION_SWEEP_SUMMARY_EVENT = 'retention_sweep_summary';
export const RETENTION_SWEEP_SUMMARY_MESSAGE = 'retention sweep summary';
export const RETENTION_SWEEP_STEPS = Object.freeze(["hook_delivered", "hook_dead_letter", "signed_ticket", "parent_edge", "read_invocation", "delegation"]);
export const RETENTION_SWEEP_OUTCOMES = Object.freeze(["ok", "failed", "skipped"]);
export const RETENTION_SWEEP_COUNTERS = Object.freeze(["elapsed_ms", "hook_delivered_ms", "hook_delivered_deleted", "hook_dead_letter_ms", "hook_dead_letter_deleted", "signed_ticket_ms", "signed_ticket_deleted", "parent_edge_ms", "parent_edge_deleted", "read_invocation_ms", "read_invocation_deleted", "delegation_ms", "delegation_deleted", "delegation_set_aside"]);
export const RETENTION_SWEEP_OUTCOME_FIELDS = Object.freeze(["hook_delivered_outcome", "hook_dead_letter_outcome", "signed_ticket_outcome", "parent_edge_outcome", "read_invocation_outcome", "delegation_outcome"]);

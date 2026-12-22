import { readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { resolve } from 'node:path';
import { vectorTests, requestProfileTests } from '../log-shipper/cases.mjs';
import { CAPPED_CLASSES, CAP_WINDOW_SECONDS } from '../log-shipper/budget.mjs';
import { LEDGER_EVENTS, LEDGER_ERROR_KINDS, LEDGER_TARGETS, LEDGER_START_EVENT, LEDGER_START_TARGET, LEDGER_START_MESSAGE, LEDGER_START_FAILED_MESSAGE, LEDGER_START_FILES, LEDGER_START_COUNTERS, LEDGER_BACKUP_TARGET, LEDGER_BACKUP_SUCCEEDED_EVENT, LEDGER_BACKUP_FAILED_EVENT, LEDGER_BACKUP_EVENTS, LEDGER_BACKUP_SUCCEEDED_MESSAGE, LEDGER_BACKUP_FAILED_MESSAGE, LEDGER_BACKUP_REASONS, LEDGER_BACKUP_ERROR_KINDS, LEDGER_BACKUP_COUNTERS } from '../log-shipper/ledger.mjs';
import { NODE_HEALTH_TARGET, NODE_HEALTH_EVENT, NODE_HEALTH_MESSAGE, NODE_HEALTH_COUNTERS, NODE_JOB_EVENT, NODE_JOB_MESSAGE, NODE_JOB_COUNTERS, NODE_HOST_EVENT, NODE_HOST_MESSAGE, NODE_HOST_COUNTERS } from '../log-shipper/health.mjs';
import { RETENTION_ARCHIVE_LOG_TARGET, RETENTION_ARCHIVE_FAILED_EVENT, RETENTION_ARCHIVE_FAILED_MESSAGE, RETENTION_ARCHIVE_ERROR_CLASSES } from '../log-shipper/retention-archive.mjs';
import { RETENTION_SWEEP_LOG_TARGET, RETENTION_SWEEP_SUMMARY_EVENT, RETENTION_SWEEP_SUMMARY_MESSAGE, RETENTION_SWEEP_OUTCOMES, RETENTION_SWEEP_COUNTERS, RETENTION_SWEEP_OUTCOME_FIELDS } from '../log-shipper/retention-sweep.mjs';

const root = fileURLToPath(new URL('../', import.meta.url));
const load = name => JSON.parse(readFileSync(resolve(root, 'log-shipper', name), 'utf8'));
export const nodeImage = 'ghcr.io/tinycloudlabs/tinycloud-node@sha256:4bdae4fc232d886bb56bfbce4ec62ed4b8fb4e1369a01f6afb73d06dd68c188f';
export const ingressImage = 'ghcr.io/tinycloudlabs/tinycloud-node-ingress@sha256:646b24738b6695966730d681ceda963e4a0f52659754847a8783523424010cda';
export const vectorImage = 'timberio/vector:0.59.0-alpine@sha256:0e36bc2a290039e9b6a5e92f04bd2f133223506f72d09682c1df16c015172b7a';
export const cloudflaredImage = 'cloudflare/cloudflared:2026.11.2@sha256:55c7e3e8d89d5e8d20b75a82f3602cbf98e06db406e73e282073cfdc5a9a3af6';
const remap = (inputs, source, options = {}) => ({ type: 'remap', inputs, source, drop_on_error: true, drop_on_abort: true, ...options });
const status4xx = '((int(.status) ?? 0) >= 400 && (int(.status) ?? 0) < 500)';
const status5xx = '(int(.status) ?? 0) >= 500';
const capName = name => `cap_${name}`;
/**
 * TC-1843: per-window cap on one class. Vector 0.59.0's `throttle` has no dropped output (no `reroute_dropped`), so the
 * count of held-back events is unavailable to a throttle. This `lua` transform keeps two counters per window: the first
 * `cap` events of each window pass unchanged, the rest are counted and discarded, and when the window ends a timer emits
 * one `errors_dropped` event (only if something was dropped) with the class, the count and the window length. The event is
 * built from literals and the integer counter; nothing from a dropped event is read. Vector starts a Lua transform's
 * timers when its first event arrives and the first tick fires at once, so `flush` ignores that tick: every window then
 * runs the full CAP_WINDOW_SECONDS from the first event (or the previous tick) and holds at most `cap` events.
 */
const capTransform = (name, cap) => ({
  type: 'lua', version: '2', inputs: [`event_route.${name}`],
  hooks: { process: 'process' }, timers: [{ interval_seconds: CAP_WINDOW_SECONDS, handler: 'flush' }],
  source: `local class = ${JSON.stringify(name)}
local cap = ${cap}
local passed = 0
local dropped = 0
local ticks = 0
function process(event, emit)
  if passed < cap then
    passed = passed + 1
    emit(event)
  else
    dropped = dropped + 1
  end
end
function flush(emit)
  ticks = ticks + 1
  if ticks == 1 then return end
  if dropped > 0 then
    emit({log = {ts = os.date("!%Y-%m-%dT%H:%M:%S.000Z"), level = "warn", event = "node_warning", svc = "api", event_code = "errors_dropped", class = class, dropped = dropped, window_s = ${CAP_WINDOW_SECONDS}}})
  end
  passed = 0
  dropped = 0
end`,
});
const aliases = {
  '/attestation?<nonce>': '/attestation',
  '/.well-known/encryption/network/<name>?<query..>': '/.well-known/encryption/network/<name>',
  '/hooks/events?<ticket>': '/hooks/events',
  '/hooks/webhooks?<query..>': '/hooks/webhooks',
  '/public/<space_id>/kv?<prefix>': '/public/<space_id>/kv',
};

/** Compile one boundary for native tests, hosted Docker proof, and compose. */
export function buildConfig({ sinkUri = 'https://s2795437.us-west-2a.betterstackdata.com/', dataDir = '/var/lib/vector', sourceAddress = '0.0.0.0:12201', token, profile = 'errors_slow', slowThresholdUs = 1000000, runtimeProfile = false } = {}) {
  if (!['errors_slow', 'all_requests'].includes(profile)) throw new TypeError('invalid logship profile');
  if (!Number.isSafeInteger(slowThresholdUs) || slowThresholdUs < 0) throw new TypeError('invalid logship slow threshold');
  if (typeof runtimeProfile !== 'boolean') throw new TypeError('invalid runtime profile choice');
  const profileExpression = runtimeProfile ? '"${TINYCLOUD_LOGSHIP_PROFILE}"' : JSON.stringify(profile);
  const schema = load('fields.json').services['tinycloud-node'];
  const diagnostics = load('diagnostics.json');
  let sanitize = readFileSync(resolve(root, 'log-shipper/sanitize.vrl'), 'utf8')
    .replaceAll('__METHODS__', JSON.stringify(schema.fields.method.values))
    .replaceAll('__ROUTES__', JSON.stringify(schema.fields.route.values))
    .replaceAll('__DB_FAILURE_CODES__', JSON.stringify(schema.fields.code.values))
    .replaceAll('__DB_FAILURE_SERVICES__', JSON.stringify(schema.fields.service.values))
    .replaceAll('__DB_FAILURE_KINDS__', JSON.stringify(schema.fields.failure_kind.values))
    .replaceAll('__STORAGE_STORES__', JSON.stringify(schema.fields.store.values))
    .replaceAll('__ERROR_CODES__', JSON.stringify(schema.fields.error_code.values))
    .replaceAll('__STMT_OPS__', JSON.stringify(schema.fields.slowest_stmt_op.values))
    .replaceAll('__STMT_TABLES__', JSON.stringify(schema.fields.slowest_stmt_table.values))
    .replaceAll('__LEDGER_EVENTS__', JSON.stringify(LEDGER_EVENTS))
    .replaceAll('__LEDGER_ERROR_KINDS__', JSON.stringify(LEDGER_ERROR_KINDS))
    .replaceAll('__LEDGER_TARGETS__', JSON.stringify(LEDGER_TARGETS))
    .replaceAll('__LEDGER_START_TARGET__', JSON.stringify(LEDGER_START_TARGET))
    .replaceAll('__LEDGER_START_EVENT__', JSON.stringify(LEDGER_START_EVENT))
    .replaceAll('__LEDGER_START_MESSAGE__', JSON.stringify(LEDGER_START_MESSAGE))
    .replaceAll('__LEDGER_START_FAILED_MESSAGE__', JSON.stringify(LEDGER_START_FAILED_MESSAGE))
    .replaceAll('__LEDGER_START_FILES__', JSON.stringify(LEDGER_START_FILES))
    .replaceAll('__LEDGER_START_COUNTERS__', JSON.stringify(LEDGER_START_COUNTERS))
    .replaceAll('__LEDGER_BACKUP_TARGET__', JSON.stringify(LEDGER_BACKUP_TARGET))
    .replaceAll('__LEDGER_BACKUP_SUCCEEDED_EVENT__', JSON.stringify(LEDGER_BACKUP_SUCCEEDED_EVENT))
    .replaceAll('__LEDGER_BACKUP_FAILED_EVENT__', JSON.stringify(LEDGER_BACKUP_FAILED_EVENT))
    .replaceAll('__LEDGER_BACKUP_SUCCEEDED_MESSAGE__', JSON.stringify(LEDGER_BACKUP_SUCCEEDED_MESSAGE))
    .replaceAll('__LEDGER_BACKUP_FAILED_MESSAGE__', JSON.stringify(LEDGER_BACKUP_FAILED_MESSAGE))
    .replaceAll('__LEDGER_BACKUP_REASONS__', JSON.stringify(LEDGER_BACKUP_REASONS))
    .replaceAll('__LEDGER_BACKUP_ERROR_KINDS__', JSON.stringify(LEDGER_BACKUP_ERROR_KINDS))
    .replaceAll('__LEDGER_BACKUP_COUNTERS__', JSON.stringify(LEDGER_BACKUP_COUNTERS))
    .replaceAll('__NODE_HEALTH_TARGET__', JSON.stringify(NODE_HEALTH_TARGET))
    .replaceAll('__NODE_HEALTH_EVENT__', JSON.stringify(NODE_HEALTH_EVENT))
    .replaceAll('__NODE_HEALTH_MESSAGE__', JSON.stringify(NODE_HEALTH_MESSAGE))
    .replaceAll('__NODE_HEALTH_COUNTERS__', JSON.stringify(NODE_HEALTH_COUNTERS))
    .replaceAll('__NODE_HOST_EVENT__', JSON.stringify(NODE_HOST_EVENT))
    .replaceAll('__NODE_HOST_MESSAGE__', JSON.stringify(NODE_HOST_MESSAGE))
    .replaceAll('__NODE_HOST_COUNTERS__', JSON.stringify(NODE_HOST_COUNTERS))
    .replaceAll('__NODE_JOB_EVENT__', JSON.stringify(NODE_JOB_EVENT))
    .replaceAll('__NODE_JOB_MESSAGE__', JSON.stringify(NODE_JOB_MESSAGE))
    .replaceAll('__NODE_JOB_COUNTERS__', JSON.stringify(NODE_JOB_COUNTERS))
    .replaceAll('__NODE_JOBS__', JSON.stringify(schema.fields.job.values))
    .replaceAll('__RETENTION_ARCHIVE_LOG_TARGET__', JSON.stringify(RETENTION_ARCHIVE_LOG_TARGET))
    .replaceAll('__RETENTION_ARCHIVE_FAILED_EVENT__', JSON.stringify(RETENTION_ARCHIVE_FAILED_EVENT))
    .replaceAll('__RETENTION_ARCHIVE_FAILED_MESSAGE__', JSON.stringify(RETENTION_ARCHIVE_FAILED_MESSAGE))
    .replaceAll('__RETENTION_ARCHIVE_ERROR_CLASSES__', JSON.stringify(RETENTION_ARCHIVE_ERROR_CLASSES))
    .replaceAll('__RETENTION_SWEEP_LOG_TARGET__', JSON.stringify(RETENTION_SWEEP_LOG_TARGET))
    .replaceAll('__RETENTION_SWEEP_SUMMARY_EVENT__', JSON.stringify(RETENTION_SWEEP_SUMMARY_EVENT))
    .replaceAll('__RETENTION_SWEEP_SUMMARY_MESSAGE__', JSON.stringify(RETENTION_SWEEP_SUMMARY_MESSAGE))
    .replaceAll('__RETENTION_SWEEP_OUTCOMES__', JSON.stringify(RETENTION_SWEEP_OUTCOMES))
    .replaceAll('__RETENTION_SWEEP_COUNTERS__', JSON.stringify(RETENTION_SWEEP_COUNTERS))
    .replaceAll('__RETENTION_SWEEP_OUTCOME_FIELDS__', JSON.stringify(RETENTION_SWEEP_OUTCOME_FIELDS))
    .replace('__ROUTE_ALIASES__', JSON.stringify(aliases))
    .replace('__BOOT_REINDEX_CODES__', JSON.stringify(diagnostics.boot_reindex))
    .replace('__SCOPED_DIAGNOSTICS__', diagnostics.scoped.map(({ target, message, prefix, code }) => {
      const match = message === undefined ? `starts_with(msg, ${JSON.stringify(prefix)})` : `msg == ${JSON.stringify(message)}`;
      return `if level == "warn" && target == ${JSON.stringify(target)} && ${match} { code = ${JSON.stringify(code)} }`;
    }).join('\n'))
    .replace('__DIAGNOSTICS__', JSON.stringify(diagnostics.exact))
    .replace('__EVENT_DIAGNOSTICS__', JSON.stringify(diagnostics.event))
    .replace('__PREFIX_DIAGNOSTICS__', Object.entries(diagnostics.prefix).sort(([a], [b]) => a.length - b.length).map(([prefix, code]) => `if starts_with(msg, ${JSON.stringify(prefix)}) { code = ${JSON.stringify(code)} }`).join('\n'));
  const config = {
    data_dir: dataDir,
    sources: { gelf_in: {
      type: 'socket', mode: 'udp', address: sourceAddress, max_length: 262144, receive_buffer_bytes: 8388608,
      framing: { method: 'chunked_gelf', chunked_gelf: { decompression: 'Auto' } }, decoding: { codec: 'bytes' },
    } },
    transforms: {
      // Parse GELF ourselves: native decoder errors can echo malformed values.
      gelf_envelope: remap(['gelf_in'], `packet = string(.message) ?? ""
if length(packet) > 262144 {
  . = {"reason": "oversized"}
} else {
  outer, err = parse_json(packet)
  if err != null || !is_object(outer) || (outer.version != "1.1" && outer.version != "1.0") {
    . = {"reason": "malformed_envelope"}
  } else if exists(outer.partial_message) || exists(outer._partial_message) {
    . = {"reason": "partial"}
  } else {
    label = get(outer, ["_tc.logship"]) ?? null
    . = {"_tc.logship": label, "message": outer.short_message}
  }
}`),
      logship_gate: remap(['gelf_envelope'], `if exists(.reason) {
  . = {"reason": .reason}
} else {
label = string(get(., ["_tc.logship"]) ?? null) ?? ""
raw = .message
reason = ""
if label == "" { reason = "unlabelled" }
else if !includes(["tinycloud-node", "tinycloud-ingress"], label) { reason = "unexpected_label" }
else if exists(.partial_message) { reason = "partial" }
else if !is_string(raw) { reason = "malformed_envelope" }
else if length(string!(raw)) > 65536 { reason = "oversized" }
if reason != "" {
  . = {"reason": reason}
} else {
  parsed, err = parse_json(string!(raw))
  if err != null || !is_object(parsed) { . = {"reason": "non_json"} }
  else if exists(parsed.partial_message) { . = {"reason": "partial"} }
  else {
    target = string(parsed.target) ?? ""
    level = downcase(string(parsed.level) ?? "")
    gate_fields = object(parsed.fields) ?? {}
    gate_event = string(gate_fields.event) ?? ""
    if label == "tinycloud-node" && !includes(["warn", "error"], level) && target != "tinycloud" && !starts_with(target, "tinycloud::") && target != "tinycloud_core" && !starts_with(target, "tinycloud_core::") {
      . = {"reason": "unknown_target"}
    } else if label == "tinycloud-node" && !includes(["warn", "error"], level) && !((target == "tinycloud::request" || target == "tinycloud::disk_headroom" || target == ${JSON.stringify(NODE_HEALTH_TARGET)} || target == "tinycloud_core::models::delegation_mode" || (target == ${JSON.stringify(LEDGER_START_TARGET)} && gate_event == ${JSON.stringify(LEDGER_START_EVENT)}) || (target == ${JSON.stringify(LEDGER_BACKUP_TARGET)} && gate_event == ${JSON.stringify(LEDGER_BACKUP_SUCCEEDED_EVENT)}) || (target == ${JSON.stringify(RETENTION_SWEEP_LOG_TARGET)} && gate_event == ${JSON.stringify(RETENTION_SWEEP_SUMMARY_EVENT)})) && level == "info") {
      . = {"reason": "filtered_level"}
    } else { . = {"label": label, "parsed": parsed} }
  }
}
}`),
      gate_route: { type: 'route', inputs: ['logship_gate'], route: { candidate: 'exists(.parsed)', rejected: 'exists(.reason)' } },
      allowlist: remap(['gate_route.candidate'], sanitize, { reroute_dropped: true }),
      gate_counts: remap(['gate_route.rejected', 'gate_route._unmatched', 'allowlist.dropped', 'event_route._unmatched'], `reason = .reason
if !includes(${JSON.stringify(schema.fields.reason.values)}, reason) { reason = "invalid_fields" }
. = {"reason": reason, "count": 1}`),
      gate_reduce: { type: 'reduce', inputs: ['gate_counts'], group_by: ['reason'], end_every_period_ms: 60000, expire_after_ms: 75000, flush_period_ms: 1000, merge_strategies: { count: 'sum' } },
      gate_output: remap(['gate_reduce'], `. = {"ts": format_timestamp!(now(), format: "%Y-%m-%dT%H:%M:%S%.3fZ"), "level": "warn", "event": "logship_gate_summary_total", "svc": "logship", "reason": .reason, "count": .count}`),
      request_profile: { type: 'filter', inputs: ['allowlist'], condition: `${profileExpression} == "all_requests" || includes(${JSON.stringify(['node_warning', 'node_error', 'node_storage_headroom', 'delegation_mode_boot_reindex', ...LEDGER_EVENTS, LEDGER_START_EVENT, ...LEDGER_BACKUP_EVENTS, RETENTION_ARCHIVE_FAILED_EVENT, NODE_HEALTH_EVENT, NODE_JOB_EVENT, NODE_HOST_EVENT, RETENTION_SWEEP_SUMMARY_EVENT])}, .event) || (int(.status) ?? 0) >= 400 || (.event == "node_request" && (int(.latency_us) ?? 0) > ${slowThresholdUs}) || (.event == "ingress_request" && (to_float(.request_time_seconds) ?? 0.0) > ${(slowThresholdUs / 1000000).toFixed(6)})` },
      // The 5xx diagnostic (TC-1840) is an individual event: it bypasses the count reducer, which would drop its fields.
      // The five capped classes (TC-1843) each have their own route; request events below status 400 (slow 1xx-3xx
      // requests, and every request under all_requests) stay on `request`, unsampled.
      event_route: { type: 'route', inputs: ['request_profile'], route: {
        request: `(.event == "node_request" || .event == "ingress_request") && !(${status4xx}) && !(${status5xx})`,
        node_request_5xx: `.event == "node_request" && ${status5xx}`,
        ingress_request_5xx: `.event == "ingress_request" && ${status5xx}`,
        node_request_4xx: `.event == "node_request" && ${status4xx}`,
        ingress_request_4xx: `.event == "ingress_request" && ${status4xx}`,
        db_failure_5xx: '.event == "node_warning" && .event_code == "db_failure_5xx"',
        // TC-2917: the disk headroom event ships as is: two per 5 minutes, no cap or reducer.
        storage_headroom: '.event == "node_storage_headroom"',
        delegation_mode_boot_reindex: '.event == "delegation_mode_boot_reindex"',
        // TC-3284: the deletion ledger's error events ship as is: at most one of each per process, no cap or reducer.
        deletion_ledger: `includes(${JSON.stringify(LEDGER_EVENTS)}, .event)`,
        // TC-4177: the deletion ledger's one start line ships as is: once per process, no cap or reducer.
        deletion_ledger_start: `.event == ${JSON.stringify(LEDGER_START_EVENT)}`,
        // Durable deletion-ledger backup events ship as individual events without caps or reducers.
        deletion_ledger_backup: `includes(${JSON.stringify(LEDGER_BACKUP_EVENTS)}, .event)`,
        // Option B read-audit archive failures ship with bounded low-cardinality error_class without caps or reducers.
        retention_archive: `.event == ${JSON.stringify(RETENTION_ARCHIVE_FAILED_EVENT)}`,
        // TC-4464: the node's health lines ship as is: one plus one per started job (six at most) a minute, no cap or reducer.
        // The retention sweep summary (one per sweep, every 5 minutes) is a background job's line and ships the same way.
        node_health: `includes(${JSON.stringify([NODE_HEALTH_EVENT, NODE_JOB_EVENT, NODE_HOST_EVENT, RETENTION_SWEEP_SUMMARY_EVENT])}, .event)`,
        diagnostic: '(.event == "node_warning" && .event_code != "db_failure_5xx") || .event == "node_error"',
      } },
      ...Object.fromEntries(Object.entries(CAPPED_CLASSES).map(([name, { capPerMinute }]) => [capName(name), capTransform(name, capPerMinute)])),
      diagnostic_reduce: { type: 'reduce', inputs: ['event_route.diagnostic'], group_by: ['event', 'event_code', 'level', 'svc'], end_every_period_ms: 60000, expire_after_ms: 75000, flush_period_ms: 1000, merge_strategies: { event_count: 'sum', ts: 'discard' } },
      diagnostic_output: remap(['diagnostic_reduce'], `. = {"ts": format_timestamp!(now(), format: "%Y-%m-%dT%H:%M:%S%.3fZ"), "level": .level, "event": .event, "svc": "api", "event_code": .event_code, "event_count": .event_count}`),
    },
    sinks: { betterstack: {
      type: 'http', inputs: ['event_route.request', 'event_route.storage_headroom', 'event_route.delegation_mode_boot_reindex', 'event_route.deletion_ledger', 'event_route.deletion_ledger_start', 'event_route.deletion_ledger_backup', 'event_route.retention_archive', 'event_route.node_health', ...Object.keys(CAPPED_CLASSES).map(capName), 'diagnostic_output', 'gate_output'], method: 'post', uri: sinkUri,
      encoding: { codec: 'json' }, framing: { method: 'newline_delimited' }, compression: 'gzip',
      auth: { strategy: 'bearer', token: token ?? 'SECRET[bs.bs_token]' },
      batch: { max_bytes: 262144, timeout_secs: 1 },
      buffer: { type: 'memory', max_events: 1000, when_full: 'block' },
      request: { timeout_secs: 10, retry_max_duration_secs: 300 },
      healthcheck: { enabled: false },
    } },
  };
  if (token === undefined) config.secret = { bs: { type: 'directory', path: `${dataDir}/secrets`, remove_trailing_whitespace: true } };
  return config;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const [command, output, option, profileOption] = process.argv.slice(2);
  if (!['render-vector', 'render-tests'].includes(command) || !output) throw new Error('usage: tc959-logship.mjs render-tests OUTPUT [PROFILE] | render-vector OUTPUT [LOCAL_SINK_URI] [PROFILE]');
  const profile = (command === 'render-tests' ? option : profileOption) ?? 'errors_slow';
  const sinkUri = command === 'render-vector' ? option : undefined;
  const config = buildConfig({ profile, ...(sinkUri ? { sinkUri, token: 'tc959-synthetic-only' } : {}) });
  if (command === 'render-tests') {
    delete config.secret;
    // Same inputs as the real sink: dropping a route from the real sink must not stay green here.
    config.sinks = { discard: { type: 'blackhole', inputs: [...config.sinks.betterstack.inputs] } };
    config.tests = [...vectorTests, ...requestProfileTests(profile)];
  }
  writeFileSync(output, JSON.stringify(config, null, 2) + '\n');
}

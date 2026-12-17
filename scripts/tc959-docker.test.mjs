import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { parseArgs, assertCapture, resourceNames } from './tc959-docker.mjs';
import { assertHostedRunner, cleanupOwnedResources, burstEvidence, assertHealthyBurst, progressEvidence, assertServiceParity, assertLogshipNetwork, composeRuntimeValues, socketEvidence, hostUdpEvidence, numericMetrics, diagnosticCounts, assertProductionComposeNoSsh, assertThresholdMemberCompose } from './tc959-compose-proof.mjs';

const request = { ts: '2026-10-16T12:00:00.000Z', level: 'info', event: 'node_request', svc: 'api', method: 'GET', route: '/healthz', status: 200, latency_us: 12 };
const ingress = { ...request, event: 'ingress_request', svc: 'ingress', request_time_seconds: 0.001 };
delete ingress.latency_us;

test('Docker requires an explicit disposable hosted CI opt in', () => {
  assert.throws(() => parseArgs([]));
  assert.throws(() => parseArgs(['--go', '--unknown']));
  assert.throws(() => parseArgs(['--go']));
  assert.equal(parseArgs(['--go', '--ci']).ci, true);
});

test('the executable CI entry point refuses local execution without invoking Docker or leaking environment', () => {
  const child = spawnSync(process.execPath, [fileURLToPath(new URL('./tc959-docker.mjs', import.meta.url)), '--go', '--ci'], { encoding: 'utf8', timeout: 5000, env: { PATH: '/nonexistent', BETTERSTACK_SOURCE_TOKEN: 'TC959_SYNTHETIC_NOT_TO_PRINT' } });
  assert.equal(child.status, 1);
  assert.deepEqual(JSON.parse(child.stdout), { status: 'failed', phase: 'preflight', code: 'disposable_hosted_runner_required' });
  assert.equal(child.stderr, '');
  assert.equal(child.stdout.includes('TC959_SYNTHETIC'), false);
});

test('all resource names carry the owner and unique run', () => {
  const names = resourceNames('abc123');
  assert.equal(new Set(Object.values(names)).size, Object.keys(names).length);
  assert.ok(Object.values(names).every(name => name.startsWith('tc959-n0-abc123-')));
});

test('capture rejects unsafe values even when all request positive controls are present', () => {
  const baseline = [request, { ...request, route: '/version' }, { ...request, method: 'POST', route: '/invoke', status: 401 }, ingress];
  assert.doesNotThrow(() => assertCapture(baseline));
  assert.doesNotThrow(() => assertCapture([request])); // errors_slow intentionally excludes fast healthy controls.
  for (const poison of [{ authorization: 'synthetic-bearer' }, { route: '/raw-secret' }, { latency_us: -1 }, { status: 999 }, { extra: 'TC959_SYNTHETIC' }]) {
    assert.throws(() => assertCapture([{ ...request, ...poison }, ...baseline.slice(1)]));
  }
});

const goodId = 'a8098c1a-f86e-4b1f-92a7-4b50b53ec932';
test('capture accepts well-formed N2 correlation fields on node_request only', () => {
  const correlated = { ...request, request_id: goodId, request_id_replaced: false, account_hash: 'a'.repeat(64), space_hash: '0123456789abcdef'.repeat(4) };
  assert.doesNotThrow(() => assertCapture([correlated]));
  assert.doesNotThrow(() => assertCapture([{ ...request, request_id: goodId }])); // each key is optional
  for (const bad of [
    { request_id: 'anything' }, { request_id: goodId.toUpperCase() }, { request_id: `${goodId}0` }, { request_id: `x${goodId}` },
    { request_id_replaced: 'true' }, { account_hash: 'A'.repeat(64) }, { space_hash: 'a'.repeat(63) }, { space_hash: `${'a'.repeat(64)}f` },
    { account_hash: 'did:pkh:eip155:1:0xabc' }, { request_id: 7 },
  ]) {
    assert.throws(() => assertCapture([{ ...request, ...bad }]), JSON.stringify(bad));
  }
  // Never anywhere else: ingress rows, diagnostics and gate counters.
  const warning = { ts: request.ts, level: 'warn', event: 'node_warning', svc: 'api', event_code: 'unclassified', event_count: 1 };
  for (const key of ['request_id', 'request_id_replaced', 'account_hash', 'space_hash']) {
    const value = key === 'request_id' ? goodId : key === 'request_id_replaced' ? true : 'a'.repeat(64);
    assert.throws(() => assertCapture([{ ...ingress, [key]: value }]), `ingress ${key}`);
    assert.throws(() => assertCapture([{ ...warning, [key]: value }], { event_code: { values: ['unclassified'] } }), `warning ${key}`);
  }
});

// test-ruling: TC-3834 scripts/tc959-docker.test.mjs new test only (2026-11-24)
test('capture accepts a declared error_code on a 5xx node_request only (TC-3834)', () => {
  const fields = JSON.parse(readFileSync(new URL('../log-shipper/fields.json', import.meta.url), 'utf8')).services['tinycloud-node'].fields;
  const failed = { ...request, method: 'POST', route: '/invoke', status: 503, error_code: 'db_timeout' };
  assert.doesNotThrow(() => assertCapture([failed], fields));
  assert.doesNotThrow(() => assertCapture([{ ...failed, status: 500, error_code: 'internal' }], fields));
  for (const bad of [{ error_code: 'database timed out' }, { error_code: 'DB_TIMEOUT' }, { error_code: 7 }, { status: 404 }, { status: 200 }]) {
    assert.throws(() => assertCapture([{ ...failed, ...bad }], fields), JSON.stringify(bad));
  }
  assert.throws(() => assertCapture([{ ...ingress, status: 503, error_code: 'db_timeout' }], fields), 'ingress error_code');
});

test('capture accepts the individual 5xx diagnostic with exactly its eight typed fields (TC-1840)', () => {
  const fields = JSON.parse(readFileSync(new URL('../log-shipper/fields.json', import.meta.url), 'utf8')).services['tinycloud-node'].fields;
  const dbFailure = { ts: request.ts, level: 'warn', event: 'node_warning', svc: 'api', event_code: 'db_failure_5xx', status: 503, code: 'sql_busy', service: 'sql', route: '/invoke', elapsed_ms: 30001, failure_kind: 'lock_wait', write_may_have_applied: false, db_hash: 'a'.repeat(64) };
  assert.doesNotThrow(() => assertCapture([dbFailure], fields));
  const { db_hash, ...withoutDatabase } = dbFailure;
  assert.doesNotThrow(() => assertCapture([withoutDatabase], fields)); // db_hash is optional
  for (const bad of [
    { event_count: 1 }, { message: 'TC959_SYNTHETIC' }, { sql: 'select 1' }, { status: 200 }, { status: 503.5 }, { code: 'sql_busy ' }, { service: 'postgres' },
    { route: '/raw-secret' }, { elapsed_ms: -1 }, { elapsed_ms: '1' }, { failure_kind: 'timeout' }, { write_may_have_applied: 'false' },
    { db_hash: 'A'.repeat(64) }, { db_hash: 'a'.repeat(63) }, { db_hash: `${'a'.repeat(64)}\n` }, { db_hash: 'notes.db' }, { db_hash: null },
  ]) {
    assert.throws(() => assertCapture([{ ...dbFailure, ...bad }], fields), JSON.stringify(bad));
  }
  assert.throws(() => assertCapture([{ ...withoutDatabase, level: 'error' }], fields));
  assert.throws(() => assertCapture([{ ...ingress, event_code: 'db_failure_5xx' }], fields));
});

test('capture accepts the dropped-count event with exactly class, dropped and window_s and rejects anything else (TC-1843)', () => {
  const fields = JSON.parse(readFileSync(new URL('../log-shipper/fields.json', import.meta.url), 'utf8')).services['tinycloud-node'].fields;
  const dropped = { ts: request.ts, level: 'warn', event: 'node_warning', svc: 'api', event_code: 'errors_dropped', class: 'node_request_5xx', dropped: 7, window_s: 60 };
  assert.doesNotThrow(() => assertCapture([dropped], fields));
  for (const cls of ['db_failure_5xx', 'node_request_5xx', 'ingress_request_5xx', 'node_request_4xx', 'ingress_request_4xx']) assert.doesNotThrow(() => assertCapture([{ ...dropped, class: cls }], fields));
  assert.doesNotThrow(() => assertCapture([{ ...dropped, dropped: Number.MAX_SAFE_INTEGER }], fields));
  for (const bad of [
    { event_count: 1 }, { message: 'TC959_SYNTHETIC' }, { sql: 'select 1' }, { route: '/invoke' }, { status: 503 }, { db_hash: 'a'.repeat(64) },
    { class: 'node_request_3xx' }, { class: 'db_failure_4xx' }, { class: 'request_4xx' }, { class: 'NODE_REQUEST_4XX' }, { class: 'unclassified' }, { class: '' }, { class: 'node_request_5xx ' }, { class: null },
    { dropped: 0 }, { dropped: -1 }, { dropped: 1.5 }, { dropped: '7' }, { dropped: null }, { dropped: Number.MAX_SAFE_INTEGER + 1 },
    { window_s: 0 }, { window_s: 59 }, { window_s: 61 }, { window_s: '60' }, { window_s: null },
    { level: 'error' }, { level: 'info' }, { svc: 'ingress' }, { event: 'node_error' },
  ]) {
    assert.throws(() => assertCapture([{ ...dropped, ...bad }], fields), JSON.stringify(bad));
  }
  for (const key of ['class', 'dropped', 'window_s']) {
    const { [key]: removed, ...partial } = dropped;
    assert.throws(() => assertCapture([partial], fields), `missing ${key}`);
  }
  assert.throws(() => assertCapture([{ ...ingress, event_code: 'errors_dropped' }], fields));
});

const hosted = { GITHUB_ACTIONS: 'true', RUNNER_ENVIRONMENT: 'github-hosted', RUNNER_OS: 'Linux', GITHUB_RUN_ID: '12345', GITHUB_RUN_ATTEMPT: '1', RUNNER_TEMP: '/home/runner/work/_temp' };
test('CI guard rejects local and self-hosted Docker before any daemon operation', () => {
  assert.doesNotThrow(() => assertHostedRunner(hosted));
  for (const patch of [{ GITHUB_ACTIONS: undefined }, { RUNNER_ENVIRONMENT: 'self-hosted' }, { RUNNER_OS: 'macOS' }, { GITHUB_RUN_ID: '' }, { GITHUB_RUN_ATTEMPT: '' }, { RUNNER_TEMP: '/tmp/local' }]) {
    assert.throws(() => assertHostedRunner({ ...hosted, ...patch }));
  }
});

test('cleanup validates the entire ownership boundary before deleting anything', () => {
  const owned = (kind, name) => ({ kind, name, labels: { 'tc959.owner': 'tc959-n0', 'tc959-n0': 'run1' } });
  const resources = [owned('container', 'tc959-n0-run1-node'), owned('network', 'tc959-n0-run1-logship'), owned('volume', 'tc959-n0-run1-data')];
  const removed = [];
  assert.deepEqual(cleanupOwnedResources(resources, value => removed.push(value.name), 'run1'), { containers: 1, networks: 1, volumes: 1 });
  assert.equal(removed.length, 3);
  for (const poison of [
    { ...resources[0], labels: { 'tc959.owner': 'someone-else', 'tc959-n0': 'run1' } },
    { ...resources[0], labels: { 'tc959.owner': 'tc959-n0', 'tc959-n0': 'other-run' } },
    { ...resources[0], name: 'production-node' },
    { ...resources[0], kind: 'image' },
  ]) {
    let calls = 0;
    assert.throws(() => cleanupOwnedResources([...resources, poison], () => calls++, 'run1'));
    assert.equal(calls, 0, 'foreign resources must never be deleted, even after an owned item');
  }
});

test('healthy burst requires its exact distinct set, not a compensating duplicate or a fast success', () => {
  const events = Array.from({ length: 500 }, (_, index) => ({ ...request, status: 200, latency_us: 9000000 + index }));
  assert.deepEqual(burstEvidence(events, 9000000, 500), { expected: 500, received: 500, unique: 500, missing: [], duplicates: [] });
  assert.doesNotThrow(() => assertHealthyBurst(events, 9000000, 500, 500));
  assert.throws(() => assertHealthyBurst(events, 9000000, 500, 499));
  const compensated = [...events.slice(1), events[1], { ...request, latency_us: 8000000 }];
  const evidence = burstEvidence(compensated, 9000000, 500);
  assert.equal(evidence.received, 500);
  assert.deepEqual(evidence.missing, [9000000]);
  assert.deepEqual(evidence.duplicates, [{ marker: 9000001, count: 2 }]);
  assert.throws(() => assertHealthyBurst(compensated, 9000000, 500, 500));
  assert.throws(() => assertHealthyBurst(events.slice(1), 9000000, 500, 500));
  assert.equal(burstEvidence([{ ...request, latency_us: 8000000 }], 9000000, 500).received, 0);
  for (const status of [429, 503]) assert.equal(burstEvidence([{ ...events[0], status }], 9000000, 500).received, 0, `a capped ${status} is not burst evidence`);
});

test('timed per-hop evidence distinguishes continued drainage from an observed plateau', () => {
  const sample = (elapsed_ms, source, gate, admitted, sink, capture) => ({ elapsed_ms, source, gate, admitted, sink, capture });
  const first = sample(0, 500, 500, 500, 200, 200);
  const later = sample(1000, 500, 500, 500, 300, 300);
  const evidence = progressEvidence([first, later, sample(2000, 500, 500, 500, 300, 300)]);
  assert.equal(evidence.plateau, false);
  assert.equal(evidence.deltas.capture, 100);
  assert.equal(evidence.latest.admitted, 500);
  assert.equal(evidence.plateaus.source, true);
  assert.equal(evidence.plateaus.capture, false);
  const burstStatic = [first, later, sample(2000, 500, 500, 500, 400, 400)].map(point => ({ ...point, burst_capture: 200 }));
  assert.equal(progressEvidence(burstStatic).burst_plateau, true, 'other captured controls must not hide a static burst subset');
  assert.equal(progressEvidence([later, sample(2000, 500, 500, 500, 300, 300), sample(3000, 500, 500, 500, 300, 300)]).plateau, true);
  assert.equal(progressEvidence([first]).plateau, false);
  assert.equal(progressEvidence([first, { ...later, sink: null }]).deltas.sink, null);
});

test('canonical Compose dollar escaping becomes runtime variables rather than shell PID expansion', () => {
  const runtime = composeRuntimeValues({
    environment: { TC959_VALUE: 'TC959_SYNTHETIC_$$literal' },
    entrypoint: ['/bin/sh', '-ec', 'printf "%s" "$$TC959_VALUE"'],
    config: JSON.stringify({ condition: '"$${TINYCLOUD_LOGSHIP_PROFILE}" == "all_requests"' }),
  });
  const child = spawnSync(runtime.entrypoint[0], runtime.entrypoint.slice(1), { env: runtime.environment, encoding: 'utf8' });
  assert.equal(child.status, 0);
  assert.equal(child.stdout, 'TC959_SYNTHETIC_$literal');
  assert.equal(JSON.parse(runtime.config).condition, '"${TINYCLOUD_LOGSHIP_PROFILE}" == "all_requests"');
});

test('normal bridge defaults cannot hide external, routed or host-changing network options', () => {
  assertLogshipNetwork({ name: 'synthetic_logship', driver: 'bridge' });
  assertLogshipNetwork({ name: 'synthetic_logship', driver: 'bridge', internal: false, external: false, attachable: false, enable_ipv4: true, enable_ipv6: false, driver_opts: {}, labels: {}, ipam: { driver: 'default', config: [], options: {} } });
  for (const poison of [{ driver: 'host' }, { internal: true }, { external: true }, { enable_ipv4: false }, { enable_ipv6: true }, { driver_opts: { 'com.docker.network.bridge.name': 'foreign' } }, { ipam: { config: [{ subnet: '10.0.0.0/8' }] } }, { unknown_option: true }]) {
    assert.throws(() => assertLogshipNetwork({ driver: 'bridge', ...poison }));
  }
});

test('actual container parity catches image, GELF option, isolation and resource drift', () => {
  const service = { image: 'example@sha256:abc', user: '10001:10001', read_only: true, init: true, cap_drop: ['ALL'], security_opt: ['no-new-privileges:true'], mem_limit: '67108864', memswap_limit: '67108864', cpus: 0.5, tmpfs: ['/var/lib/vector:rw,noexec,nosuid,size=8m,uid=10001,gid=10001,mode=0700'], labels: { 'tc.logship': 'tinycloud-node' }, logging: { driver: 'gelf', options: { 'gelf-address': 'udp://127.0.0.1:12201', mode: 'non-blocking', 'max-buffer-size': '4m', 'cache-disabled': 'true' } } };
  const inspect = { Config: { Image: service.image, User: service.user, Labels: service.labels }, HostConfig: { ReadonlyRootfs: true, Init: true, Privileged: false, CapDrop: ['ALL'], SecurityOpt: ['no-new-privileges:true'], Memory: 67108864, MemorySwap: 67108864, NanoCpus: 500000000, Tmpfs: { '/var/lib/vector': service.tmpfs[0].split(':')[1] }, LogConfig: { Type: 'gelf', Config: service.logging.options }, PortBindings: { '12201/udp': [{ HostIp: '127.0.0.1', HostPort: '12201' }] } }, NetworkSettings: { Networks: { 'tc959-n0-run1-logship': {} }, Ports: { '12201/udp': [{ HostIp: '127.0.0.1', HostPort: '12201' }] } } };
  const boundary = { networks: ['tc959-n0-run1-logship'], portBindings: inspect.HostConfig.PortBindings };
  assert.doesNotThrow(() => assertServiceParity(service, inspect, boundary));
  for (const poison of [
    { ...inspect, Config: { ...inspect.Config, Image: 'mutable:latest' } },
    { ...inspect, HostConfig: { ...inspect.HostConfig, LogConfig: { Type: 'json-file', Config: {} } } },
    { ...inspect, HostConfig: { ...inspect.HostConfig, Memory: 134217728 } },
    { ...inspect, HostConfig: { ...inspect.HostConfig, SecurityOpt: [] } },
    { ...inspect, NetworkSettings: { ...inspect.NetworkSettings, Networks: { bridge: {} } } },
    { ...inspect, HostConfig: { ...inspect.HostConfig, Tmpfs: {} } },
    { ...inspect, Mounts: [{ Type: 'bind', Source: '/var/run/docker.sock', Destination: '/var/run/docker.sock', RW: true }] },
    { ...inspect, Config: { ...inspect.Config, User: 'root' } },
    ...[{}, { '12201/udp': null }, { '12201/udp': [] }, { '12201/udp': [{ HostIp: '0.0.0.0', HostPort: '12201' }] }, { '12201/udp': [{ HostIp: '127.0.0.1', HostPort: '12202' }] }].map(Ports => ({ ...inspect, NetworkSettings: { ...inspect.NetworkSettings, Ports } })),
  ]) assert.throws(() => assertServiceParity(service, poison, boundary));
});

test('socket evidence measures effective receive buffer and drops rather than assuming requested bytes', () => {
  const observed = socketEvidence('UNCONN 0 0 0.0.0.0:12201 0.0.0.0:*\n skmem:(r0,rb425984,t0,tb212992,f0,w0,o0,bl0,d7)', '212992');
  assert.deepEqual(observed, { requested_receive_buffer_bytes: 8388608, rmem_max: 212992, effective_so_rcvbuf: 425984, socket_drops: 7 });
  assert.equal(socketEvidence('UNCONN 0 0 0.0.0.0:12201', 'private').effective_so_rcvbuf, null);
  assert.equal(socketEvidence('', '212992').socket_drops, null);
});

test('host UDP evidence sums drops on every host socket bound to the GELF port and reads kernel Udp counters by name', () => {
  const snmp = 'Udp: InDatagrams NoPorts InErrors OutDatagrams RcvbufErrors SndbufErrors InCsumErrors IgnoredMulti MemErrors\nUdp: 9100 3 66 9200 66 0 0 0 0\nUdpLite: InDatagrams NoPorts InErrors OutDatagrams RcvbufErrors SndbufErrors InCsumErrors IgnoredMulti MemErrors\nUdpLite: 1 1 1 1 1 1 0 0 0\n';
  const header = '  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops';
  const udp = `${header}\n  10: 0100007F:2FA9 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 4242 2 0000000000000000 66\n  11: 00000000:2FAA 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 4243 2 0000000000000000 900\n`;
  const udp6 = `${header}\n  12: 00000000000000000000000001000000:2FA9 00000000000000000000000000000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 4244 2 0000000000000000 4\n`;
  assert.deepEqual(hostUdpEvidence(snmp, [udp, udp6], 12201), { in_datagrams: 9100, in_errors: 66, rcvbuf_errors: 66, sndbuf_errors: 0, port_sockets: 2, port_drops: 70 });
  assert.deepEqual(hostUdpEvidence('', [header], 12201), { in_datagrams: null, in_errors: null, rcvbuf_errors: null, sndbuf_errors: null, port_sockets: 0, port_drops: null });
});

test('buffer and error diagnostics never expose raw metric labels or invent absent counters', () => {
  const observed = numericMetrics('vector_buffer_events{component_id="betterstack",secret="TC959_SYNTHETIC"} 17\nvector_component_errors_total{component_id="betterstack"} 2\nvector_component_discarded_events_total{component_id="betterstack"} 3\nvector_component_received_events_total{component_id="betterstack"} 500\nvector_buffer_byte_size{component_id="betterstack"} 1024');
  assert.equal(observed.buffer_events, 17);
  assert.equal(observed.component_errors_total, 2);
  assert.equal(observed.component_discarded_events_total, 3);
  assert.equal(observed.buffer_byte_size, 1024);
  assert.equal(JSON.stringify(observed).includes('TC959_SYNTHETIC'), false);
  assert.equal(numericMetrics('').buffer_events, null);
});

test('diagnostic acceptance sums aggregated occurrences instead of counting output rows', () => {
  const observed = diagnosticCounts([
    { event: 'node_warning', event_code: 'link_bind_invalid', event_count: 2 },
    { event: 'node_warning', event_code: 'unclassified', event_count: 1 },
    { event: 'node_error', event_code: 'share_native_kv_put_failed', event_count: 1 },
    { event: 'node_error', event_code: 'unclassified', event_count: 3 },
    { event: 'node_error', event_code: 'link_bind_invalid', event_count: 100 },
    { event: 'node_warning', event_code: 'unclassified', event_count: 'TC959_SYNTHETIC' },
    null,
  ]);
  assert.deepEqual(observed, { warn: 2, unclassified: 1, error: 1, dependency_error: 3, total: 107 });
  assert.equal(JSON.stringify(observed).includes('TC959_SYNTHETIC'), false);
});

// TC-2224: fixtures mirror the rendered `compose config --format json` shape;
// each case mutates a good render so the assertion can only pass exactly it.
function memberComposeFixture() {
  return {
    services: {
      tinycloud: {
        image: 'ghcr.io/tinycloudlabs/tinycloud-node@sha256:4bdae4fc232d886bb56bfbce4ec62ed4b8fb4e1369a01f6afb73d06dd68c188f',
        volumes: [
          { type: 'bind', source: '/var/run/dstack.sock', target: '/var/run/dstack.sock' },
          { type: 'volume', source: 'threshold-shares', target: '/var/lib/tinycloud/threshold' },
        ],
        environment: { TINYCLOUD_ENCRYPTION_NETWORK__THRESHOLD_SHARE_DIR: '/var/lib/tinycloud/threshold' },
      },
      postgres: {
        image: 'postgres:16',
        volumes: [{ type: 'volume', source: 'pgdata', target: '/var/lib/postgresql/data' }],
        environment: {},
      },
    },
    volumes: { pgdata: {}, 'threshold-shares': {} },
  };
}
function productionComposeFixture() {
  return {
    services: {
      tinycloud: {
        volumes: [
          { type: 'bind', source: '/var/run/dstack.sock', target: '/var/run/dstack.sock' },
          { type: 'volume', source: 'deletion-ledger', target: '/var/lib/tinycloud/ledger' },
        ],
        environment: {},
      },
      'dstack-ingress': { volumes: [], environment: {} },
      vector: { environment: {} },
    },
    volumes: { 'cert-data': {}, 'deletion-ledger': {} },
  };
}

test('the member compose mounts threshold-shares only in tinycloud at the share dir (TC-2224)', () => {
  assertThresholdMemberCompose(memberComposeFixture(), productionComposeFixture(), '');
});

test('a member compose with ssh-gateway is refused (TC-2224)', () => {
  const member = memberComposeFixture();
  member.services['ssh-gateway'] = { image: 'alpine/socat' };
  assert.throws(() => assertThresholdMemberCompose(member, productionComposeFixture(), ''), /member_ssh_gateway_forbidden/);
});

test('a member compose where another service mounts the share volume is refused (TC-2224)', () => {
  const member = memberComposeFixture();
  member.services.postgres.volumes.push({ type: 'volume', source: 'threshold-shares', target: '/var/lib/tinycloud/threshold' });
  assert.throws(() => assertThresholdMemberCompose(member, productionComposeFixture(), ''), /member_share_volume_mounted_in_postgres/);
});

test('a member compose where another service mounts the share path under a different name is refused (TC-2224)', () => {
  const member = memberComposeFixture();
  member.services.postgres.volumes.push({ type: 'volume', source: 'pgdata', target: '/var/lib/tinycloud/threshold' });
  assert.throws(() => assertThresholdMemberCompose(member, productionComposeFixture(), ''), /member_share_volume_mounted_in_postgres/);
});

test('a member compose without the share mount in tinycloud is refused (TC-2224)', () => {
  const member = memberComposeFixture();
  member.services.tinycloud.volumes = member.services.tinycloud.volumes.filter(volume => volume.target !== '/var/lib/tinycloud/threshold');
  assert.throws(() => assertThresholdMemberCompose(member, productionComposeFixture(), ''), /member_share_volume_mounted_once/);
});

test('a member compose mounting the share dir as a bind or a second mount is refused (TC-2224)', () => {
  const bound = memberComposeFixture();
  bound.services.tinycloud.volumes[1] = { type: 'bind', source: '/srv/threshold', target: '/var/lib/tinycloud/threshold' };
  assert.throws(() => assertThresholdMemberCompose(bound, productionComposeFixture(), ''), /member_share_mount_must_be_a_named_volume/);

  const twice = memberComposeFixture();
  twice.services.tinycloud.volumes.push({ type: 'volume', source: 'other', target: '/var/lib/tinycloud/threshold' });
  assert.throws(() => assertThresholdMemberCompose(twice, productionComposeFixture(), ''), /member_share_volume_mounted_once/);
});

test('a member compose without threshold_share_dir set is refused (TC-2224)', () => {
  const member = memberComposeFixture();
  delete member.services.tinycloud.environment.TINYCLOUD_ENCRYPTION_NETWORK__THRESHOLD_SHARE_DIR;
  assert.throws(() => assertThresholdMemberCompose(member, productionComposeFixture(), ''), /member_threshold_share_dir_unset/);
});

test('a member compose without a declared threshold-shares volume is refused (TC-2224)', () => {
  const member = memberComposeFixture();
  delete member.volumes['threshold-shares'];
  assert.throws(() => assertThresholdMemberCompose(member, productionComposeFixture(), ''), /member_share_volume_declared/);
});

test('a production compose with a threshold-shares volume is refused (TC-2224)', () => {
  const declared = productionComposeFixture();
  declared.volumes['threshold-shares'] = {};
  assert.throws(() => assertThresholdMemberCompose(memberComposeFixture(), declared, ''), /production_share_volume_forbidden/);

  const mounted = productionComposeFixture();
  mounted.services['dstack-ingress'].volumes.push({ type: 'volume', source: 'threshold-shares', target: '/var/lib/tinycloud/threshold' });
  assert.throws(() => assertThresholdMemberCompose(memberComposeFixture(), mounted, ''), /production_share_volume_mounted_in_dstack-ingress/);
});

test('a production compose with ssh-gateway, port 10022, or an ssh relay is refused (TC-3838 / TC-962)', () => {
  const withService = productionComposeFixture();
  withService.services['ssh-gateway'] = { image: 'alpine/socat:1.8.1.3' };
  assert.throws(() => assertProductionComposeNoSsh(withService), /production_ssh_gateway_forbidden/);
  assert.throws(() => assertThresholdMemberCompose(memberComposeFixture(), withService, ''), /production_ssh_gateway_forbidden/);

  const withStringPort = productionComposeFixture();
  withStringPort.services['dstack-ingress'].ports = ['10022:10022'];
  assert.throws(() => assertProductionComposeNoSsh(withStringPort), /production_ssh_port_forbidden_in_dstack-ingress/);

  const withObjectPort = productionComposeFixture();
  withObjectPort.services['dstack-ingress'].ports = [{ published: '10022', target: 10022, protocol: 'tcp' }];
  assert.throws(() => assertProductionComposeNoSsh(withObjectPort), /production_ssh_port_forbidden_in_dstack-ingress/);

  const withRelay = productionComposeFixture();
  withRelay.services.helper = { image: 'alpine/socat:1.8.1.3@sha256:188fe0a2', command: 'TCP-LISTEN:9022,fork TCP:host.docker.internal:22' };
  assert.throws(() => assertProductionComposeNoSsh(withRelay), /production_ssh_relay_forbidden_in_helper/);
});

test('a member compose with any service outside {tinycloud, postgres} is refused (TC-2224)', () => {
  const member = memberComposeFixture();
  member.services['dstack-ingress'] = { image: 'ingress', volumes: [], environment: {} };
  assert.throws(() => assertThresholdMemberCompose(member, productionComposeFixture(), ''), /member_service_allowlist/);
});

test('postgres may not inherit volumes through volumes_from (TC-2224)', () => {
  const member = memberComposeFixture();
  member.services.postgres.volumes_from = ['tinycloud'];
  assert.throws(() => assertThresholdMemberCompose(member, productionComposeFixture(), ''), /member_key_not_allowed_in_postgres_volumes_from/);
});

test('postgres may not mount the dstack socket or its parent dirs, short or long syntax (TC-2224)', () => {
  for (const volume of [
    '/var/run/dstack.sock:/var/run/dstack.sock',
    'tappd.sock:/tappd.sock',
    '/var/run:/var/run:ro',
  ]) {
    const member = memberComposeFixture();
    member.services.postgres.volumes.push(volume);
    assert.throws(() => assertThresholdMemberCompose(member, productionComposeFixture(), ''), /member_dstack_socket_only_in_tinycloud/, JSON.stringify(volume));
  }
  for (const volume of [
    { type: 'bind', source: '/var/run/dstack.sock', target: '/var/run/dstack.sock' },
    { type: 'bind', source: '/run', target: '/run' },
    { type: 'bind', source: '/var/run', target: '/var/run', read_only: true },
    { type: 'volume', source: 'pgdata', target: '/var/run/tappd.sock' },
  ]) {
    const member = memberComposeFixture();
    member.services.postgres.volumes.push(volume);
    assert.throws(() => assertThresholdMemberCompose(member, productionComposeFixture(), ''), /member_dstack_socket_only_in_tinycloud/, JSON.stringify(volume));
  }
});

test('a member named volume with driver_opts, driver, external or an unlisted key is refused (TC-2224)', () => {
  const opts = memberComposeFixture();
  opts.volumes['threshold-shares'] = { driver_opts: { type: 'local', device: '/var/run', o: 'bind' } };
  assert.throws(() => assertThresholdMemberCompose(opts, productionComposeFixture(), ''), /member_volume_option_forbidden_threshold-shares/);

  const driver = memberComposeFixture();
  driver.volumes['threshold-shares'] = { driver: 'local' };
  assert.throws(() => assertThresholdMemberCompose(driver, productionComposeFixture(), ''), /member_volume_option_forbidden_threshold-shares/);

  const external = memberComposeFixture();
  external.volumes['threshold-shares'] = { external: true };
  assert.throws(() => assertThresholdMemberCompose(external, productionComposeFixture(), ''), /member_volume_option_forbidden_threshold-shares/);

  const device = memberComposeFixture();
  device.services.postgres.volumes.push({ type: 'volume', source: 'shadow', target: '/srv/shadow' });
  device.volumes.shadow = { driver_opts: { type: 'local', device: '/var/run', o: 'bind' } };
  assert.throws(() => assertThresholdMemberCompose(device, productionComposeFixture(), ''), /member_postgres_volumes_allowlist|member_volumes_allowlist_shadow/);

  const extra = memberComposeFixture();
  extra.volumes['node-data'] = {};
  assert.throws(() => assertThresholdMemberCompose(extra, productionComposeFixture(), ''), /member_volumes_allowlist_node-data/);
});

test('two member volume keys rendering the same docker name are refused (TC-2224)', () => {
  const member = memberComposeFixture();
  member.volumes['shares-alias'] = { name: 'threshold-shares' };
  assert.throws(() => assertThresholdMemberCompose(member, productionComposeFixture(), ''), /member_duplicate_volume_name/);
});

test('a postgres host bind is refused (TC-2224)', () => {
  for (const volume of [
    { type: 'bind', source: '/var/lib/docker', target: '/var/lib/docker' },
    '/var/lib/docker:/srv/docker',
  ]) {
    const member = memberComposeFixture();
    member.services.postgres.volumes.push(volume);
    assert.throws(() => assertThresholdMemberCompose(member, productionComposeFixture(), ''), /member_host_bind_mount_in_postgres/, JSON.stringify(volume));
  }
});

test('a non-tinycloud service may carry only the postgres render keys (TC-2224)', () => {
  for (const [key, value] of [
    ['device_cgroup_rules', ['b *:* rwm']],
    ['security_opt', ['label=disable']],
    ['userns_mode', 'host'],
    ['cgroup', 'host'],
    ['pid', 'service:tinycloud'],
    ['privileged', true],
    ['cap_add', ['SYS_ADMIN']],
    ['network_mode', 'service:tinycloud'],
  ]) {
    const member = memberComposeFixture();
    member.services.postgres[key] = value;
    assert.throws(() => assertThresholdMemberCompose(member, productionComposeFixture(), ''), new RegExp(`member_key_not_allowed_in_postgres_${key}`), key);
  }
});

test('a profiled member service is refused (TC-2224)', () => {
  const member = memberComposeFixture();
  member.services.postgres.profiles = ['tools'];
  assert.throws(() => assertThresholdMemberCompose(member, productionComposeFixture(), ''), /member_profiles_forbidden/);
});

test('a profiled extra service is refused by the allowlist after --profile render (TC-2224)', () => {
  const member = memberComposeFixture();
  member.services.debug = { image: 'alpine', profiles: ['debug'] };
  assert.throws(() => assertThresholdMemberCompose(member, productionComposeFixture(), ''), /member_service_allowlist/);
});

test('a source-less tmpfs on postgres is not misreported as a socket mount (TC-2224)', () => {
  const member = memberComposeFixture();
  member.services.postgres.volumes.push({ type: 'tmpfs', target: '/run' });
  assert.throws(
    () => assertThresholdMemberCompose(member, productionComposeFixture(), ''),
    (error) => /member_postgres_volumes_allowlist/.test(error.message) && !/dstack_socket/.test(error.message)
  );
});

test('interpolated volume names and mount paths are refused on the member compose (TC-2224)', () => {
  const colliding = memberComposeFixture();
  colliding.volumes.pgdata = { name: '${PG_VOL:-same}' };
  colliding.volumes['threshold-shares'] = { name: '${SHARE_VOL:-same}' };
  assert.throws(() => assertThresholdMemberCompose(colliding, productionComposeFixture(), ''), /member_volume_name_interpolated_pgdata/);

  for (const [field, value] of [['source', '${VOL}'], ['target', '/var/lib/${DIR}/data']]) {
    const member = memberComposeFixture();
    member.services.postgres.volumes[0] = { type: 'volume', source: 'pgdata', target: '/var/lib/postgresql/data', [field]: value };
    assert.throws(() => assertThresholdMemberCompose(member, productionComposeFixture(), ''), /member_mount_interpolated_postgres/, field);
  }
});

test('only the member render\'s default network may exist or be used (TC-2224)', () => {
  const external = memberComposeFixture();
  external.name = 'x';
  external.networks = { default: { name: 'x_default' }, host: { external: true } };
  assert.throws(() => assertThresholdMemberCompose(external, productionComposeFixture(), ''), /member_networks_allowlist_host/);

  const opts = memberComposeFixture();
  opts.name = 'x';
  opts.networks = { default: { name: 'x_default', driver_opts: { x: 'y' } } };
  assert.throws(() => assertThresholdMemberCompose(opts, productionComposeFixture(), ''), /member_network_option_forbidden_default/);

  const joined = memberComposeFixture();
  joined.name = 'x';
  joined.networks = { default: { name: 'x_default' }, dmz: { name: 'x_dmz' } };
  joined.services.postgres.networks = { default: null, dmz: null };
  assert.throws(() => assertThresholdMemberCompose(joined, productionComposeFixture(), ''), /member_networks_allowlist_dmz/);
});

test('a non-empty profiles listing is refused (TC-2224)', () => {
  assert.throws(() => assertThresholdMemberCompose(memberComposeFixture(), productionComposeFixture(), 'tools\n'), /member_profiles_forbidden/);
});

test('the member default network name must be the project-shaped render name (TC-2224)', () => {
  const named = memberComposeFixture();
  named.name = 'x';
  named.networks = { default: { name: 'host' } };
  assert.throws(() => assertThresholdMemberCompose(named, productionComposeFixture(), ''), /member_network_name_forbidden_default/);

  const alias = memberComposeFixture();
  alias.name = 'x';
  alias.networks = { default: { name: 'operator_default' } };
  assert.throws(() => assertThresholdMemberCompose(alias, productionComposeFixture(), ''), /member_network_name_forbidden_default/);

  const bare = memberComposeFixture();
  bare.name = 'x';
  bare.networks = { default: { name: '_default' } };
  assert.throws(() => assertThresholdMemberCompose(bare, productionComposeFixture(), ''), /member_network_name_forbidden_default/);

  const interpolated = memberComposeFixture();
  interpolated.name = 'x';
  interpolated.networks = { default: { name: '${NET:-default}' } };
  assert.throws(() => assertThresholdMemberCompose(interpolated, productionComposeFixture(), ''), /member_network_name_forbidden_default/);
});

test('tinycloud may not set network_mode (TC-2224)', () => {
  const member = memberComposeFixture();
  member.services.tinycloud.network_mode = 'host';
  assert.throws(() => assertThresholdMemberCompose(member, productionComposeFixture(), ''), /member_network_mode_forbidden_in_tinycloud/);
});

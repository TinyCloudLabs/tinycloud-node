import test from 'node:test';
import assert from 'node:assert/strict';
import { buildConfig } from '../scripts/tc959-logship.mjs';
import { CAPPED_CLASSES, CAP_WINDOW_SECONDS } from './budget.mjs';

test('invalid profile selections fail startup rather than silently logging another set', () => {
  for (const profile of [null, '', 'error_slow', 'WARN', true, 42, {}]) {
    assert.throws(() => buildConfig({ profile }));
  }
});

test('slow threshold requires a nonnegative safe integer in microseconds', () => {
  for (const slowThresholdUs of ['1000000', null, -1, 0.5, Infinity, NaN, Number.MAX_SAFE_INTEGER + 1]) {
    assert.throws(() => buildConfig({ slowThresholdUs }));
  }
});

test('runtime profile interpolation is an explicit boolean compiler choice', () => {
  for (const runtimeProfile of [null, 'true', 1, {}]) {
    assert.throws(() => buildConfig({ runtimeProfile }));
  }
});

test('the real sink receives the uncapped requests, the five cap transforms, the count reducers and the gate counts; the reducer only the counted diagnostics (TC-1843)', () => {
  for (const profile of ['errors_slow', 'all_requests']) {
    const { sinks, transforms } = buildConfig({ profile });
    // test-ruling: TC-3284 log-shipper/profile.test.mjs sink inputs and route keys gain deletion_ledger (2026-11-22)
    assert.deepEqual(sinks.betterstack.inputs, ['event_route.request', 'event_route.storage_headroom', 'event_route.delegation_mode_boot_reindex', 'event_route.deletion_ledger', 'event_route.deletion_ledger_start', 'event_route.deletion_ledger_backup', 'event_route.retention_archive', 'event_route.node_health', 'cap_db_failure_5xx', 'cap_node_request_5xx', 'cap_ingress_request_5xx', 'cap_node_request_4xx', 'cap_ingress_request_4xx', 'diagnostic_output', 'gate_output']); // test-ruling: TC-4464 sink inputs gain node_health; deletion_ledger_backup ships individual backup events; retention_archive ships archive failure class
    assert.deepEqual(transforms.diagnostic_reduce.inputs, ['event_route.diagnostic']);
    assert.deepEqual(Object.keys(transforms.event_route.route), ['request', 'node_request_5xx', 'ingress_request_5xx', 'node_request_4xx', 'ingress_request_4xx', 'db_failure_5xx', 'storage_headroom', 'delegation_mode_boot_reindex', 'deletion_ledger', 'deletion_ledger_start', 'deletion_ledger_backup', 'retention_archive', 'node_health', 'diagnostic']); // test-ruling: TC-4464 log-shipper/profile.test.mjs route keys gain node_health (2026-11-28); deletion_ledger_backup & retention_archive route individual events
    assert.match(transforms.event_route.route.diagnostic, /event_code != "db_failure_5xx"/);
  }
});

test('each capped class reaches the sink only through its own cap transform, with the stated cap and window (TC-1843)', () => {
  for (const profile of ['errors_slow', 'all_requests']) {
    const { sinks, transforms } = buildConfig({ profile });
    assert.deepEqual(Object.keys(CAPPED_CLASSES), ['db_failure_5xx', 'node_request_5xx', 'ingress_request_5xx', 'node_request_4xx', 'ingress_request_4xx']);
    assert.equal(CAP_WINDOW_SECONDS, 60);
    for (const [name, { capPerMinute }] of Object.entries(CAPPED_CLASSES)) {
      const cap = transforms[`cap_${name}`];
      assert.equal(cap.type, 'lua');
      assert.equal(cap.version, '2');
      assert.deepEqual(cap.inputs, [`event_route.${name}`]);
      assert.deepEqual(cap.hooks, { process: 'process' });
      assert.deepEqual(cap.timers, [{ interval_seconds: 60, handler: 'flush' }]);
      assert.match(cap.source, new RegExp(`^local class = "${name}"$`, 'm'));
      assert.match(cap.source, new RegExp(`^local cap = ${capPerMinute}$`, 'm'));
      // The uncapped route must not also feed the sink, and nothing else may consume the route or the cap.
      assert.equal(sinks.betterstack.inputs.includes(`event_route.${name}`), false);
      const nodes = { ...transforms, ...sinks };
      assert.deepEqual(Object.keys(nodes).filter(id => nodes[id].inputs?.includes(`event_route.${name}`)), [`cap_${name}`]);
      assert.deepEqual(Object.keys(nodes).filter(id => nodes[id].inputs?.includes(`cap_${name}`)), ['betterstack']);
    }
  }
});

test('the uncapped request route feeds only the sink, and the only caps are the five Lua cap transforms (TC-1843)', () => {
  const { sinks, transforms } = buildConfig();
  const types = Object.values(transforms).map(node => node.type);
  assert.equal(types.filter(type => type === 'lua').length, 5);
  for (const type of ['throttle', 'sample', 'dedupe']) assert.equal(types.includes(type), false);
  const nodes = { ...transforms, ...sinks };
  assert.deepEqual(Object.keys(nodes).filter(id => nodes[id].inputs?.includes('event_route.request')), ['betterstack']);
});

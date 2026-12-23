import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import {
  RETENTION_SWEEP_LOG_TARGET,
  RETENTION_SWEEP_SUMMARY_EVENT,
  RETENTION_SWEEP_SUMMARY_MESSAGE,
  RETENTION_SWEEP_STEPS,
  RETENTION_SWEEP_OUTCOMES,
  RETENTION_SWEEP_COUNTERS,
  RETENTION_SWEEP_OUTCOME_FIELDS,
} from './retention-sweep.mjs';
import { buildConfig } from '../scripts/tc959-logship.mjs';
import { assertCapture } from '../scripts/tc959-docker.mjs';

const nodeSchema = JSON.parse(await readFile(new URL('./fields.json', import.meta.url), 'utf8')).services['tinycloud-node'];
const diagnostics = JSON.parse(await readFile(new URL('./diagnostics.json', import.meta.url), 'utf8'));
const source = path => readFile(new URL(`../${path}`, import.meta.url), 'utf8');

test('the counters and outcome fields are exactly the per-step fields plus the sweep total and the families put off', () => {
  assert.deepEqual(RETENTION_SWEEP_COUNTERS, ['elapsed_ms', ...RETENTION_SWEEP_STEPS.flatMap(step => [`${step}_ms`, `${step}_deleted`]), 'delegation_set_aside']);
  assert.deepEqual(RETENTION_SWEEP_OUTCOME_FIELDS, RETENTION_SWEEP_STEPS.map(step => `${step}_outcome`));
  assert.equal(new Set([...RETENTION_SWEEP_COUNTERS, ...RETENTION_SWEEP_OUTCOME_FIELDS]).size, RETENTION_SWEEP_COUNTERS.length + RETENTION_SWEEP_OUTCOME_FIELDS.length);
});

test('retention sweep emitter constants match lib.rs', async () => {
  const libRs = await source('tinycloud-node-server/src/lib.rs');
  assert.match(libRs, new RegExp(`pub const RETENTION_SWEEP_LOG_TARGET: &str = "${RETENTION_SWEEP_LOG_TARGET}";`));
  assert.match(libRs, new RegExp(`pub const RETENTION_SWEEP_SUMMARY_EVENT: &str = "${RETENTION_SWEEP_SUMMARY_EVENT}";`));
  assert.match(libRs, new RegExp(`pub const RETENTION_SWEEP_SUMMARY_MESSAGE: &str = "${RETENTION_SWEEP_SUMMARY_MESSAGE}";`));
  const emitter = libRs.slice(libRs.indexOf('fn emit_retention_sweep_summary('));
  const body = emitter.slice(0, emitter.indexOf('\n}\n'));
  for (const field of [...RETENTION_SWEEP_COUNTERS, ...RETENTION_SWEEP_OUTCOME_FIELDS]) {
    assert.ok(new RegExp(`\\b${field} = `).test(body), `emit_retention_sweep_summary does not log ${field}`);
  }
  for (const outcome of RETENTION_SWEEP_OUTCOMES) assert.ok(libRs.includes(`=> "${outcome}"`), `RetentionStepOutcome has no ${outcome}`);
});

test('the canonical schema declares the event, its event_code and every shipped field', () => {
  assert.ok(nodeSchema.events.includes(RETENTION_SWEEP_SUMMARY_EVENT));
  assert.ok(nodeSchema.fields.event_code.values.includes(RETENTION_SWEEP_SUMMARY_EVENT));
  for (const counter of RETENTION_SWEEP_COUNTERS) {
    assert.deepEqual(nodeSchema.fields[counter], { type: 'integer', min: 0, max: 9007199254740991 }, counter);
  }
  for (const field of RETENTION_SWEEP_OUTCOME_FIELDS) {
    assert.deepEqual(nodeSchema.fields[field], { type: 'enum', values: [...RETENTION_SWEEP_OUTCOMES] }, field);
  }
});

test('the summary message names its own diagnostic code', () => {
  assert.equal(diagnostics.exact[RETENTION_SWEEP_SUMMARY_MESSAGE], RETENTION_SWEEP_SUMMARY_EVENT);
});

test('the summary passes the gate at info, survives the request profile and ships on the node health route', () => {
  const { sinks, transforms } = buildConfig();
  const gate = transforms.logship_gate.source;
  assert.ok(gate.includes(`(target == ${JSON.stringify(RETENTION_SWEEP_LOG_TARGET)} && gate_event == ${JSON.stringify(RETENTION_SWEEP_SUMMARY_EVENT)})`));
  assert.ok(transforms.request_profile.condition.includes(`"${RETENTION_SWEEP_SUMMARY_EVENT}"`));
  assert.ok(transforms.event_route.route.node_health.includes(`"${RETENTION_SWEEP_SUMMARY_EVENT}"`));
  assert.ok(sinks.betterstack.inputs.includes('event_route.node_health'));
  const sanitize = transforms.allowlist.source;
  assert.ok(!/__RETENTION_SWEEP_[A-Z_]+__/.test(sanitize));
  assert.ok(sanitize.includes(JSON.stringify(RETENTION_SWEEP_COUNTERS)));
  assert.ok(sanitize.includes(JSON.stringify(RETENTION_SWEEP_OUTCOME_FIELDS)));
});

test('assertCapture accepts a summary with every declared outcome and rejects bad shapes', () => {
  const counters = Object.fromEntries(RETENTION_SWEEP_COUNTERS.map(name => [name, 0]));
  const base = { ts: '2026-12-22T00:00:00.000Z', svc: 'api', level: 'info', event: RETENTION_SWEEP_SUMMARY_EVENT, ...counters };
  for (const outcome of RETENTION_SWEEP_OUTCOMES) {
    const outcomes = Object.fromEntries(RETENTION_SWEEP_OUTCOME_FIELDS.map(name => [name, outcome]));
    assert.doesNotThrow(() => assertCapture([{ ...base, ...outcomes }]));
    assert.doesNotThrow(() => assertCapture([{ ...base, ...outcomes, level: 'warn' }]));
  }
  const outcomes = Object.fromEntries(RETENTION_SWEEP_OUTCOME_FIELDS.map(name => [name, 'ok']));
  for (const bad of [
    { delegation_outcome: 'stopped' },
    { elapsed_ms: -1 },
    { parent_edge_ms: 1.5 },
    { delegation_deleted: undefined },
    { level: 'error' },
    { message: 'retention sweep summary' },
    { extra: 1 },
  ]) {
    const event = { ...base, ...outcomes, ...bad };
    for (const key of Object.keys(event)) if (event[key] === undefined) delete event[key];
    assert.throws(() => assertCapture([event]), JSON.stringify(bad));
  }
});

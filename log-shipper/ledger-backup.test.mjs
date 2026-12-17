import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import {
  LEDGER_BACKUP_TARGET,
  LEDGER_BACKUP_SUCCEEDED_EVENT,
  LEDGER_BACKUP_FAILED_EVENT,
  LEDGER_BACKUP_EVENTS,
  LEDGER_BACKUP_SUCCEEDED_MESSAGE,
  LEDGER_BACKUP_FAILED_MESSAGE,
  LEDGER_BACKUP_REASONS,
  LEDGER_BACKUP_ERROR_KINDS,
  LEDGER_BACKUP_COUNTERS,
} from './ledger.mjs';
import { buildConfig } from '../scripts/tc959-logship.mjs';
import { assertCapture } from '../scripts/tc959-docker.mjs';

const nodeSchema = JSON.parse(await readFile(new URL('./fields.json', import.meta.url), 'utf8')).services['tinycloud-node'];
const source = path => readFile(new URL(`../${path}`, import.meta.url), 'utf8');

test('the allowlisted backup error kinds and reasons match deletion_ledger_backup.rs in order', async () => {
  const backupRs = await source('tinycloud-node-server/src/storage/deletion_ledger_backup.rs');

  const kindBody = backupRs.slice(backupRs.indexOf('impl BackupError {\n    /// Fixed low-cardinality kind string safe for structured logs.\n    pub fn kind(&self) -> &\'static str {'));
  const kindArms = kindBody.slice(0, kindBody.indexOf('\n    }\n')).matchAll(/Self::\w+(?:\(_\))? => "([a-z0-9_]+)",/g);
  assert.deepEqual([...kindArms].map(([, kind]) => kind), [...LEDGER_BACKUP_ERROR_KINDS]);

  const reasonBody = backupRs.slice(backupRs.indexOf('impl BackupReason {\n    pub fn as_str(self) -> &\'static str {'));
  const reasonArms = reasonBody.slice(0, reasonBody.indexOf('\n    }\n')).matchAll(/Self::\w+ => "([a-z0-9_]+)",/g);
  assert.deepEqual([...reasonArms].map(([, reason]) => reason), [...LEDGER_BACKUP_REASONS]);
});

test('the backup log emitters match the target, events, messages, and fixed field names expected by the shipper', async () => {
  const backupRs = await source('tinycloud-node-server/src/storage/deletion_ledger_backup.rs');
  assert.match(backupRs, new RegExp(`pub const BACKUP_LOG_TARGET: &str = "${LEDGER_BACKUP_TARGET}";`));
  assert.match(backupRs, new RegExp(`event = "${LEDGER_BACKUP_SUCCEEDED_EVENT}"`));
  assert.match(backupRs, new RegExp(`"${LEDGER_BACKUP_SUCCEEDED_MESSAGE}"`));
  assert.match(backupRs, new RegExp(`event = "${LEDGER_BACKUP_FAILED_EVENT}"`));
  assert.match(backupRs, new RegExp(`"${LEDGER_BACKUP_FAILED_MESSAGE}"`));
});

test('the canonical schema declares both backup events and all shipped fields', () => {
  for (const event of LEDGER_BACKUP_EVENTS) {
    assert.ok(nodeSchema.events.includes(event), event);
  }
  assert.deepEqual(nodeSchema.fields.backup_reason, { type: 'enum', values: [...LEDGER_BACKUP_REASONS] });
  assert.deepEqual(nodeSchema.fields.backup_error_kind, { type: 'enum', values: [...LEDGER_BACKUP_ERROR_KINDS] });
  assert.deepEqual(nodeSchema.fields.deduplicated, { type: 'boolean' });
  assert.equal(nodeSchema.fields.sha256.type, 'string');
  assert.match('0'.repeat(64), new RegExp(nodeSchema.fields.sha256.regex));
  assert.doesNotMatch('A'.repeat(64), new RegExp(nodeSchema.fields.sha256.regex));
  for (const counter of LEDGER_BACKUP_COUNTERS) {
    assert.deepEqual(nodeSchema.fields[counter], { type: 'integer', min: 0, max: Number.MAX_SAFE_INTEGER }, counter);
  }
});

test('the backup events have their own sink route, and the reducer and caps never see them', () => {
  const { sinks, transforms } = buildConfig();
  assert.ok(sinks.betterstack.inputs.includes('event_route.deletion_ledger_backup'));
  assert.equal(
    transforms.event_route.route.deletion_ledger_backup,
    `includes(${JSON.stringify(LEDGER_BACKUP_EVENTS)}, .event)`,
  );
  const nodes = { ...transforms, ...sinks };
  assert.deepEqual(
    Object.keys(nodes).filter(id => nodes[id].inputs?.includes('event_route.deletion_ledger_backup')),
    ['betterstack'],
  );
  for (const event of LEDGER_BACKUP_EVENTS) {
    assert.ok(transforms.request_profile.condition.includes(`"${event}"`), event);
  }
});

test('the gate allows info lines on the backup target only for deletion_ledger_backup_succeeded', () => {
  const gate = buildConfig().transforms.logship_gate.source;
  assert.match(gate, /target == "tinycloud::deletion_ledger_backup" && gate_event == "deletion_ledger_backup_succeeded"/);
});

test('capture validates deletion_ledger_backup_succeeded and deletion_ledger_backup_failed strictly', () => {
  const base = { ts: '2026-12-14T18:00:00.000Z', svc: 'api' };
  const validSuccess = {
    ...base,
    level: 'info',
    event: LEDGER_BACKUP_SUCCEEDED_EVENT,
    backup_reason: 'startup',
    deduplicated: false,
    sha256: 'a'.repeat(64),
    bytes: 1024,
    lines: 4,
    operations: 2,
    key_entries: 6,
    committed: 2,
    aborted: 0,
  };
  assert.doesNotThrow(() => assertCapture([validSuccess]));
  for (const bad of [{ sha256: 'bad' }, { backup_reason: 'cron' }, { path: '/tmp' }, { level: 'error' }, { lines: -1 }]) {
    assert.throws(() => assertCapture([{ ...validSuccess, ...bad }]), JSON.stringify(bad));
  }

  for (const backup_error_kind of LEDGER_BACKUP_ERROR_KINDS) {
    assert.doesNotThrow(() =>
      assertCapture([{ ...base, level: 'error', event: LEDGER_BACKUP_FAILED_EVENT, backup_reason: 'delete', backup_error_kind }]),
    );
  }
  for (const bad of [{ backup_error_kind: 'xyz' }, { backup_reason: 'cron' }, { message: 'x' }, { level: 'info' }]) {
    assert.throws(
      () => assertCapture([{ ...base, level: 'error', event: LEDGER_BACKUP_FAILED_EVENT, backup_reason: 'delete', backup_error_kind: 'io', ...bad }]),
      JSON.stringify(bad),
    );
  }
});

import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import {
  RETENTION_ARCHIVE_LOG_TARGET,
  RETENTION_ARCHIVE_FAILED_EVENT,
  RETENTION_ARCHIVE_FAILED_MESSAGE,
  RETENTION_ARCHIVE_ERROR_CLASSES,
} from './retention-archive.mjs';
import { buildConfig } from '../scripts/tc959-logship.mjs';
import { assertCapture } from '../scripts/tc959-docker.mjs';

const nodeSchema = JSON.parse(await readFile(new URL('./fields.json', import.meta.url), 'utf8')).services['tinycloud-node'];
const source = path => readFile(new URL(`../${path}`, import.meta.url), 'utf8');

test('allowlisted error_class values match archive_error_class and transient_error_class in Rust', async () => {
  const libRs = await source('tinycloud-node-server/src/lib.rs');
  const dbPoolRs = await source('tinycloud-core/src/db_pool.rs');
  const expected = new Set(RETENTION_ARCHIVE_ERROR_CLASSES);

  const archBody = libRs.slice(libRs.indexOf('fn archive_error_class('));
  const archSection = archBody.slice(0, archBody.indexOf('\n}\n'));
  for (const [, cls] of archSection.matchAll(/"([a-z0-9_]+)"/g)) {
    assert.ok(expected.has(cls), `missing archive error_class ${cls} in log-shipper allowlist`);
  }

  for (const cls of [
    'statement_timeout',
    'io',
    'tls',
    'protocol',
    'worker_crashed',
    'sqlstate_57P01',
    'sqlstate_57P02',
    'sqlstate_57P03',
    'sqlstate_57P04',
    'sqlstate_57P05',
    'sqlstate_25P03',
    'sqlstate_08',
    'pool_acquire',
    'sqlstate_57014',
    'sqlstate_40001',
    'sqlstate_40P01',
  ]) {
    assert.ok(dbPoolRs.includes(`"${cls}"`), `db_pool.rs missing ${cls}`);
    assert.ok(expected.has(cls), `allowlist missing ${cls}`);
  }
});

test('retention archive emitter constants match lib.rs and fields.json schema', async () => {
  const libRs = await source('tinycloud-node-server/src/lib.rs');
  assert.match(libRs, new RegExp(`pub const RETENTION_ARCHIVE_LOG_TARGET: &str = "${RETENTION_ARCHIVE_LOG_TARGET}";`));
  assert.match(libRs, new RegExp(`pub const RETENTION_ARCHIVE_FAILED_EVENT: &str = "${RETENTION_ARCHIVE_FAILED_EVENT}";`));
  assert.match(libRs, new RegExp(`pub const RETENTION_ARCHIVE_FAILED_MESSAGE: &str = "${RETENTION_ARCHIVE_FAILED_MESSAGE}";`));
  assert.ok(nodeSchema.events.includes(RETENTION_ARCHIVE_FAILED_EVENT));
  assert.ok(nodeSchema.fields.event_code.values.includes(RETENTION_ARCHIVE_FAILED_EVENT));
  assert.deepEqual(nodeSchema.fields.error_class, { type: 'enum', values: [...RETENTION_ARCHIVE_ERROR_CLASSES] });
});

test('retention_archive route skips reducer and caps cleanly', () => {
  const { sinks, transforms } = buildConfig();
  assert.ok(sinks.betterstack.inputs.includes('event_route.retention_archive'));
  assert.equal(
    transforms.event_route.route.retention_archive,
    `.event == ${JSON.stringify(RETENTION_ARCHIVE_FAILED_EVENT)}`,
  );
  assert.ok(transforms.request_profile.condition.includes(`"${RETENTION_ARCHIVE_FAILED_EVENT}"`));
});

test('assertCapture accepts every declared retention_archive_failed error_class and rejects bad shapes', () => {
  const base = { ts: '2026-12-18T00:00:00.000Z', svc: 'api', level: 'warn', event: RETENTION_ARCHIVE_FAILED_EVENT };
  for (const error_class of RETENTION_ARCHIVE_ERROR_CLASSES) {
    assert.doesNotThrow(() => assertCapture([{ ...base, error_class }]));
  }
  for (const bad of [
    { error_class: 'arbitrary_text' },
    { error_class: undefined },
    { level: 'info', error_class: 'archive_store' },
    { message: 'leaked error text', error_class: 'archive_store' },
  ]) {
    assert.throws(() => assertCapture([{ ...base, ...bad }]), JSON.stringify(bad));
  }
});

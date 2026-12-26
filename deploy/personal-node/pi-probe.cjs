// Exercise a local signed KV write and verify it from a new session.
const { readFileSync } = require('node:fs');
const { createRequire } = require('node:module');
const { TinyCloudNode } = createRequire(`${__dirname}/../../test/probe/package.json`)('@tinycloud/node-sdk');
const [mode, host] = process.argv.slice(2);
const space = 'personal-node-guide';
const value = 'restored-from-personal-node';
const node = new TinyCloudNode({
  privateKey: readFileSync(0, 'utf8').trim(),
  host,
  prefix: space,
  autoBootstrapAccount: false,
  enablePublicSpace: false,
});
let stage = 'sign in';

async function check() {
  await node.signIn();
  if (mode === 'seed') {
    stage = 'host space';
    await node.hostOwnedSpace(space);
    stage = 'write value';
    if (!(await node.kv.put('backup-check', value)).ok) throw Error();
  }
  stage = 'read value';
  const result = await node.kv.get('backup-check');
  if (!result.ok || result.data.data !== value) throw Error();
  console.log(`Signed KV ${mode} passed`);
}

check().catch(() => {
  // SDK diagnostics can contain authorization headers. Only print the stage.
  console.error(`Signed KV ${mode} failed at ${stage}`);
  process.exitCode = 1;
});

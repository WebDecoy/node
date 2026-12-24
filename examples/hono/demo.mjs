import assert from 'node:assert/strict';
import { Hono } from 'hono';
import { webdecoy } from '@webdecoy/hono';
import { tripwire } from '@webdecoy/node';

const app = new Hono();
app.use('*', webdecoy({ rules: [tripwire({ paths: ['/demo-decoy'] })] }));
app.get('*', (c) => c.json({ tripwire: c.get('webdecoy').deniedBy('tripwire') }));

for (const [path, expected] of [['/', false], ['/demo-decoy', true]]) {
  const response = await app.request(path);
  const result = await response.json();
  console.log(path, response.status, result);
  assert.equal(response.status, 200);
  assert.equal(result.tripwire, expected);
}

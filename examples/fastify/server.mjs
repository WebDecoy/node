import Fastify from 'fastify';
import webdecoy from '@webdecoy/fastify';
import { tripwire } from '@webdecoy/node';

const app = Fastify();
const decoyPath = '/demo-decoy';
await app.register(webdecoy, {
  mode: 'monitor',
  rules: [tripwire({ paths: [decoyPath] })],
});

for (const path of ['/', decoyPath]) {
  app.get(path, async (request) => ({
    tripwire: request.webdecoyDecision?.deniedBy('tripwire') ?? false,
  }));
}

console.log(await app.listen({ host: '127.0.0.1', port: 3000 }));

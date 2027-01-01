import { createFetchGuard, tripwire } from '@webdecoy/node';

const guard = createFetchGuard({
  mode: 'monitor',
  rules: [tripwire({ paths: ['/api/sample/decoy'] })],
});

// Local demonstration only. Do not expose rule decisions in a public API.
export default defineEventHandler(async (event) => {
  const { decision, response } = await guard.check(toWebRequest(event));
  return {
    sample: true,
    tripwire: decision.deniedBy('tripwire'),
    interrupted: response !== undefined,
  };
});

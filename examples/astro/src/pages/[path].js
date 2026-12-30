import { createFetchGuard, tripwire } from '@webdecoy/node';

export const prerender = false;

const guard = createFetchGuard({
  mode: 'enforce',
  rules: [tripwire({ paths: ['/demo-decoy'] })],
});

export async function GET({ request }) {
  const { response } = await guard.check(request);
  if (response) return response;
  return new Response('Reached the Astro handler\n');
}

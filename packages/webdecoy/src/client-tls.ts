/**
 * The client's TLS fingerprint, where the platform hands us one.
 *
 * It lets WebDecoy keep one client together when it changes network. It decides
 * which requests are grouped and is never a reason to block.
 *
 * A fingerprint the client could write itself would let it choose who it is
 * grouped with, so there are two sources and no others:
 *
 * - Cloudflare Workers: `request.cf`, a property the runtime sets. It is not a
 *   header, so a client cannot send it.
 * - Vercel: the `x-vercel-ja4-digest` header, read only under
 *   `trustProxy: 'vercel'`. On any other host it is just something a client sent.
 */

import type { HeaderSource, TrustedProxies } from './client-ip';
import { readHeader } from './client-ip';

export interface ClientTLS {
  /** JA4, from Vercel. */
  ja4?: string;
  /** TLS version and cipher list digest, from a Cloudflare Worker. */
  sig?: string;
}

export interface ReadClientTLSOptions {
  headers: HeaderSource;
  trustProxy?: TrustedProxies;
  /** The request as the runtime delivered it. A copy has lost its `cf`. */
  request?: unknown;
}

const JA4 = /^[tqd][0-9a-z]{2}[di][0-9]{4}[0-9a-zA-Z]{2}_[0-9a-f]{12}_[0-9a-f]{12}$/;

/**
 * Headers a CDN in front of Vercel adds. The handshake Vercel sees is then the
 * CDN's, the same for every visitor, so using it would make them all one client.
 */
const CDN_IN_FRONT = ['cf-ray', 'cf-connecting-ip', 'cdn-loop', 'x-amz-cf-id', 'fastly-client-ip'];

/** The one place a client TLS fingerprint is read (invariants.test.ts). */
export function readClientTLS(options: ReadClientTLSOptions): ClientTLS | undefined {
  const cf = (options.request as { cf?: Record<string, unknown> } | undefined)?.cf;
  if (cf && typeof cf.tlsVersion === 'string' && typeof cf.tlsClientCiphersSha1 === 'string') {
    if (cf.tlsVersion && cf.tlsClientCiphersSha1) {
      return { sig: `${cf.tlsVersion}|${cf.tlsClientCiphersSha1}` };
    }
  }

  if (options.trustProxy !== 'vercel') return undefined;
  if (CDN_IN_FRONT.some((name) => readHeader(options.headers, name) !== undefined)) return undefined;
  const ja4 = readHeader(options.headers, 'x-vercel-ja4-digest')?.trim();
  return ja4 && JA4.test(ja4) ? { ja4 } : undefined;
}

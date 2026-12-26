import { RuleEngine } from './rule-engine';
import type { Rule, RuleContext, RuleResult } from './types';
import { reportableHeaders } from '../report-headers';

/** A stub rule that always returns a fixed result. */
function fixedRule(result: RuleResult): Rule {
  return { name: result.rule, evaluate: (): RuleResult => result };
}

function ctx(cookie?: string): RuleContext {
  return {
    ip: '203.0.113.5',
    path: '/wp-admin.php',
    method: 'GET',
    headers: cookie ? { cookie } : {},
    timestamp: 1_700_000_000_000,
  };
}

describe('RuleEngine client signals', () => {
  const headers = {
    'User-Agent': 'curl/8',
    'Accept-Language': 'en-US',
    'accept-encoding': 'gzip',
    'x-forwarded-for': '203.0.113.5',
    cookie: 'session=private',
    authorization: 'Bearer private',
  };
  const run = (rule: string) =>
    new RuleEngine([fixedRule({ action: 'DENY', rule, reason: 'x' })]).evaluate({ ...ctx(), headers })
      .violations[0];

  it('sends header names and two values on a tripwire, and no other value', () => {
    const violation = run('tripwire');
    expect(violation.cs).toEqual({
      hn: ['accept-encoding', 'accept-language', 'authorization', 'cookie', 'user-agent', 'x-forwarded-for'],
      al: 'en-US',
      ae: 'gzip',
    });
    expect(JSON.stringify(violation)).not.toContain('private');
  });

  it('names the same headers an ordinary report names', () => {
    const reported = Object.keys(reportableHeaders(headers)).map((name) => name.toLowerCase());
    expect(run('tripwire').cs?.hn).toEqual(reported.sort());
  });

  it('sends nothing about the client for other rules', () => {
    expect(run('filter').cs).toBeUndefined();
  });
});

describe('RuleEngine clearance forwarding', () => {
  it('attaches the wd_clearance token to a tripwire violation', () => {
    const engine = new RuleEngine([
      fixedRule({ action: 'DENY', rule: 'tripwire', reason: 'honeypot path' }),
    ]);
    const res = engine.evaluate(ctx('foo=1; wd_clearance=TOK123; bar=2'));
    expect(res.violations[0].rule).toBe('tripwire');
    expect(res.violations[0].clearance).toBe('TOK123');
  });

  it('does NOT attach clearance to non-tripwire rules (heuristics never deny fp)', () => {
    const engine = new RuleEngine([
      fixedRule({ action: 'DENY', rule: 'filter', reason: 'ip.tor' }),
    ]);
    const res = engine.evaluate(ctx('wd_clearance=TOK123'));
    expect(res.violations[0].rule).toBe('filter');
    expect(res.violations[0].clearance).toBeUndefined();
  });

  it('leaves clearance undefined for a tripwire when there is no cookie', () => {
    const engine = new RuleEngine([
      fixedRule({ action: 'DENY', rule: 'tripwire', reason: 'honeypot path' }),
    ]);
    const res = engine.evaluate(ctx());
    expect(res.violations[0].clearance).toBeUndefined();
  });

  it('leaves clearance undefined when the cookie has no wd_clearance', () => {
    const engine = new RuleEngine([
      fixedRule({ action: 'DENY', rule: 'tripwire', reason: 'honeypot path' }),
    ]);
    const res = engine.evaluate(ctx('session=abc; theme=dark'));
    expect(res.violations[0].clearance).toBeUndefined();
  });
});

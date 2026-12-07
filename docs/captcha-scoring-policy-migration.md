# Embedded CAPTCHA scoring-policy migration

The embedded CAPTCHA exposes two named aggregation policies. Choosing one can
change whether verification returns a token, so treat the choice as application
policy rather than a tuning flag.

There is **no approved default migration today**. `weighted-mean-v1` remains the
default and the recommended explicit policy for new integrations until an
independently observed human-control panel supports a reviewed change. The
candidate can be observed without affecting a response, and it can be selected
explicitly for a deployment that has completed its own review.

This policy is separate from adapter `mode`. `mode: 'monitor'` controls whether
request middleware serves or refuses a request. It does not make CAPTCHA token
issuance monitor-only. Selecting `noisy-or-floors-v1` can withhold a CAPTCHA
token even when the surrounding request adapter is in monitor mode.

## Policy contract

| Policy | Current role | Decision behavior |
|---|---|---|
| `weighted-mean-v1` | Default and compatibility policy | Preserves the original embedded Node score and token decision. |
| `noisy-or-floors-v1` | Candidate, explicit opt-in only | Uses noisy-OR category aggregation plus decisive and independent-corroboration floors. A score at or above 0.5 withholds the token. |

Unknown names throw during construction. There is no silent fallback.

## Pinned regression evidence

The repository pins both policies to the same FCaptcha detector revision in
[`scoring-policy.json`](../packages/webdecoy/src/detection/fixtures/scoring-policy.json)
and the sanitized captured slice in
[`captured-corpus.json`](../packages/webdecoy/src/detection/fixtures/captured-corpus.json).
CI verifies the source digests before replay, uses a fresh engine and isolated
site/network context for each sample, and compares current, candidate, enforced
candidate, and FCaptcha outcomes.

At the current pin the captured slice contains 36 human-labeled controls and 31
agent captures. Both Node policies allow all 36 controls. The legacy policy
blocks 0 agent captures; the candidate blocks 4, challenges 12, and allows 15.
Those four changed outcomes are retained automation regressions. The slice also
contains widget, form, and invisible-mode samples.

These controls are clustered captures, not independent people. A clean result
does not establish a population false-positive bound and is not approval to
change the default. Keep assistive, remote-input, cross-browser/OS, and other
missing or correlated human evidence explicit.

## Stage 0: pin compatibility explicitly

New integrations should state the reviewed policy instead of relying on a
future package default:

```ts
app.use(webdecoyCaptcha({
  secret: process.env.WEBDECOY_SECRET,
  scoringPolicy: 'weighted-mean-v1',
}));
```

The option is also available on `Captcha`, `DetectionEngine`, and every CAPTCHA
server adapter. Pin one policy across all replicas. A mixed fleet can make two
identical submissions receive different token decisions.

## Stage 1: compare without changing decisions

Keep `weighted-mean-v1` selected and add a server-side observer:

```ts
app.use(webdecoyCaptcha({
  secret: process.env.WEBDECOY_SECRET,
  scoringPolicy: 'weighted-mean-v1',
  onScoringComparison(comparison) {
    metrics.record('captcha_scoring_comparison', comparison);
  },
}));
```

The callback receives only the policy name and both score/recommendation pairs.
It is not returned to the browser. A synchronous throw or rejected promise is
ignored so an observer cannot interrupt verification. The returned verdict and
token still come from `weighted-mean-v1`.

Review at least:

- current-to-candidate recommendation transitions by endpoint and action;
- sufficient-data coverage and unknown/invalid inputs;
- human controls by independent capture family, not repeated sessions;
- explicit automation regression fixtures, including invisible mode; and
- exact Node/Go/Python/FCaptcha parity for any shared fixture used to justify a
  decision.

Do not log raw signals, form values, keys, coordinates, selectors, DOM content,
session identifiers, or a stable visitor identifier from this callback.

## Stage 2: explicit candidate rollout

Only after the human evidence has been reviewed, change the named policy in a
bounded deployment:

```ts
app.use(webdecoyCaptcha({
  secret: process.env.WEBDECOY_SECRET,
  scoringPolicy: 'noisy-or-floors-v1',
}));
```

Start with a small, internally controlled site or replica set. Confirm actual
token issuance and protected-route completion, not only score histograms. Keep
middleware enforcement mode unchanged during this migration so a CAPTCHA
policy decision is not confused with a separate request-enforcement change.

## Rollback

Set `scoringPolicy: 'weighted-mean-v1'` and restart or redeploy every CAPTCHA
replica. Do not remove the option and rely on an assumed package default.
Existing valid tokens remain governed by token verification; rollback changes
how new submissions are scored and whether new tokens are issued. A submission
that was refused under the candidate must obtain a fresh challenge and retry
after rollback.

The regression suite constructs fresh candidate and rollback CAPTCHA instances,
uses separate challenges/stores, verifies that the candidate withholds a token
for the pinned explicit-automation case, and verifies that explicit rollback
restores the legacy score and token decision.

## Future default-change release gate

A future proposal to make another policy the default is a reviewed behavioral
migration, not a documentation-only change. It must include:

1. an independently observed legitimate-control report with unknown and
   insufficient coverage shown explicitly;
2. retained automation and human fixtures plus exact cross-runtime parity;
3. tests for omitted policy, explicit legacy selection, comparison-only
   behavior, token issuance/withholding, and rollback;
4. one named versioned policy with no in-place semantic rewrite;
5. a major-version release note and a compatibility window retaining explicit
   `weighted-mean-v1`; and
6. no simultaneous change to middleware monitor/enforce defaults or cloud
   reporting scope.

Until that gate is satisfied, comparison is the migration path and explicit
`weighted-mean-v1` is the safe default.


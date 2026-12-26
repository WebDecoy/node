# Hono: same status, different tripwire verdicts

Run `app.request()` against two paths in memory. The default monitor mode records verdicts without blocking; enable enforcement only after reviewing your traffic.

From this directory:

```sh
npm install --prefix . --no-save hono@4.13.28 @webdecoy/hono@0.55.0 @webdecoy/node@0.55.0
node demo.mjs
```

Expected output for the sample requests:

```text
/ 200 { tripwire: false }
/demo-decoy 200 { tripwire: true }
```

The script checks both responses. Only `/demo-decoy` matches. A keyless local verdict is not a cloud detection.

[Full SDK documentation](https://docs.webdecoy.com/sdk-plugins/node-sdk/?utm_source=github&utm_medium=readme&utm_campaign=node-example-hono&utm_content=hermes_github) · Optional hosted WebDecoy account: [Start free](https://app.webdecoy.com/login?intent=signup&utm_source=github&utm_medium=readme&utm_campaign=node-example-hono&utm_content=hermes_github).

<!--
sources:
- https://github.com/WebDecoy/node : The default monitor mode records verdicts without blocking; enable enforcement only after reviewing your traffic.
- https://github.com/WebDecoy/node : A keyless local verdict is not a cloud detection.
- https://webdecoy.com/pricing/?utm_source=github&utm_medium=readme&utm_campaign=node-example-hono&utm_content=hermes_github : Free monitoring is the default, not a countdown.
- Sample output: node demo.mjs
-->

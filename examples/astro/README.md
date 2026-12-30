# Astro: test a tripwire on a local endpoint

Both sample requests use `src/pages/[path].js`. In this demo, `createFetchGuard` runs in `enforce` mode with `/demo-decoy` as the tripwire.

From this directory:

```sh
npm install --prefix . --no-save astro@7.5.4 @webdecoy/node@0.55.1
./node_modules/.bin/astro dev --host 127.0.0.1 --port 4321
```

In another terminal, compare the responses:

```sh
curl -i http://127.0.0.1:4321/hello
curl -i http://127.0.0.1:4321/demo-decoy
```

`/hello` returns `200` and `Reached the Astro handler`. `/demo-decoy` returns `403` with `"rule":"tripwire"` instead. A keyless local verdict is not a cloud detection.

[Full SDK documentation](https://docs.webdecoy.com/sdk-plugins/node-sdk/?utm_source=github&utm_medium=readme&utm_campaign=node-example-astro&utm_content=hermes_github) · Optional hosted WebDecoy account: [Start free](https://app.webdecoy.com/login?intent=signup&utm_source=github&utm_medium=readme&utm_campaign=node-example-astro&utm_content=hermes_github).

<!--
sources:
- https://github.com/WebDecoy/node : const guard = createFetchGuard({ mode: 'enforce', rules: [tripwire()] });
- https://github.com/WebDecoy/node : A keyless local verdict is not a cloud detection.
- https://webdecoy.com/pricing/?utm_source=github&utm_medium=readme&utm_campaign=node-example-astro&utm_content=hermes_github : Free monitoring is the default, not a countdown.
- Sample responses: local curl commands above.
-->

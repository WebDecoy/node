# Fastify tripwire example

Compare an ordinary request with a controlled decoy request in monitor mode. `apiKey` is optional; this example runs locally and does not send detections to the dashboard.

With Node.js 20 or newer, run these commands from this directory:

```sh
npm install --prefix . --no-save fastify@5.12.10 @webdecoy/fastify@0.41.0 @webdecoy/node@0.41.0
node server.mjs
```

In another terminal, send two sample requests:

```sh
curl -i http://127.0.0.1:3000/
curl -i http://127.0.0.1:3000/demo-decoy
```

Both return HTTP `200`. The ordinary request returns `{"tripwire":false}`; the controlled decoy returns `{"tripwire":true}`. The verdict is a local observation, not a block or a dashboard result.

[Full Fastify documentation](https://docs.webdecoy.com/sdk-plugins/fastify/?utm_source=github&utm_medium=readme&utm_campaign=node-example-fastify&utm_content=hermes_github) · Optional hosted dashboard: [Start free](https://app.webdecoy.com/login?intent=signup&utm_source=github&utm_medium=readme&utm_campaign=node-example-fastify&utm_content=hermes_github).

<!--
sources:
- https://github.com/WebDecoy/node/blob/main/packages/fastify/README.md#api-key: `apiKey` is optional. Without it the plugin runs local rules only (the built-in tripwire paths by default) and nothing reports to your dashboard.
- https://github.com/WebDecoy/node#choose-your-framework: The middleware starts in monitor mode: it records verdicts without blocking requests.
- https://webdecoy.com/pricing/?utm_source=github&utm_medium=readme&utm_campaign=node-example-fastify&utm_content=hermes_github: Free monitoring is the default, not a countdown.
- Sample responses: reproduce with the two loopback commands above.
-->

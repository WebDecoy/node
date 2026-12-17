# Next.js middleware tripwire example

Compare an ordinary request with a controlled decoy request. The route reads the monitor-mode verdict from a request header. No API key is configured, so neither request reports to the hosted dashboard.

From this directory, install the pinned packages and start the Next.js development server on loopback:

```sh
npm install --prefix . --no-save next@15.5.31 react@19.3.1 react-dom@19.3.1 @webdecoy/nextjs@0.42.0 @webdecoy/node@0.42.0
./node_modules/.bin/next dev --hostname 127.0.0.1
```

In another terminal, send two sample requests:

```sh
curl -i http://127.0.0.1:3000/api/demo/control
curl -i http://127.0.0.1:3000/api/demo/decoy
```

Both return HTTP `200`. The control returns `{"wouldBlock":false}` and the decoy returns `{"wouldBlock":true}`. The verdict is a local observation, not an HTTP block.

[Full Next.js middleware documentation](https://docs.webdecoy.com/sdk-plugins/nextjs/?utm_source=github&utm_medium=readme&utm_campaign=node-example-nextjs&utm_content=hermes_github) · Optional hosted dashboard: [Start free](https://app.webdecoy.com/login?intent=signup&utm_source=github&utm_medium=readme&utm_campaign=node-example-nextjs&utm_content=hermes_github).

<!--
sources:
- https://github.com/WebDecoy/node/blob/main/packages/nextjs/README.md#monitor-mode: “passes the verdict to your app as request headers”; “`true` when enforce mode would have refused the request.”
- https://github.com/WebDecoy/node/blob/main/packages/nextjs/README.md#api-key: “nothing reports to your dashboard.”
- https://webdecoy.com/pricing/?utm_source=github&utm_medium=readme&utm_campaign=node-example-nextjs&utm_content=hermes_github: Free monitoring is the default, not a countdown.
- Sample responses: reproduce with the two loopback commands above.
-->

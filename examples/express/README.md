# Express tripwire example

Send an ordinary request and a controlled decoy request. The middleware starts in **monitor mode**: it records verdicts without blocking requests. No account or API key.

From this directory, install the packages and run the local server:

```sh
npm install --prefix . --no-save express@4.22.3 @webdecoy/express@0.36.1 @webdecoy/node@0.36.1
node server.mjs
```

In another terminal:

```sh
curl -i http://127.0.0.1:3000/
curl -i http://127.0.0.1:3000/demo-decoy
```

Both responses are `200`. The ordinary request returns `{"tripwire":false}`; the controlled decoy returns `{"tripwire":true}`. This is sample traffic sent by you, not a report from the hosted dashboard.

[Full Express documentation](https://docs.webdecoy.com/sdk-plugins/express/?utm_source=github&utm_medium=readme&utm_campaign=node-example-express&utm_content=hermes_github) · Optional hosted dashboard: [Start free](https://app.webdecoy.com/login?intent=signup&utm_source=github&utm_medium=readme&utm_campaign=node-example-express&utm_content=hermes_github).

<!--
sources:
- https://github.com/WebDecoy/node#choose-your-framework: The middleware starts in monitor mode: it records verdicts without blocking requests.
- https://github.com/WebDecoy/node#see-bot-requests-your-browser-analytics-can-miss: No account or API key.
- https://webdecoy.com/pricing/?utm_source=github&utm_medium=readme&utm_campaign=node-example-express&utm_content=hermes_github: Free monitoring is the default, not a countdown.
- Expected sample responses: verified by running server.mjs and issuing the two loopback requests above.
-->

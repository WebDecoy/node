# Nuxt: compare two paths in monitor mode

From this directory, install the SDK and Nuxt, then start the sample locally:

```sh
npm install --prefix . --no-audit --no-fund
npm run build
HOST=127.0.0.1 PORT=39416 npm start
```

In another terminal, send two sample requests:

```sh
curl -i http://127.0.0.1:39416/api/sample/ordinary
curl -i http://127.0.0.1:39416/api/sample/decoy
```

Both return HTTP 200. Why? In `server/api/sample/[page].get.ts`, only the decoy path matches the tripwire. Its `tripwire` field changes from `false` to `true`, but `interrupted` stays `false` in monitor mode.

Keep this endpoint local. It exposes rule decisions for inspection. A keyless local verdict is not a cloud detection.

<!--
sources:
- https://github.com/WebDecoy/node : A keyless local verdict is not a cloud detection.
- https://github.com/WebDecoy/node : tripwire({ paths: [trap.path] }),
- Local example: server/api/sample/[page].get.ts and the two curl responses above.
-->

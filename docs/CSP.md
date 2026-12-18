# Production CSP: what the config says, and what Tauri does to it

`src-tauri/tauri.conf.json` carries the CSP as a single string. It cannot carry
comments, so the two settings that have to agree are documented here instead.

## The trap

The policy contains `style-src 'self' 'unsafe-inline'`, which reads as "inline
styles are allowed". In a production build they were not.

Tauri rewrites the policy at build time (`tauri/src/manager/mod.rs`,
`replace_csp_nonce`): it appends the hashes of the assets it injects, and a
nonce, to `style-src`. Under CSP3, **a nonce or hash in the source list makes
`'unsafe-inline'` be ignored**. So every `style="..."` attribute the app ships
was blocked, silently — no error, no visual clue beyond missing styling, and in
four cases a panel that should have started hidden appeared on first paint.

Measured on a debug production build (`tauri build --debug --no-bundle`, WebView2
`Edg/148`, page `http://tauri.localhost/main.html`), one load:

| violation | before | after |
|---|---|---|
| `style-src-attr` | 58 | 0 |
| `style-src-elem` | 7 | 0 |
| `connect-src` (`ipc.localhost`) | 1 | 0 |
| `connect-src` (`localhost:8080/8081/status`) | 4 | 4 |
| `script-src` | 0 | 0 |

## The two settings

```json
"csp": "... connect-src 'self' ipc: http://ipc.localhost ...",
"dangerousDisableAssetCspModification": ["style-src"]
```

- `connect-src ipc: http://ipc.localhost` — Tauri's IPC endpoint. Tauri's own
  documentation uses this value; without it the IPC fetch is refused (the
  `invoke` path has a fallback, so this shows up as console noise rather than a
  broken app, which is exactly why it went unnoticed).
- `dangerousDisableAssetCspModification: ["style-src"]` — stop Tauri from adding
  a nonce to `style-src`, so `'unsafe-inline'` keeps its meaning. The name is
  accurate: it disables a protection. It is scoped to `style-src` only, which is
  what keeps `script-src` nonce-protected. Allowing inline styles is a much
  smaller concession than allowing inline scripts.

If the app is ever refactored to ship no inline `style` attributes, the opt-out
can be dropped and the nonce restored. Until then, removing either half of the
pair silently breaks styling again.

## Loopback WebSocket (issue #144)

The production policy used to allow `ws://localhost:*`, `wss://localhost:*`,
`ws://127.0.0.1:*`, and `wss://127.0.0.1:*`. All four are removed from `csp`.
Production traffic uses `https://fibemate.net` and `wss://fibemate.net`;
`get_ws_url` defaults to `wss://fibemate.net/ws`.

Tauri's config selects `devCsp` when dev, and `manager/mod.rs csp()` falls back
to `csp` when `devCsp` is absent (`tauri-codegen-2.7.3/src/context.rs`,
`tauri-2.12.3/src/manager/mod.rs:361`). This app talks to a local backend in
dev, so `devCsp` explicitly adds the loopback HTTP/WS origins. The production
`csp` stays strict.

Observed in this repository on 2026-12-18: `tauri dev` served
`http://127.0.0.1:1430/` with **no** `Content-Security-Policy` response
header and **no** CSP `<meta>` tag; an injected inline script executed. In
other words, the current static-`frontendDist` dev server is effectively
unpoliced, so the dev WebSocket succeeds regardless of `devCsp`. The
`devCsp` above is defense-in-depth for a dev server that does apply it, not
the reason the dev WebSocket works today. Production is different: the release
build served `http://tauri.localhost/main.html` with the strict `csp` header,
blocked inline script, and blocked `ws://localhost:3001`.

The only permitted `localhost` token in the production `csp` is
`http://ipc.localhost`, which is Tauri's IPC endpoint.
`scripts/check-csp-config.cjs` rejects any other production loopback origin,
including concrete ports, so a future change cannot silently reintroduce the
wildcard. It also compares `devCsp` with `csp`: every non-`connect-src`
directive must match, and the dev-only extras must be the documented loopback
set.

## Guards

`scripts/check-csp-config.cjs` asserts the coupling (run in CI):

- `style-src` still has `'unsafe-inline'`
- Tauri is told not to rewrite `style-src`
- Tauri still rewrites `script-src` (opt-out is not `true`, not a list with
  `script-src`)
- `script-src` has neither `'unsafe-inline'` nor `'unsafe-eval'`
- `connect-src` allows `ipc:`, `http://ipc.localhost`, `https://fibemate.net`,
  and `wss://fibemate.net`
- `connect-src` has no loopback origin other than `http://ipc.localhost`
- `devCsp` exists and keeps every production `connect-src` token
- `devCsp` adds only the documented loopback HTTP/WS tokens; its other
  directives match production
- `object-src`/`frame-src` are `'none'`, `base-uri` is `'self'`, `default-src`
  is `'self'`

`--self-test` runs 17 mutations of the config and requires every one to turn
the gate red.

## Not covered

`modules/quantum/quantum-adapter.js` polls `http://localhost:8080/status` and
`http://localhost:8081/status`, which the policy does not allow. Whether those
endpoints are expected on a user machine is still undetermined (issue #53), so
they are deliberately left blocked: a refused poll is the correct default for an
endpoint that may not be ours. The #144 gate also rejects those concrete
origins, so they cannot be added back as a one-off without changing the test.

## Verifying by hand

`tauri dev` currently sends no CSP in this repository, so it does not verify
the production `csp`. Use a production build to check the production policy;
`tauri dev` only checks that the local WebSocket still connects. Watch
`securitypolicyviolation` events from the page:

```js
document.addEventListener('securitypolicyviolation', (e) =>
  console.log(e.effectiveDirective, e.blockedURI, e.sample));
```

Register it before the page's own scripts run, or the first paint is already
past.

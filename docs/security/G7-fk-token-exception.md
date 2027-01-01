# G7 exception: `fk_token` in `localStorage` (issue #148)

Status: **risk accepted, not fixed, not audited**. This document is the written
exception path of issue #148 (G7 in [`SECURITY-MODEL.md`](../SECURITY-MODEL.md)).
It does not migrate `fk_token` to a native secure store and does not claim that
renderer `localStorage` is a secure credential store.

| Field | Value |
|---|---|
| Issue | `Lennonhaha/fibemate-tauri#148` |
| Gap | G7 (P2) in `docs/SECURITY-MODEL.md` |
| Owner | `@Lennonhaha` (repository maintainer, issue assignee) |
| Review date | 2027-04-02 |
| Decision | Keep `fk_token` in renderer `localStorage` under the compensating controls below; defer native secure storage |

## 1. What `fk_token` is used for

Login writes `fk_token` to renderer `localStorage` (`src/login-bootstrap.js:99,218,280`;
refresh rotates it at `src/modules/token-guard.js:126-127`). Within this repository it is
a bearer credential for authenticated API and WebSocket calls:

- `src/api/privacy-api-client.js:18,25-29` reads it and sends
  `Authorization: Bearer <token>`.
- `src/modules/websocket.js:248-259` sends it in the WebSocket auth query/frame, and
  `src/modules/websocket.js:161-162` uses it for an authenticated key-bundle fetch.

It is not a message key and no decryption or key-store path takes it as input.
Historical messages are decrypted with key material held by the Rust core:

- `src-tauri/src/commands/mod.rs:30-46` keeps the encrypted key store, pending shared
  secrets and Double Ratchet sessions in `CryptoState`; the frontend receives only opaque
  identifiers (`key_id`, `ss_id`, `session_id`).
- `src-tauri/src/key_store.rs:1-15,29-39` stores key blobs with AES-256-GCM and wraps the
  device key with Windows DPAPI, binding it to the current user and machine.
- `SECURITY-BOUNDARY.md` §2-§4 records the key flow and the invariant that no IPC response
  returns a secret key or shared secret.

A stolen `fk_token` therefore permits API impersonation within its lifetime, as already
recorded in [`THREAT_MODEL.md`](../THREAT_MODEL.md) §1. It does not by itself decrypt
historical messages. This distinction does not make renderer compromise harmless: an XSS
that executes in the page can also reach the IPC command surface, which is documented
separately in [`TAURI-GLOBAL-XSS-BLAST-RADIUS.md`](../TAURI-GLOBAL-XSS-BLAST-RADIUS.md)
(#145) and `SECURITY-BOUNDARY.md` §5.

## 2. Compensating controls

| Control | Implementation and anchor | Effect and limit |
|---|---|---|
| `script-src 'self'` | Production CSP in `src-tauri/tauri.conf.json:32` (dev CSP at `:31`) allows no `'unsafe-inline'` or `'unsafe-eval'`; `scripts/check-csp-config.cjs` runs with `--self-test` in CI (`.github/workflows/ci.yml:130-131`). `'unsafe-inline'` remains only in `style-src` (`tauri.conf.json:33`). | Blocks injected inline and remote scripts; does not protect against a flaw that makes an allowed same-origin script execute attacker-controlled code. |
| `withGlobalTauri` attack-surface assessment | `withGlobalTauri: true` is recorded in `src-tauri/tauri.conf.json:11`; #145 assessed the 48-command blast radius in `docs/TAURI-GLOBAL-XSS-BLAST-RADIUS.md`; `scripts/check-global-tauri-surface.cjs` gates the command inventory (`.github/workflows/ci.yml:150-151`). | Records and constrains the surface a script can reach; explicitly not a containment claim, because `window.__TAURI_INTERNALS__.invoke` remains reachable. |
| `freezePrototype` | `src-tauri/tauri.conf.json:34` sets `"freezePrototype": true`; listed in `SECURITY-MODEL.md` §3 and `TAURI-GLOBAL-XSS-BLAST-RADIUS.md` §5. | Blocks prototype-pollution rewrites of built-in objects; does not block direct `localStorage` reads or API calls. |
| Logout cleanup | `src/logout-cleanup.js` lists `fk_token` and `fk_refresh_token` in `SESSION_KEYS` (`:36-37`) and removes them via `purgeLocal` (`:78-88`); `src/main.js:347-365` calls it and has a fail-closed fallback (`:353-358`); `scripts/test-logout-cleanup.cjs` unit-tests removal. `src/main-bootstrap.js:21-24` removes the token on its logout path, and `src/modules/token-guard.js:90` clears it on expiry. | Removes the stored token on logout or expiry so it is not inherited by the next account; cannot revoke a token copied before logout. |

Adjacent controls already present: `devtools: false` in the release window config
(`src-tauri/tauri.conf.json:22`, enforced by `scripts/check-devtools-off.cjs` in CI), and
`frame-src 'none'`, `object-src 'none'`, `base-uri 'self'` in the CSP.

## 3. Why the residual risk is accepted

The accepted risk is bearer-token theft from renderer storage leading to API impersonation;
message plaintext and private keys remain outside the renderer's custody, as described in
§1. The renderer is currently an unbundled set of `<script>` files with 44 direct Tauri
global call sites (`TAURI-GLOBAL-XSS-BLAST-RADIUS.md` §1), so moving token custody into
Rust/native secure storage would be a cross-cutting renderer and command-surface change.
Native storage would also not stop an XSS that already executes in the renderer from driving
the privileged layer through the reachable IPC surface; the primary boundary remains
preventing script execution (#145, `SECURITY-BOUNDARY.md` §5).

This exception is a deferral of the storage migration, not a claim that `localStorage` is
the right long-term store.

## 4. Residual risk and non-claims

- Any script executing in the app origin, or a process able to read the same-user WebView
  storage, can read `fk_token`; theft permits authenticated API/WebSocket calls within the
  token lifetime. The server contract documented in `src/modules/token-guard.js:7` sets the
  access-token TTL to 2 hours and the refresh-token TTL to 7 days.
- Logout cleanup shortens the local exposure window but does not revoke a token that was
  already copied.
- This exception does not make the app XSS-safe, does not fix renderer compromise (see
  #145), and does not assert an audit result. It closes G7 by the written risk-acceptance
  path allowed by #148.

## 5. Review date and triggers

Owner: `@Lennonhaha`. Review date: **2027-04-02** (three months from this record).
Re-evaluate earlier, and update or supersede this document, if any of the following occurs:

- `script-src` loses `'self'`-only enforcement, or `devtools` is enabled in a release build;
- `withGlobalTauri`, `freezePrototype`, logout cleanup, or token storage/refresh behavior
  changes;
- a security incident involves token theft or script execution in the renderer;
- work begins on a native secure-store migration (at next minor release planning, if
  earlier than the review date).

## 6. Reproduce

```bash
grep -rn "fk_token" src --include=*.js
grep -n '"withGlobalTauri"\|"devtools"\|"csp"\|"devCsp"\|"freezePrototype"' src-tauri/tauri.conf.json
node scripts/check-csp-config.cjs --self-test
node scripts/check-csp-config.cjs
node scripts/check-devtools-off.cjs --selftest
node scripts/check-devtools-off.cjs
node scripts/check-global-tauri-surface.cjs --self-test
node scripts/check-global-tauri-surface.cjs
node scripts/test-logout-cleanup.cjs
```

# Tauri global API: XSS blast radius (issue #145)

Status: **risk accepted, not audited**. This document is the assessment path in
issue #145. It does not claim that `withGlobalTauri: true` is safe. It records
what an attacker can reach if script execution is achieved in the renderer, and
why the on-demand-import migration is deferred.

## 1. Current setting

`src-tauri/tauri.conf.json` sets:

```json
"withGlobalTauri": true
```

The frontend is plain `<script>` files under `src/` (no bundler). It uses the
global in 44 places, including `window.__TAURI__.core.invoke`,
`window.__TAURI__.window`, `window.__TAURI__.event`,
`window.__TAURI__.plugin.dialog`, and `window.__TAURI__.plugin.fs`.

## 2. The important correction: the global is not the security boundary

`withGlobalTauri` controls whether Tauri puts its convenience API on
`window.__TAURI__`. It does **not** decide whether IPC is reachable. The
internal bridge, `window.__TAURI_INTERNALS__`, is injected for Tauri's own
runtime and exposes `invoke` to any script running in the page origin.

Therefore:

- Disabling `withGlobalTauri` removes a convenient, documented attack surface.
- It does **not** stop an XSS that can already execute JavaScript from calling
  `window.__TAURI_INTERNALS__.invoke(...)`.
- The real boundary is preventing script execution (CSP, no remote script, no
  inline script, no eval) and the Rust-side command implementation.

This is why the mitigation below is an assessment plus a command-surface gate,
not a claim that `withGlobalTauri: false` would make XSS harmless.

## 3. Registered command surface

`src-tauri/src/lib.rs` registers **48** commands via `generate_handler!`.
The frontend references 44 of them. The table is the blast radius in groups.

| Group | Commands | What an XSS can do |
|---|---|---|
| Platform utilities | `get_ws_url`, `get_user_data_path`, `get_version`, `get_platform`, `get_locale` | Read the WebSocket URL, app-data path, version, OS, and locale. Low direct impact; useful for targeting. |
| Device identity | `device_identity_get`, `device_identity_all`, `device_identity_remember` | Read and rewrite the per-account device-identity map in `$APPDATA`. Can cause misbinding or confuse device verification. |
| ML-KEM | `kem_keygen`, `kem_encapsulate`, `kem_decapsulate`, `kem_list_keys` | Create/list KEM keys and run encapsulate/decapsulate. Private key bytes are not returned, but operations on stored keys are reachable. |
| Hybrid X25519 + ML-KEM | `hybrid_keygen`, `hybrid_begin`, `hybrid_accept` | Create hybrid key material and complete a hybrid handshake. Can establish a session the user did not intend. |
| Identity keys | `ik_generate`, `ik_get_public`, `ik_list` | Generate and list X25519 identity public keys. |
| Signed pre-key | `spk_get_public`, `spk_rotate` | Read or rotate the signed pre-key. Rotation can break existing sessions. |
| Audit | `audit_approval` | Write an approval-scoped audit record. Can pollute the audit trail. |
| Experiments | `get_experiments` | Read feature flags. Low impact. |
| Key-store destruction | `keystore_selfdestruct` | Delete the key store. Destructive and irreversible without a backup. |
| Identity mapping | `get_identity_for_user` | Read the userId → identity_id mapping. |
| X3DH | `x3dh_initiate`, `x3dh_respond` | Run X3DH key agreement and derive session secrets. |
| Double Ratchet | `dr_init`, `dr_set_peer`, `dr_encrypt`, `dr_decrypt`, `dr_get_send_key`, `dr_delete_session`, `dr_revoke_session`, `dr_list_sessions`, `dr_session_exists` | Create/delete/revoke sessions, encrypt and decrypt messages, and obtain the send key. This is the highest-impact group: message confidentiality and session integrity. |
| Safety number | `dr_safety_number` | Derive the safety number for a session. Low impact alone; useful for impersonation UI. |
| SM2 | `sm2_generate`, `sm2_get_public`, `sm2_import`, `sm2_sign`, `sm2_verify`, `sm2_ecdh`, `sm2_encrypt`, `sm2_decrypt`, `sm2_encrypt_full`, `sm2_decrypt_full`, `sm2_sign_full`, `sm2_verify_full` | Generate/import SM2 keys, sign, verify, derive ECDH secrets, encrypt/decrypt. Private-key operations are reachable without returning raw private bytes. |

## 4. Capability surface

`src-tauri/capabilities/default.json` grants the main window:

- `core:default`
- `dialog:default`, `dialog:allow-open`, `dialog:allow-save`
- `fs:default`, plus read/write/exists/mkdir scoped to `$APPDATA/**`
- `clipboard-manager:default`, `clipboard-manager:allow-write-text` (write-only;
  `allow-read-text` is not granted)

The app's own 48 commands are registered in `invoke_handler`; they are not
individually ACL-gated by this capability file. The capability file narrows the
**plugin** surface (filesystem to `$APPDATA/**`, dialog, clipboard), not the
app commands.

An XSS can therefore:

- read `localStorage` (`fk_token`, preferences) directly, without IPC;
- call the app commands above, including `dr_decrypt`, `sm2_decrypt`,
  `dr_get_send_key`, and `keystore_selfdestruct`;
- use the dialog/fs plugins within the `$APPDATA/**` scope;
- use the plugin clipboard surface to write only; `clipboard-manager:allow-read-text`
  is not granted;
- attempt network exfiltration. `connect-src` is restricted to
  `https://fibemate.net` and `wss://fibemate.net`, but `img-src` currently
  allows any `https:` image origin, which is a separate exfiltration channel
  and is out of scope for #145.

## 5. Mitigations already present

- `script-src 'self'` with no `'unsafe-inline'` and no `'unsafe-eval'`.
- `devtools: false` in the release window; `scripts/check-devtools-off.cjs`
  enforces it.
- `freezePrototype: true`.
- `frame-src 'none'`, `object-src 'none'`, `base-uri 'self'`.
- Filesystem plugin scoped to `$APPDATA/**`.
- No remote script origins in `script-src`.

These reduce the chance of script execution. They do not make an executed XSS
harmless; the command surface above is the residual blast radius.

## 6. Decision

- Keep `withGlobalTauri: true` for now. The frontend has no bundler and 44
  direct global call sites; an on-demand import migration is a separate
  refactor, not a one-file config flip.
- Treat #145 as closed via the **assessment** path: the blast radius is
  documented, the residual risk is accepted, and a gate keeps the command
  inventory in sync.
- Do not claim this is audited or that the app is XSS-safe.
- When the frontend gets a bundler, migrate to `@tauri-apps/api` imports and
  remove the global; that is a follow-up refactor.

## 7. Gate

`scripts/check-global-tauri-surface.cjs` runs in CI:

- parses the `generate_handler!` block in `src-tauri/src/lib.rs`;
- if `withGlobalTauri` is `true`, requires this document and every registered
  command basename to appear in it;
- requires the document to mention `__TAURI_INTERNALS__` and `script-src`, so
  the two key points cannot be silently dropped;
- `--self-test` exercises a complete document, a missing command, a missing
  document, and `withGlobalTauri: false`.

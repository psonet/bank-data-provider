# bdp-teller

Teller (<https://teller.io>) bank data provider for the Bank Data Provider
service. US bank accounts reachable through Teller flow through the same
consent → account → transaction-sync → commitment → fingerprint → attestation
pipeline as the other providers.

## Design

Teller differs from the other providers in three ways that shape this crate:

- **Path A (snapshot diffing).** Teller has no native delta-sync endpoint — it
  returns paginated transaction lists (cursor = `from_id`, newest first). The
  crate implements `TransactionIntegration` and relies on
  `TransactionSyncAdapter` + `SnapshotStore` to compute Added/Modified/Removed,
  exactly like `bdp-yapily` and `bdp-mock`.
- **Hosted Teller Connect page.** Teller Connect is a client-side JS widget;
  there is no hosted redirect or `public_token` exchange. `initialize()`
  returns an `authorization_url` pointing at this crate's own page
  (`GET /connect?consent_id=...`), which embeds the widget and POSTs the
  enrollment access token to `POST /callback?consent_id=...`. The callback
  validates the selected institution, records the token, indexes the enrollment
  id for webhooks, and marks the consent authorized. A callback with a missing or
  invalid enrollment signature, or a token Teller refuses, gets a 400 and leaves
  the consent pending; a Teller outage gets a 502, also leaving it pending.
- **Hand-written REST client.** Teller publishes no OpenAPI spec, so
  `client.rs` is a thin `reqwest` wrapper (no `progenitor`/`build.rs`).

## Authentication

- **HTTP Basic** — the enrollment access token is the username, password empty.
- **mTLS** — a client certificate is mandatory in `development`/`production`
  and optional in `sandbox`. Configure `cert_pem_path` + `key_pem_path`.

## Webhooks

`POST /webhook` verifies the `Teller-Signature` header
(`HMAC-SHA256("{timestamp}.{body}", webhook_signing_secret)`, 3-minute replay
window) and handles `enrollment.disconnected` (→ reauthorization required).
Other events are acknowledged; pull-based sync remains authoritative.

## Configuration

See `resources/default.conf` (embedded defaults), `config.example.conf`
(development/production template), and `config.sandbox.conf` (secret-free
sandbox config for the e2e below). Run with:

```
teller-server --config /path/to/teller.conf -vv
```

## Sandbox end-to-end test

The sandbox needs no real bank login or secrets — only your (public)
`application_id`. It exercises the full consent lifecycle and sync pipeline
against simulated data.

1. Put your `application_id` into `config.sandbox.conf`, then start the server:
   ```
   cargo run -p bdp-teller --bin teller-server -- \
     --config implementations/bdp-teller/config.sandbox.conf -vv
   ```
2. Initialize a consent (gRPC on `[::1]:8080`):
   ```
   cargo run -p cli -- consent init \
     --bank chase --installation e2e-1 --redirect-url https://example.com/done
   ```
3. Open the printed `authorization_url` in a browser. In the Teller Connect
   widget pick **Chase** and log in with the sandbox test credentials
   **username `username` / password `password`** (immediate success; use
   `otp`/`challenge` as the username to exercise MFA). You are redirected to
   the dummy `redirect_url` with `success=true`.
4. Drive the rest (substitute the consent id and an account id):
   ```
   cargo run -p cli -- consent get     --consent <ID> --force-refresh   # ACTIVE
   cargo run -p cli -- account list    --consent <ID>                   # accounts
   cargo run -p cli -- transaction load --consent <ID> --account <ACC> --start=-90d --end now
   cargo run -p cli -- transaction continue --consent <ID> --account <ACC> --end now --cursor <CURSOR>   # delta: 0
   cargo run -p cli -- consent revoke  --consent <ID>                   # REVOKED
   ```

Note: `--start=-90d` must use the `=` form so the leading `-` is not parsed as
a flag.

## Known limitation

Teller's transaction **amount sign convention** is under-specified in their
docs. This crate treats a negative amount as consumer spending
(`map_transaction` in `src/lib.rs`) and pins the behaviour with a unit test.
This was confirmed against the Teller sandbox (deposits map to
`is_spending = false`, purchases to `true`), but re-verify if Teller changes
the convention.

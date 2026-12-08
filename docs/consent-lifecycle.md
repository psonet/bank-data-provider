# Consent Lifecycle

This document describes the lifecycle of a consent in the Bank Data Provider
(BDP) service: the statuses a consent can hold, the transitions between them,
and — for each transition — exactly which `ConsentRecord` fields are written.

The authoritative source is the core orchestrator
(`crates/bdp-core/src/consent.rs`), with provider-specific authorization
handled in the callback/webhook handlers (`implementations/bdp-*`).

> **State machine.** A consent's mutable state is an enum, `ConsentRecordState`
> (`crates/bdp-integration/src/consent.rs:283-364`), not a flat set of nullable
> fields. Each variant owns exactly the data meaningful in that status:
>
> | State | Owns |
> |---|---|
> | `AwaitingAuthorization` | `provider_ref`, `authorization_url_expires_at` |
> | `Authorized` | `authorized_at`, `expires_at` |
> | `Error` | `failed_at`, `error_code`, `error_detail` |
> | `Revoked` | `revoked_at`, `was_active_for` |
> | `Expired` | `expired_at`, `was_active_for` |
> | `ReauthorizationRequired` | `requested_at`, `was_active_for` |
>
> A field therefore exists **only** in the state that owns it. `expires_at` is
> present only while `Authorized`; `error_code`/`error_detail` only while
> `Error`. Transitioning to another state *structurally drops* those fields —
> there is no stale value left behind. This is the key consequence of the
> state-machine representation and is what most of the matrix below encodes.

---

## 1. Statuses

Persisted status is the discriminant of `ConsentRecordState`, surfaced as
`ConsentRecordStatus` (`crates/bdp-integration/src/consent.rs:216-234`). It is
mapped to a domain `ConsentStatus` (`consent.rs:155-163`) and then to the gRPC
`ConsentStatus` enum (`crates/bdp-grpc/.../consent.proto`).

| `ConsentRecordStatus` (stored) | Domain `ConsentStatus` | gRPC `ConsentStatus` | Meaning |
|--------------------------------|------------------------|----------------------|---------|
| `AwaitingAuthorization` | `Pending` | `CONSENT_STATUS_PENDING` | Created (or re-initiated via recover/extend-reauth); waiting for the user to complete bank authorization. Transient, **local-only** state — the provider has no concept of it. |
| `Authorized` | `Active` | `CONSENT_STATUS_ACTIVE` | User completed authorization; consent is usable for data access. |
| `Revoked` | `Revoked` | `CONSENT_STATUS_REVOKED` | Revoked by user or provider. Terminal (except delete). |
| `Expired` | `Expired` | `CONSENT_STATUS_EXPIRED` | Time-based expiry; recoverable via reauthorization. |
| `ReauthorizationRequired` | `ReauthorizationRequired` | `CONSENT_STATUS_REAUTHORIZATION_REQUIRED` | Credentials changed at the institution (e.g. Plaid `ITEM_LOGIN_REQUIRED`); recoverable. Distinct from `Expired`. |
| `Error` | `Error` | `CONSENT_STATUS_ERROR` | An error occurred (bank rejection, user cancel, provider fault). Carries an `error_code`. |

---

## 2. State diagram

There are exactly six statuses (`ConsentRecordStatus`); there is **no
`Deleted` status** — `delete_consent` removes the record from the store
entirely, so it is shown below as a transition to the final pseudo-state `[*]`.

```mermaid
stateDiagram-v2
    [*] --> AwaitingAuthorization: initialize_consent

    AwaitingAuthorization --> Authorized: callback success
    AwaitingAuthorization --> Error: callback failure / user cancel
    AwaitingAuthorization --> Expired: initialize_consent\n(stale pending, auth URL expired)

    Authorized --> Authorized: extend (silent) /\nforce-refresh (unchanged)
    Authorized --> AwaitingAuthorization: extend (reauth) / recover
    Authorized --> ReauthorizationRequired: refresh / webhook
    Authorized --> Expired: refresh / webhook
    Authorized --> Error: refresh / webhook

    ReauthorizationRequired --> AwaitingAuthorization: recover
    Expired --> AwaitingAuthorization: recover
    Error --> AwaitingAuthorization: recover

    AwaitingAuthorization --> Revoked: revoke
    Authorized --> Revoked: revoke / webhook
    ReauthorizationRequired --> Revoked: revoke
    Expired --> Revoked: revoke
    Error --> Revoked: revoke
    Revoked --> Revoked: revoke (idempotent)

    AwaitingAuthorization --> [*]: delete_consent
    Revoked --> [*]: delete_consent
    Expired --> [*]: delete_consent
    Error --> [*]: delete_consent
```

Reading the diagram:

- `Expired`, `Error`, and `ReauthorizationRequired` are **not** dead ends —
  each loops back to `AwaitingAuthorization` via `recover_consent`.
- **`revoke_consent` is valid from *any* non-revoked status → `Revoked`**
  (`consent.rs:441-449`). The provider's revoke API is called **only** when the
  consent is `Authorized`; from every other status it is a local-only status
  change. Re-revoking an already-`Revoked` consent is a no-op.
- **`delete_consent`** is record removal, not a status. It is valid **only**
  from `AwaitingAuthorization`, `Revoked`, `Expired`, `Error`, and is
  **rejected** for `Authorized` and `ReauthorizationRequired`
  (`consent.rs:467-479`) — hence no delete edge from those two. To remove a
  `ReauthorizationRequired` consent you must revoke it first, then delete.
  Deletion cascades (RFC-0014): the provider is told, then the consent's
  snapshots, tree states and sync heads are erased for every account, then
  the record and its provider reference go.
- **Retention** (RFC-0014): a janitor takes the same `delete_consent` path
  for consents that can no longer produce data: `Revoked`, `Expired` and
  `Error` after `consent.retention.terminal_days` (default 30) since their
  last update, `AwaitingAuthorization` after `pending_hours` (default 24)
  since creation. `Authorized` and `ReauthorizationRequired` are never
  touched by it.

Notes:

- **force-refresh** transitions only occur on `GetConsent(force_refresh=true)`
  and never from `Error`, which skips the provider call to avoid clobbering
  local intent (`consent.rs:715-719`). An `AwaitingAuthorization` consent is
  settled only by a provider that can tell a pending authorization from an
  earlier grant (Yapily, first authorizations only — `consent.rs:328-393`). A
  settlement that loses its write revokes that authorization at the provider,
  unless the consent as stored holds it.
- `recover_consent` is valid from `Expired`, `ReauthorizationRequired`,
  `Error`, or `Authorized`, and requires an existing access token
  (`consent.rs:513-540`).
- The extend-reauth branch (`Authorized → AwaitingAuthorization` via
  `extend_consent`) is generic in core but currently **dead for Yapily**,
  which always returns `authorization_url: None` (`integration.rs:733-737`).

---

## 3. `ConsentRecord` fields

**Top-level fields set once at `initialize_consent` and never modified
afterward** (immutable for every later transition): `consent_id`,
`installation_id`, `redirect_url`, `features`, `created_at`,
`processing_version`, `bank_identifier_scheme`. `institution_id` is also set
at init, but the Plaid callback updates it when the user selects a different
institution inside Hosted Link.

**Top-level fields mutated across the lifecycle:** `provider_data` (replaced by
the provider on most transitions), `updated_at` (restamped on every
transition) and `bank_identifiers` (each account's bank identifier, added the
first time an authorized consent resolves it and never changed after; the
write restamps `updated_at`).

**State-scoped fields** live inside the `ConsentRecordState` variant and exist
only while the consent is in that state (see the table at the top):
`provider_ref` and `authorization_url_expires_at` (AwaitingAuthorization);
`expires_at` (Authorized); `error_code` and `error_detail` (Error). These are
**not** immutable and **not** persistent: e.g. `provider_ref` is set at init,
dropped when the consent leaves `AwaitingAuthorization`, and reset to empty when
it re-enters via recover/extend-reauth (`consent.rs:553-558`, `709-713`).

The matrix below tracks `status` plus the state-scoped fields and the two
mutable top-level fields.

Legend:

- **set** — the transition writes a concrete value into the target state.
- **n/a** — the field does not exist in the target state (structurally absent —
  e.g. `expires_at` outside `Authorized`). Externally, `GetConsent` reports it
  as `None` (`consent.rs:169-176`).
- **—** (preserved) — the consent stays in the same state and the field keeps
  its previous value.
- **set?** — conditionally set (see footnote).

---

## 4. Transition matrix

| Transition (→ resulting status) | `status` | `error_code` / `error_detail` | `expires_at` | `provider_data` | `updated_at` | Source |
|---|---|---|---|---|---|---|
| `initialize_consent` → **AwaitingAuthorization** | set | n/a | n/a | set | set | `consent.rs:269-298` |
| stale-pending cleanup → **Expired** | set | n/a | n/a | — | set | `consent.rs:239-252` |
| callback success → **Authorized** *(Yapily)* | set | n/a | **set**¹ | set¹ | set | `consent_callback_handler.rs:461-485` (yapily) |
| callback success → **Authorized** *(Plaid)* | set | n/a | **set**² | set³ | set | `consent_callback_handler.rs:330-357` (plaid) |
| callback success → **Authorized** *(mock)* | set | n/a | set | set | set | `consent_page.rs:249-265` |
| callback failure / cancel → **Error** (only once the provider confirms the failure; Teller only for a token Teller accepted) | set | set | n/a | — | set | `consent_callback_handler.rs:409-424` (yapily) |
| force-refresh reconcile → **provider status** | set | set?⁴ | set?⁴ | set | set | `consent.rs:367-402` |
| force-refresh of a pending consent → **Authorized** | set | n/a | **set**⁸ | set⁸ | set | `consent.rs:327-380` |
| refresh signals reauth → **ReauthorizationRequired** | set | n/a⁵ | n/a | — | set | `consent.rs:407-416` |
| Plaid webhook → **ReauthRequired / Expired / Revoked / Error** | set | set?⁶ | n/a | — | set | `webhook.rs:441-503` |
| `revoke_consent` → **Revoked** | set | n/a | n/a | — | set | `consent.rs:448` |
| `recover_consent` → **AwaitingAuthorization** | set | n/a | n/a | set | set | `consent.rs:553-559` |
| `extend_consent` silent → **Authorized** (unchanged) | — | n/a | **—**⁷ | set⁷ | set | `consent.rs:714-717` |
| `extend_consent` reauth → **AwaitingAuthorization** | set | n/a | n/a | set⁷ | set | `consent.rs:709-713` |
| `delete_consent` → record removed | n/a | n/a | n/a | n/a | n/a | `consent.rs:485-491` |

**Footnotes**

1. Yapily callback sets `provider_data.consent_token`,
   `provider_data.yapily_consent_id`, and `provider_data.last_confirmed_at`.
   Token and consent id come from `GET /hosted/consent-requests/{id}`, which
   must report `AUTHORIZED` for the record's installation; the query string is
   not trusted. `REJECTED`/`FAILED` there moves the consent to Error,
   `EXPIRED`/`AWAITING_RE_AUTHORIZATION` to Expired and `REVOKED` to Revoked;
   any other status leaves it pending. It also fetches the real expiry from Yapily (`GET /consents/{id}` via
   `fetch_consent_expiry`, `consent_callback_handler.rs:241-249`) and passes it
   to `set_authorized`, falling back to `now + DEFAULT_CONSENT_EXPIRATION_DAYS`
   when the lookup is unavailable. This mirrors Plaid; the force-refresh path
   reconciles the value regardless.
2. Plaid fetches the expiry from `item_get` (`consent_expiration_time`), falling
   back to the configured default duration when the institution returns none.
3. Plaid sets `provider_data.available_account_ids` and
   `provider_data.last_confirmed_at`.
4. The reconcile path replaces the state with whatever the provider reports.
   `error_code`/`error_detail` are written only when reconciling **to `Error`**;
   `expires_at` is written only when reconciling **to `Authorized`**, where the
   value is `provider_reported.or(existing_authorized_expiry)` — a `None` from
   the provider preserves the current expiry, and when neither is known the
   record is just restamped (`consent.rs:377-387`). The refresh path can
   therefore never *clear* a known expiry. For Yapily the provider value is
   `expires_at.or(reconfirm_by)` (`client.rs:818`).
5. Reauthorization is not an error state; `ReauthorizationRequiredConsentState`
   carries no error fields, so any prior `error_code`/`error_detail` is dropped
   on the transition.
6. Only the **Error** target carries `error_code`/`error_detail` (set via
   `set_error`, with `error_code` derived from `ConsentErrorCode::from_status`,
   `webhook.rs:500-503`). The ReauthRequired / Expired / Revoked targets carry
   no error fields.
7. Yapily silent extend updates `provider_data.reconfirm_by` and
   `provider_data.last_confirmed_at`; the consent stays `Authorized` and the new
   deadline is **not** propagated to the Authorized state's `expires_at` (see
   caveat 1).
8. Only an authorization is settled, and only with a provider-reported
   expiry; it replaces `provider_data`. Yapily answers for a consent that was
   never authorized, when the hosted request is `AUTHORIZED` and
   `GET /consents/{id}` can be read (`integration.rs:527-559`). Any other
   answer, a failed lookup or a write that loses to a concurrent change
   leaves the record as stored.

---

## 5. Per-status invariants

What a record looks like once it has settled in each status (independent of how
it got there). Because fields are state-scoped, anything not owned by the state
is simply absent and reported as `None` by `GetConsent`.

| Status | `error_code` / `error_detail` | `expires_at` | Notes |
|---|---|---|---|
| `AwaitingAuthorization` | absent | absent | Owns `provider_ref` (may be empty after recover/extend-reauth) and `authorization_url_expires_at`. Transient; force-refresh settles it only through the provider's pending lookup. |
| `Authorized` | absent | **set** | Set at authorization by all providers (Yapily/Plaid fetch from the provider with a default fallback; mock uses configured duration). Usable for data access. |
| `ReauthorizationRequired` | absent | absent | Owns `requested_at`, `was_active_for`. Recoverable. |
| `Expired` | absent | absent | Owns `expired_at`, `was_active_for`. Recoverable. |
| `Revoked` | absent | absent | Owns `revoked_at`, `was_active_for`. Terminal; deletable. |
| `Error` | **set** | absent | Owns `failed_at` plus the classification code and detail. |

---

## 6. Known caveats (⚠️)

These are deliberate gaps in the current implementation, not invariants —
flagged here so consumers don't over-trust the affected fields:

1. **`extend_consent` (silent) does not advance `expires_at`.** A silent
   extension keeps the consent `Authorized` and restamps `updated_at`, but the
   fresh `reconfirm_by` lives only in `provider_data` and in the `ExtendConsent`
   response; the Authorized state's `expires_at` (and hence
   `GetConsent.expires_at`) lags until a `GetConsent(force_refresh=true)`
   reconciles it.
2. **`expires_at` is purely informational.** No BDP logic reads it to decide
   expiry or gate access (its only consumer is the force-refresh reconcile
   fallback, `consent.rs:377`). Expiry enforcement is delegated to the provider
   via the reported status.

Do **not** confuse `expires_at` with `authorization_url_expires_at`. The latter
is owned by `AwaitingAuthorization` and *is* load-bearing: `initialize_consent`
reads it to decide whether a stale pending consent's URL has lapsed and may be
replaced (`consent.rs:223-237`).

-- Fake bank data tables for the fake data provider.
-- All identifiers use UUID type with v7 for natural time-ordering.
-- consent_id is the primary key everywhere (not consent_token).

-- Consent state: tracks consent lifecycle for background job filtering.
CREATE TABLE IF NOT EXISTS fake_consent_state (
    consent_id    UUID PRIMARY KEY,
    consent_token TEXT NOT NULL UNIQUE,
    expires_at    TIMESTAMPTZ,
    revoked_at    TIMESTAMPTZ,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Accounts: one row per account per consent.
CREATE TABLE IF NOT EXISTS fake_accounts (
    consent_id    UUID NOT NULL REFERENCES fake_consent_state(consent_id) ON DELETE CASCADE,
    account_id    UUID NOT NULL,
    name          TEXT,
    official_name TEXT,
    mask          TEXT,
    urn           TEXT,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (consent_id, account_id)
);

-- Transactions: one row per transaction, queryable by date range.
CREATE TABLE IF NOT EXISTS fake_transactions (
    id              UUID PRIMARY KEY,
    consent_id      UUID NOT NULL,
    account_id      UUID NOT NULL,
    bic             TEXT    NOT NULL,
    currency        TEXT    NOT NULL,
    amount_base     BIGINT  NOT NULL,
    amount_atto     BIGINT  NOT NULL,
    initiation_date TIMESTAMPTZ,
    settlement_date TIMESTAMPTZ,
    name            TEXT    NOT NULL,
    is_pending      BOOLEAN NOT NULL DEFAULT FALSE,
    is_cancelled    BOOLEAN NOT NULL DEFAULT FALSE,
    is_spending     BOOLEAN NOT NULL DEFAULT TRUE,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    FOREIGN KEY (consent_id, account_id) REFERENCES fake_accounts(consent_id, account_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_fake_tx_query
    ON fake_transactions (consent_id, account_id, initiation_date);

CREATE INDEX IF NOT EXISTS idx_fake_tx_pending
    ON fake_transactions (consent_id, account_id)
    WHERE is_pending = TRUE;

-- Generation state: tracks the last generated hour per consent+account
-- so the background job can advance deterministically without gaps.
-- last_generated_hour is the Unix epoch hour number.
CREATE TABLE IF NOT EXISTS fake_generation_state (
    consent_id          UUID NOT NULL,
    account_id          UUID NOT NULL,
    last_generated_hour BIGINT NOT NULL DEFAULT 0,
    PRIMARY KEY (consent_id, account_id),
    FOREIGN KEY (consent_id, account_id) REFERENCES fake_accounts(consent_id, account_id) ON DELETE CASCADE
);

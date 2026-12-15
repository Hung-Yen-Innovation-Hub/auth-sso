--liquibase formatted sql

--changeset authsso:002-security-mfa-tokens splitStatements:false
-- Login throttling
ALTER TABLE app_user
    ADD COLUMN failed_attempts INTEGER     NOT NULL DEFAULT 0,
    ADD COLUMN locked_until    TIMESTAMPTZ;

-- Token signing key (private part encrypted with auth.encryption-key). Persisted so tokens survive restarts
-- and every instance of the service signs with the same key.
CREATE TABLE signing_key
(
    kid         VARCHAR(64)  NOT NULL,
    private_enc TEXT         NOT NULL,
    public_x509 TEXT         NOT NULL,
    created_at  TIMESTAMPTZ  NOT NULL DEFAULT now(),
    CONSTRAINT signing_key_pkey PRIMARY KEY (kid)
);

-- One-time links sent by email (activation / password reset). Only the SHA-256 of the token is stored.
CREATE TABLE account_token
(
    token_hash CHAR(64)    NOT NULL,
    user_id    UUID        NOT NULL,
    purpose    VARCHAR(20) NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    used_at    TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT account_token_pkey PRIMARY KEY (token_hash),
    CONSTRAINT ck_account_token_purpose CHECK (purpose IN ('ACTIVATE', 'RESET')),
    CONSTRAINT fk_account_token_user FOREIGN KEY (user_id) REFERENCES app_user (id) ON DELETE CASCADE
);
CREATE INDEX ix_account_token_user ON account_token (user_id, purpose);

-- Two-step verification (TOTP). enabled=false is a setup that was not confirmed with a first code yet.
CREATE TABLE user_mfa
(
    user_id        UUID         NOT NULL,
    secret_enc     VARCHAR(300) NOT NULL,
    enabled        BOOLEAN      NOT NULL DEFAULT FALSE,
    confirmed_at   TIMESTAMPTZ,
    last_used_step BIGINT       NOT NULL DEFAULT 0,
    created_at     TIMESTAMPTZ  NOT NULL DEFAULT now(),
    CONSTRAINT user_mfa_pkey PRIMARY KEY (user_id),
    CONSTRAINT fk_user_mfa_user FOREIGN KEY (user_id) REFERENCES app_user (id) ON DELETE CASCADE
);

CREATE TABLE user_mfa_recovery
(
    id        BIGSERIAL   NOT NULL,
    user_id   UUID        NOT NULL,
    code_hash CHAR(64)    NOT NULL,
    used_at   TIMESTAMPTZ,
    CONSTRAINT user_mfa_recovery_pkey PRIMARY KEY (id),
    CONSTRAINT fk_user_mfa_recovery_user FOREIGN KEY (user_id) REFERENCES app_user (id) ON DELETE CASCADE
);
CREATE INDEX ix_user_mfa_recovery_user ON user_mfa_recovery (user_id, code_hash);

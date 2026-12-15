--liquibase formatted sql

--changeset authsso:003-user-identity splitStatements:false
-- Links an account to an external identity (Google, ...). Matched on the provider's stable "sub", never the email.
CREATE TABLE user_identity
(
    provider     VARCHAR(40)  NOT NULL,
    provider_sub VARCHAR(255) NOT NULL,
    user_id      UUID         NOT NULL,
    email        VARCHAR(320),
    created_at   TIMESTAMPTZ  NOT NULL DEFAULT now(),
    CONSTRAINT user_identity_pkey PRIMARY KEY (provider, provider_sub),
    CONSTRAINT fk_user_identity_user FOREIGN KEY (user_id) REFERENCES app_user (id) ON DELETE CASCADE
);
-- one identity per provider per account
CREATE UNIQUE INDEX ux_user_identity_user_provider ON user_identity (user_id, provider);

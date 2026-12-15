--liquibase formatted sql

--changeset authsso:001-init-schema splitStatements:false
-- ── Users: common PII only, claim names follow OIDC standard claims ───────────────────────────
-- `id` is the token `sub`: opaque and immutable, so email/username can change freely.
CREATE TABLE app_user
(
    id             UUID         NOT NULL DEFAULT gen_random_uuid(),
    email          VARCHAR(320) NOT NULL,
    email_verified BOOLEAN      NOT NULL DEFAULT FALSE,
    password_hash  VARCHAR(256) NOT NULL,           -- DelegatingPasswordEncoder value, e.g. {bcrypt}...
    given_name     VARCHAR(100),
    family_name    VARCHAR(100),
    display_name   VARCHAR(200),
    phone          VARCHAR(32),
    phone_verified BOOLEAN      NOT NULL DEFAULT FALSE,
    birthdate      DATE,
    locale         VARCHAR(20),
    zoneinfo       VARCHAR(64),
    picture_url    VARCHAR(500),
    status         VARCHAR(20)  NOT NULL DEFAULT 'ACTIVE',
    is_super_admin BOOLEAN      NOT NULL DEFAULT FALSE,  -- may manage apps/users in this service
    last_login_at  TIMESTAMPTZ,
    created_at     TIMESTAMPTZ  NOT NULL DEFAULT now(),
    updated_at     TIMESTAMPTZ  NOT NULL DEFAULT now(),
    CONSTRAINT app_user_pkey PRIMARY KEY (id),
    CONSTRAINT ck_app_user_status CHECK (status IN ('ACTIVE', 'INACTIVE', 'INVITED'))
);
CREATE UNIQUE INDEX ux_app_user_email ON app_user (lower(email));

-- ── Spring Authorization Server tables (shapes dictated by the JDBC services) ─────────────────
CREATE TABLE oauth2_registered_client
(
    id                            varchar(100)                            NOT NULL,
    client_id                     varchar(100)                            NOT NULL,
    client_id_issued_at           timestamp     DEFAULT CURRENT_TIMESTAMP NOT NULL,
    client_secret                 varchar(200)  DEFAULT NULL,
    client_secret_expires_at      timestamp     DEFAULT NULL,
    client_name                   varchar(200)                            NOT NULL,
    client_authentication_methods varchar(1000)                           NOT NULL,
    authorization_grant_types     varchar(1000)                           NOT NULL,
    redirect_uris                 varchar(1000) DEFAULT NULL,
    post_logout_redirect_uris     varchar(1000) DEFAULT NULL,
    scopes                        varchar(1000)                           NOT NULL,
    client_settings               varchar(2000)                           NOT NULL,
    token_settings                varchar(2000)                           NOT NULL,
    PRIMARY KEY (id),
    CONSTRAINT ux_oauth2_client_id UNIQUE (client_id)
);

CREATE TABLE oauth2_authorization_consent
(
    registered_client_id varchar(100)  NOT NULL,
    principal_name       varchar(200)  NOT NULL,
    authorities          varchar(1000) NOT NULL,
    PRIMARY KEY (registered_client_id, principal_name)
);

CREATE TABLE oauth2_authorization
(
    id                            varchar(100) NOT NULL,
    registered_client_id          varchar(100) NOT NULL,
    principal_name                varchar(200) NOT NULL,
    authorization_grant_type      varchar(100) NOT NULL,
    authorized_scopes             varchar(1000) DEFAULT NULL,
    attributes                    text          DEFAULT NULL,
    state                         varchar(500)  DEFAULT NULL,
    authorization_code_value      text          DEFAULT NULL,
    authorization_code_issued_at  timestamp     DEFAULT NULL,
    authorization_code_expires_at timestamp     DEFAULT NULL,
    authorization_code_metadata   text          DEFAULT NULL,
    access_token_value            text          DEFAULT NULL,
    access_token_issued_at        timestamp     DEFAULT NULL,
    access_token_expires_at       timestamp     DEFAULT NULL,
    access_token_metadata         text          DEFAULT NULL,
    access_token_type             varchar(100)  DEFAULT NULL,
    access_token_scopes           varchar(1000) DEFAULT NULL,
    oidc_id_token_value           text          DEFAULT NULL,
    oidc_id_token_issued_at       timestamp     DEFAULT NULL,
    oidc_id_token_expires_at      timestamp     DEFAULT NULL,
    oidc_id_token_metadata        text          DEFAULT NULL,
    refresh_token_value           text          DEFAULT NULL,
    refresh_token_issued_at       timestamp     DEFAULT NULL,
    refresh_token_expires_at      timestamp     DEFAULT NULL,
    refresh_token_metadata        text          DEFAULT NULL,
    user_code_value               text          DEFAULT NULL,
    user_code_issued_at           timestamp     DEFAULT NULL,
    user_code_expires_at          timestamp     DEFAULT NULL,
    user_code_metadata            text          DEFAULT NULL,
    device_code_value             text          DEFAULT NULL,
    device_code_issued_at         timestamp     DEFAULT NULL,
    device_code_expires_at        timestamp     DEFAULT NULL,
    device_code_metadata          text          DEFAULT NULL,
    PRIMARY KEY (id)
);
CREATE INDEX ix_oa_client_principal ON oauth2_authorization (registered_client_id, principal_name);

-- ── Roles & permissions, defined per app (OAuth client) ───────────────────────────────────────
-- Each app owns its own vocabulary: auth-sso never needs a code change to support a new app.
CREATE TABLE app_permission
(
    id                   UUID         NOT NULL DEFAULT gen_random_uuid(),
    registered_client_id VARCHAR(100) NOT NULL,
    name                 VARCHAR(100) NOT NULL,          -- e.g. 'article:publish'
    description          VARCHAR(300),
    CONSTRAINT app_permission_pkey PRIMARY KEY (id),
    CONSTRAINT ux_app_permission UNIQUE (registered_client_id, name),
    CONSTRAINT fk_app_permission_client FOREIGN KEY (registered_client_id)
        REFERENCES oauth2_registered_client (id) ON DELETE CASCADE
);

CREATE TABLE app_role
(
    id                   UUID         NOT NULL DEFAULT gen_random_uuid(),
    registered_client_id VARCHAR(100) NOT NULL,
    name                 VARCHAR(100) NOT NULL,          -- e.g. 'editor'
    description          VARCHAR(300),
    is_default           BOOLEAN      NOT NULL DEFAULT FALSE,  -- granted to anyone who signs in to the app
    CONSTRAINT app_role_pkey PRIMARY KEY (id),
    CONSTRAINT ux_app_role UNIQUE (registered_client_id, name),
    CONSTRAINT fk_app_role_client FOREIGN KEY (registered_client_id)
        REFERENCES oauth2_registered_client (id) ON DELETE CASCADE
);

CREATE TABLE app_role_permission
(
    role_id       UUID NOT NULL,
    permission_id UUID NOT NULL,
    CONSTRAINT app_role_permission_pkey PRIMARY KEY (role_id, permission_id),
    CONSTRAINT fk_arp_role FOREIGN KEY (role_id) REFERENCES app_role (id) ON DELETE CASCADE,
    CONSTRAINT fk_arp_permission FOREIGN KEY (permission_id) REFERENCES app_permission (id) ON DELETE CASCADE
);

CREATE TABLE user_app_role
(
    user_id UUID NOT NULL,
    role_id UUID NOT NULL,
    CONSTRAINT user_app_role_pkey PRIMARY KEY (user_id, role_id),
    CONSTRAINT fk_uar_user FOREIGN KEY (user_id) REFERENCES app_user (id) ON DELETE CASCADE,
    CONSTRAINT fk_uar_role FOREIGN KEY (role_id) REFERENCES app_role (id) ON DELETE CASCADE
);
CREATE INDEX ix_uar_role ON user_app_role (role_id);

-- ── Audit trail (append-only, no FKs so history outlives accounts) ────────────────────────────
CREATE TABLE audit_log
(
    id     BIGSERIAL    NOT NULL,
    at     TIMESTAMPTZ  NOT NULL DEFAULT now(),
    actor  VARCHAR(100),
    action VARCHAR(40)  NOT NULL,
    target VARCHAR(100),
    detail VARCHAR(500),
    ip     VARCHAR(64),
    CONSTRAINT audit_log_pkey PRIMARY KEY (id)
);
CREATE INDEX ix_audit_log_at ON audit_log (at DESC);
CREATE INDEX ix_audit_log_target ON audit_log (target, at DESC);

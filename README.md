# Auth SSO

A general-purpose single sign-on service. Any app that speaks OpenID Connect can sign people in through it and
receive **roles** and **permissions** in the token - no code change here to onboard a new app.

Built on Spring Boot 4.2 / Spring Security 7 Authorization Server, Java 25, Postgres.

## Run it locally

Only the database (and a mail catcher) run in Docker; the app runs with Gradle.

```bash
cp .env.example .env   # then fill AUTH_ENCRYPTION_KEY and AUTH_ADMIN_PASSWORD
docker compose up -d                                   # Postgres on :5432, Mailpit on :1025 (UI :8025)
./gradlew bootRun --args='--spring.profiles.active=dev'
```

Open <http://localhost:9000>.

| What | Where |
|---|---|
| Admin console | <http://localhost:9000/admin/users> - `admin` / your `AUTH_ADMIN_PASSWORD` |
| SSO tester (try the real flow, see tokens) | <http://localhost:9000/dev/tester> |
| Demo users | `alice@example.com` (editor), `bob@example.com` (viewer) - password `Passw0rd!demo` |
| Emails (invites, resets) | <http://localhost:8025> |

The `dev` profile seeds a demo app (`demo-spa`) with roles/permissions, and the demo users. **Dev only.**

## Connect an app

1. **Admin -> Apps & access -> Register app.** Pick the type:
   * *Browser / mobile* - public client, PKCE, no secret
   * *Web app with a server* - confidential client with a secret
   * *Machine to machine* - client credentials, no user
2. Define the app's **permissions** (`article:publish`) and **roles** (`editor` = a set of permissions). Mark a role
   *default* to give it to everyone who signs in.
3. Assign roles to people on their user page.
4. Point any OIDC library at the issuer. Everything else is discovered:
   `http://localhost:9000/.well-known/openid-configuration`

Tokens contain:

```json
{ "sub": "<immutable account id>", "iss": "...", "aud": "<client_id>",
  "roles": ["editor"], "permissions": ["article:read", "article:write"],
  "email": "...", "name": "..." }
```

`roles`/`permissions` are those **of the requesting app only**. Verify the signature with `/oauth2/jwks`, check `iss`
and `aud`, then authorise from the claims - no call back to this service. `email`, `name`, `phone_number` etc. appear
only for the scopes the app was granted (`email`, `profile`, `phone`).

Browser apps may call the token endpoint directly: allowed CORS origins are derived from registered redirect URIs.

## Features

* OIDC authorization code + PKCE, refresh tokens (rotating, also for public clients), client credentials, userinfo,
  RP-initiated logout, discovery, JWKS. Signing key is generated once and stored (encrypted) in the database.
* Users: email + password, common profile fields (name, phone, birthdate, locale, time zone), invite by email,
  forgot/reset password, account lockout after repeated failures.
* Two-step verification (TOTP, authenticator apps) with one-time recovery codes.
* "Apps you are signed in to" for users; admins can sign a user out everywhere, deactivate, unlock, reset 2-step.
* Append-only audit log with filter and CSV export.
* Branding: `AUTH_BRAND_NAME`, `AUTH_BRAND_TAGLINE` (headline of the sign-in page), `AUTH_BRAND_COLOR`,
  `AUTH_BRAND_SUPPORT_EMAIL`, and `AUTH_BRAND_LOGO_URL` (square mark in the account and admin pages). The public pages
  follow the Randomizer.game logo guideline: their logo and ribbon are in `static/assets/img`, and the sentence under
  the headline is in `login.html`.

## Sign in with Google

1. In Google Cloud Console create an **OAuth client ID** (type *Web application*) and register the redirect URI
   `<public-url>/login/oauth2/code/google` (dev: `http://localhost:9000/login/oauth2/code/google`).
2. Put `GOOGLE_CLIENT_ID` and `GOOGLE_CLIENT_SECRET` in `.env` (gitignored, see `.env.example`) and restart.
   With both empty the button is simply hidden.

Behaviour:
* **Open sign-up:** anyone with a *verified* Google email gets an account (no roles until assigned; an app's *default*
  roles still apply). Limit who may sign up with `AUTH_GOOGLE_ALLOWED_DOMAINS=yourcompany.com`.
* **Linking:** a Google login whose verified email matches an existing account links to it. An *invited* account is
  activated by this (Google proved the mailbox). A deactivated account is always refused. Unverified emails are never trusted.
* Identities are matched on Google's stable `sub`, so email changes on either side don't break the link.
* Our two-step verification is **skipped** after a Google login (Google enforces its own).
* Apps never see Google: they get our tokens with our `sub`, `roles` and `permissions`.
* Not built yet: disconnect / link a second Google account, "set a password" for Google-only users (they can use
  *Forgot password*), more providers (GitHub, Microsoft - the `user_identity` table is provider-agnostic).

### Send people straight to Google

An app whose own page already has a "Sign in with Google" button can skip our login page. It adds these to its authorize request:

| Parameter | Effect |
|---|---|
| `idp_hint=google` | A person who is not signed in goes straight to Google. The value only selects a configured provider: an unknown value, or Google not configured, shows our login page as usual |
| `prompt=select_account` | Ends the present sign-in here and shows Google's account chooser, then continues the request once. Use it when people share a computer. It works without `idp_hint` too: our login page comes first |

With `idp_hint`, a sign-in that fails at Google (cancelled, unverified email, disabled account, email domain not allowed) returns to the app's registered `redirect_uri` with `error=access_denied` and its `state`. The app does not learn which case it was; the audit log has the reason, except for a cancel. Without `idp_hint` the person stays on our login page, which shows a message.

`prompt=select_account` does not sign the person out of Google or out of other apps.

## Production checklist

* Set `AUTH_ISSUER_URI` to the public **https** URL (it is the token `iss`), `AUTH_COOKIE_SECURE=true`.
* Set `AUTH_ENCRYPTION_KEY` (`openssl rand -base64 32`), keep it secret and stable.
* Set `AUTH_ADMIN_PASSWORD` for the built-in `admin` account (otherwise one is generated and logged once).
* Configure SMTP: `AUTH_MAIL_HOST`, `AUTH_MAIL_PORT`, `AUTH_MAIL_USERNAME`, `AUTH_MAIL_PASSWORD`,
  `AUTH_MAIL_STARTTLS=true`, `AUTH_MAIL_FROM`.
* Database: `DB_HOST`, `DB_PORT`, `DB_NAME`, `DB_USER`, `DB_PASSWORD`. Schema is managed by Liquibase.
* Run behind a TLS-terminating reverse proxy that sets `X-Forwarded-*`.

## Deploy to Google Cloud

Production runs as the private Cloud Run service `randomizer-prod-auth`, behind a Cloudflare Worker at `https://auth.randomizer.game`. The infrastructure (database, secrets, accounts, domain, Access, rate limit) is in the `terraform` repository. Its runbook `docs/runbooks/auth-sso.md` has the rollout order, the manual steps and the checks: read it before the first release.

| What | Where |
|---|---|
| Image | `Dockerfile` (JDK 25, non-root, port 9000) |
| Service definition | `deploy/service.yaml`, names in `deploy/prod.env` (check them against `terraform output auth_release_inputs`) |
| Release | Push a `v*` tag on `main`. `.github/workflows/release.yml` builds the image, then `scripts/deploy.sh release` deploys it without traffic and moves traffic after the startup probe passes. The environment `prod` needs a reviewer and the variables `GCP_WORKLOAD_IDENTITY_PROVIDER`, `GCP_DEPLOY_SERVICE_ACCOUNT` and `GCP_IMAGE_REPOSITORY` |
| Cloudflare Worker | `edge/`. A person runs `npm ci && npx wrangler deploy` from `edge/`. CI has no Cloudflare token on purpose |

How it differs from local development:

* **One JSON secret.** `AUTH_ENCRYPTION_KEY`, `AUTH_ADMIN_PASSWORD`, `GOOGLE_CLIENT_ID` and `GOOGLE_CLIENT_SECRET` are keys of the Secret Manager secret `randomizer-prod-auth-app`, mounted as `/secrets/auth.json`. `SPRING_CONFIG_IMPORT` points Spring at it, so `application.yaml` is unchanged and local `.env` still works. A missing file stops the start. Adding a version replaces all four values: see the runbook in the terraform repo before you change one.
* **Database login without a password.** `SPRING_DATASOURCE_URL` uses the Cloud SQL Java connector with IAM login (`enableIamAuth=true`, private IP). The runtime service account is the database owner, and Liquibase migrates at startup. Local development keeps the plain JDBC URL.
* **One instance, scale to zero** (`maxScale 1`), because sessions are in memory (see Known limits). The first login after idle pays the JVM start.
* **The Worker is the only caller.** It calls the service through a Cloudflare federated credential binding (`AUTH` in `edge/wrangler.jsonc`), which adds a Google ID token in `X-Serverless-Authorization`. There is no service account key: the organisation forbids them. The Worker leaves `Authorization` alone (the token endpoint reads the client secret from it), sets `X-Forwarded-*` itself, and answers `404` for `/actuator/*` and `/dev/*`.
* **Keep `AUTH_ISSUER_URI` fixed** after the first real sign-in: it is the token `iss`.
* No `dev` profile in production: `/dev/tester` and the demo data exist only there.
* Sign-up is Google only for now, because SMTP is not set. Without SMTP the admin UI shows the invite and reset links.

## Known limits

* Browser sessions are in memory: restarting the service signs people out of the portal (apps keep working until
  their tokens expire). Add Spring Session JDBC/Redis before running several instances.
* Revoking an app session kills its refresh token; the already-issued access token lives until it expires (default 15 min).
* One signing key, no rotation UI yet. No self-registration, social login or user groups yet.

## Fast start

```bash
scripts/build-aot.sh --spring.profiles.active=dev   # needs the database; redo after code or JDK changes
scripts/run-aot.sh --spring.profiles.active=dev
```

Uses a Java 25 AOT cache and compact object headers.

## Tests

```bash
./gradlew test                        # unit tests
./gradlew bootJar && e2e/run.sh       # end to end, with throwaway Postgres, Mailpit and a mock Google (needs Docker)
```

# ADR 0004: Seeded development identity; OIDC deferred to Phase 3

Status: accepted (2026-12-06)

**Decision.** Authentication in the MVP is a development login (`POST /auth/dev-login`, tenant slug +
seeded email, no password) that issues a short-lived HS256 bearer token carrying user id, tenant id and
token version. Role and status are read from the database on every request.

**Safeguards.** The endpoint returns 404 when `ACIP_DEV_AUTH_ENABLED=false` or `ACIP_ENV=production`.
In production mode the application refuses to start if development auth is enabled, if the JWT or export
keys are placeholders or shorter than 32 characters, or if database URLs contain development passwords.
Tokens are sent in the `Authorization` header, so CSRF protection for cookie sessions does not apply.
Revocation: bumping `users.token_version` invalidates all of that user's tokens immediately.

**Consequences.** There is no way to sign in to a production deployment yet. That is intentional: the
platform must not be deployed before OIDC, MFA and tenant administration exist (Phase 3).

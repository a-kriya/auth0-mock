# Changelog

## Unreleased

- User metadata is validated as Auth0 does. Keys that are empty or contain `.` or `$` are rejected at any
  depth, as are metadata that is not an object and the reserved `app_metadata` names, with Auth0's messages and
  precedence. Seeds and snapshots are validated the same way, and a failed seed entry no longer removes the
  user it would have replaced.
- `PATCH /users/:id`: `null` metadata removes the property and an empty object clears it (also for
  `client_metadata`); a taken email answers 400 "The specified new email already exists".
- Post-login Actions: metadata set by the actions is stored once, when the flow ends, and a write Auth0
  would reject fails the login with `user update failed: …`. On the password grants a denied or failed flow
  answers 500, a thrown error is reported with its own message, restricted claim names are ignored by
  `setCustomClaim`, and metadata left without any key is removed.
- Errors use the wording, `errorCode` and status a real tenant returns. Statuses that changed:
  - Management API: a bearer token that is not a JWT answers 400 (was 401); creating a user with a taken
    `user_id` 400 (was 409); unknown permissions, APIs and roles in role and grant requests 404 (was 400);
    `DELETE /roles/:id` 200 with `{}`, then 404 (was 204); `DELETE /connections/:id` 202 (was 204);
    deleting a bound action 409 (was 400); binding an unknown action 404 (was 400); listing the bindings
    of an unknown trigger 400 (was 404).
  - `/oauth/token`: an unknown realm, or an unknown API on a password grant, answers 400 (was 403).
  - `/userinfo` answers a rejected token with the plain text `Unauthorized` instead of a JSON error.
- `npm run probe` records how a server answers a fixed set of requests and `npm run probe:diff` compares a
  real tenant's answers with the mock's. See `scripts/probe/README.md`.

## 0.1.2 (2026-10-08)

- ID tokens issued by the `password` / `password-realm` grants (and refreshes of them) always include the basic
  profile and email claims, as Auth0's do, regardless of the `profile` / `email` scopes.

## 0.1.1 (2026-10-08)

- `client_credentials` tokens for APIs using the `access_token_authz` dialect now carry the granted scopes in
  the `permissions` claim, as Auth0 does.

## 0.1.0 (2026-10-08)

Initial release.

- OIDC/OAuth 2.0: JWKS, discovery, `/oauth/token` (`client_credentials`, `password`, `password-realm`,
  `authorization_code` with PKCE, rotating `refresh_token`), `/authorize` (`query`, `fragment`, `form_post`,
  `web_message`), Universal-Login-shaped `/u/login`, `/v2/logout`, `/oidc/logout`, `/userinfo`,
  password-change and email-verification ticket pages.
- Management API v2 for tenants, connections, attack protection, resource servers, clients, client grants,
  roles, users (Lucene `q` search), actions (deploy, versions, trigger bindings), prompts, branding,
  email templates, tickets — enough for the `auth0/auth0` Terraform provider to apply a tenant.
- Post-login Actions runtime executing uploaded code with a store-backed `require('auth0')` facade.
- RBAC (`enforce_policies`, `token_dialect`), brute-force protection, blocked users, Auth0 error envelopes.
- Auto-generated local CA, static admin token, identifier pinning, seed/snapshot import and export.

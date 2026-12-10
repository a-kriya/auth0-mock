# Changelog

## 0.2.0 (2026-12-10)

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
- **Breaking:** passwords are checked against the connection's password policy when a user is created, when
  a password is changed and on the ticket form. The rules were recorded from a real tenant.
  - The Management API answers `400 PasswordStrengthError: Password is too weak`, or `… Password is too long`
    for more than 72 characters; the ticket form shows "The password is too weak" for both.
  - The policy is the `passwordPolicy` level with `password_complexity_options.min_length`, or
    `password_options.complexity`: minimum length, character types, identical and sequential characters, and
    truncation to 72 characters (the first 72 characters then log in).
  - A connection created without password settings gets the default `password_options` (15 characters of any
    type) instead of `passwordPolicy: "good"`. One created with older settings but no level gets `"good"`,
    `"none"` is stored as `null`, and a partial `password_options` is completed with the defaults.
  - A PATCH replaces the options: without password settings the connection is left with no policy.
  - An unknown `passwordPolicy`, and `password_options` together with the older settings, answer 400.
  - Plain passwords in seeds are checked too.
- **Breaking:** password history (`password_history`, or `password_options.history`): the most recent
  passwords, the current one included, answer `400 PasswordHistoryError: Password has previously been used`,
  so a connection that already has the option on starts refusing them. A free tenant refuses the option, so
  this follows Auth0's documentation and was not recorded.
- **Breaking:** password-change tickets and their pages follow a real tenant's New Universal Login.
  - Ticket links are `/u/reset-verify?ticket=…` and redirect to the form at
    `/u/reset-password/change?state=…`; `/lo/reset` is gone.
  - The form's fields are `password-reset` and `re-enter-password`, and errors appear in
    `#error-element-password-reset` and `#error-element-re-enter-password` ("The password is too weak",
    "Passwords don't match") with the list of the policy's requirements.
    When both apply the mismatch is reported; the weak password used to be.
  - The form no longer names the user's email, and the pages are titled "Reset your password | <application>",
    "Password reset successful | …" and "Password reset error | …" (was "Change Password").
  - A changed password ends on "Password Changed!". When the ticket names a client with an
    `initiate_login_uri`, the page links "Back to <application>" to it; `result_url` is not used, as on Auth0.
  - Issuing a ticket forgets the user's earlier password-change tickets, used ones included. Their links,
    like unknown and expired ones, answer "Link Expired"; a used link answers "Invalid Link". These pages
    answer 200 (was 400).
  - Deleting a user removes their tickets.
- **Breaking:** the login page follows a real tenant in three ways.
  - A blocked user who gives the right password is redirected to the application with `error=unauthorized`
    and `error_description=user is blocked` (was "Wrong email or password" on the page). With a wrong
    password a blocked user is told only that, on the page and on the password grants.
  - Wrong credentials carry `data-error-code="wrong-email-credentials"` on `#error-element-username` and
    `#error-element-password`; the page is titled "Log in | <application>"; the username field is a text field.
  - Without `default_directory`, a login uses a database connection enabled for the application.
- Error redirects to the application write a space as `%20` (was `+`), as Auth0 does.
- The pages' footer text `auth0-mock` is drawn by the stylesheet and is no longer text in the page.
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

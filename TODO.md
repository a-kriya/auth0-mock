# TODO: remaining differences from a real Auth0 tenant

Found by the probe (`npm run probe`, `npm run probe:diff`; see [scripts/probe/README.md](scripts/probe/README.md)).
As of the last run, 289 of 376 cases match. Each item names the probe suite and case that shows it.

## Probe

- [ ] Rerun `npm run probe -- --only actions-runtime` on the tenant. Two cases in the result file are stale
      (`dollar key`, `dotted key, then a later action denies`), and the reworked suite (all actions bound
      once, cases selected through `family_name`) has only run against the mock.
- [ ] Rerun the full probe on the tenant so the result file no longer holds values recorded before the
      tenant name was normalized.
- [ ] Add a case for `api.access.deny` on the `refresh_token` grant. The mock answers 403 there and 500 on
      the password grants; only the password grants were measured.
- [ ] Add cases for `PATCH /actions/triggers/<unknown>/bindings`, removing an unknown role from a user, and
      renaming an action to a taken name. The mock's answers for these are extrapolated.
- [ ] Not covered at all: successful logins through the login page, signup, logout, changes to tenant-wide
      settings, brute-force lockout.
- [ ] Password history could not be measured: a free tenant answers 403 `feature_not_entitled` to the option
      (`passwords`: `create a connection with a password history`). The mock follows Auth0's documentation:
      the most recent `size` passwords, the current one included, are refused with
      `PasswordHistoryError: Password has previously been used`, and with the code `password-previously-used`
      on the ticket form. Measure on a paid tenant: the window, both messages, whether the history is
      kept while the option is off, and what a connection created with `password_history` alone stores
      (the mock adds `passwordPolicy: "good"`, as recorded for `password_complexity_options` alone).
- [ ] `passwords`: not measured are sequences that change case (`aBc`), whether truncation counts
      characters or bytes, and a PATCH that sends `password_history` or a level together with other older
      settings.
- [ ] `password-reset`: not measured are an empty submission, a weak password that also differs from its
      confirmation (the mock reports the mismatch), a `state` that is unknown or used again after success,
      the requirement list of the `fair` and `excellent` levels, a ticket for a client without an
      `initiate_login_uri`, `organization_id`, and `mark_email_as_verified: false` for an unverified user.
      The probe does not record `data-error-code` on the requirement items, so the mock's code for
      sequential characters (`password-policy-sequential-chars`) is a guess.
- [ ] `login`: only refused logins are measured. Whether a successful redirect carries `iss`, as the one
      for a blocked user does, is not.

## Missing validation

The mock accepts these; Auth0 answers 400. The specific checks are low risk. Rejecting unknown fields needs
Auth0's full field list per resource, and a wrong list would reject valid Terraform payloads.

- [ ] `users`: invalid email format (`create with an invalid email`).
- [ ] `users`: `email_verified` that is not a boolean (`create with a non-boolean email_verified`).
- [ ] `users`: email and password in one PATCH, `operation_not_supported`
      (`patch email and password together`).
- [ ] `users`: PATCH with an empty body (`patch with an empty body`).
- [ ] `users`: unknown fields and `user_id` on PATCH (`create with an unknown field`,
      `patch an unknown field`, `patch user_id`).
- [ ] `clients`: unknown `app_type` (`create with an unknown app_type`).
- [ ] `clients`: `client_metadata` values that are not strings, and keys outside the allowed characters
      (`client_metadata with a non-string value`, `client_metadata with a dotted key`).
- [ ] `clients`: unknown fields, and `client_id` on PATCH (`create with an unknown field`, `patch client_id`).
- [ ] `clients`: a grant without `scope` (`create a grant without scope`), and `audience` on a grant PATCH
      (`patch the grant audience`).
- [ ] `resource-servers`: invalid `signing_alg` (`create with an invalid signing_alg`). PATCH also still
      accepts an `identifier` equal to the current one; Auth0 rejects the property.
- [ ] `connections`: name pattern and unknown strategy (`create with an invalid name`,
      `create with an unknown strategy`).

## Login page

- [ ] The page lacks what a real one has around the form: the "Show password" button, the "Reset password"
      and "Sign up" links, and social connections (`login`: `log in with a wrong password`).
- [ ] Auth0 answers a login with a redirect to `/authorize/resume?state=…`, which then redirects to the
      application; the mock redirects to the application at once (`log in as a blocked user`).

## Tickets

Not found by the probe; noticed while reading the code.

- [ ] `ttl_sec` accepts fractions, and a value that is not a number silently becomes 5 days.
- [ ] An email-verification ticket with a `result_url` that is not a URL is created with 201 and answers
      500 when opened.

## Token behavior

These change what users of the mock see, so decide each one.

- [ ] Password grants return `openid profile email address phone` plus the API scopes, whatever was
      requested, and in Auth0's order (`oauth`: `password-realm …`; `actions-runtime`: every success case).
- [ ] `gty` is `password` for the password-realm grant, and `["refresh_token", "password"]` after a refresh.
- [ ] Without an audience, Auth0 issues an opaque access token and still issues an ID token
      (`password-realm without scope or audience`, `password-realm with openid profile email`).
- [ ] `client_credentials` ignores a `scope` that is a subset of the grant and returns every granted scope
      (`client_credentials with a subset of the granted scopes`).
- [ ] Refresh tokens are not rotated by default, and a refresh with a narrower scope returns an ID token
      without the profile claims (`refresh_token …`).
- [ ] `/oauth/revoke` answers 200 with an empty body; the mock sends `{}`.
- [ ] `/userinfo` with an API access token returns the profile and email claims
      (`userinfo with an API access token`).

## Post-login Actions

- [ ] `event.user`: `app_metadata` keys also appear on the root of the object, and Auth0 has more keys
      (`enrolledFactors`, `multifactor`, `last_password_reset`, …) (`actions-runtime`: `event object`).
- [ ] `event.stats.logins_count` is 1 on a first login; the mock has 0.
- [ ] `event`, `event.client` and `event.request` have keys the mock lacks (`configuration`, `organization`,
      `session`, `is_first_party`, `asn`, …).
- [ ] Module-load failures still report the mock's own message; what Auth0 returns was not measured.

## Response shapes and defaults

Some of the mock's extra fields may be deliberate; check before removing.

- [ ] `users`: `fields`-filtered responses always include `user_id`; Auth0 returns only the requested
      fields. The same holds for `client_id` on clients. The code says the Terraform provider relies on
      this (`get with included fields`).
- [ ] `users`: `/users-by-email` is case-sensitive on Auth0. The mock, and one of its tests, treat it as
      case-insensitive (`users-by-email ignores case`).
- [ ] `users`: `blocked: false` is returned when it was sent on create; a password PATCH response has no
      `last_password_reset`.
- [ ] `roles`: Auth0 omits `description` when none was given, and list envelopes with totals have
      `total_is_capped` and no `length`. Auth0 also returns a `type` property.
- [ ] `clients`: `oidc_conformant` defaults to `false`; default `grant_types` differ per `app_type`; the
      mock returns fields Auth0 omits until set (`description`, `callbacks`, `sso`, …) and lacks others
      (`cross_origin_authentication`, `encrypted`, `callback_url_template`, timestamps).
- [ ] `clients`: grants have `subject_type`; list envelopes have no `length`.
- [ ] `resource-servers`: Auth0 omits `name`, `scopes`, `is_system`, `enforce_policies` and `token_dialect`
      when not set, returns `subject_type_authorization`, and keeps `token_lifetime_for_web` at 7200 when
      `token_lifetime` is lower.
- [ ] `connections`: default `options` differ (`mfa`, `passkey_options`, `authentication_methods` on Auth0;
      `auth_params`, `scripts`, `password_dictionary`, … on the mock). `password_options` now matches.
- [ ] `actions-management`: the mock returns `built_at` and nested `action` details that Auth0 does not;
      list envelopes have no paging fields; `deploy` answers `deployed: false` until the build finishes;
      `GET /actions/triggers` lists post-login v1, v2 and v3.
- [ ] `tenant`: the discovery document, JWKS (`x5c`, `x5t`), tenant settings, prompts, branding (empty by
      default on Auth0) and attack-protection documents differ in fields.

## Deliberately not copied

- A malformed search query answers `invalid query: undefined` on Auth0. The mock keeps its own message.
- Metadata nested 1000 levels deep answers 500 on Auth0. The mock accepts it.
- Auth0 builds and deploys actions asynchronously; the mock does it at once.
- A free tenant refuses a password history with 403 `feature_not_entitled`. The mock accepts it, as a paid
  tenant does (`passwords`: `create a connection with a password history …`).
- Auth0 only creates users in a connection that is enabled for the application calling the Management API
  (400 `connection_is_disabled`, or `auth0_idp_error` naming the client). The mock's admin token belongs to
  no application.

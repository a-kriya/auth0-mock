# Probe: compare the mock with a real Auth0 tenant

The probe sends a fixed set of requests to a server and records each answer. Run it against a real tenant and
against the mock, then diff the two files to see where the mock behaves differently.

Use it when you add or change behavior in the mock and want the status codes, bodies and error messages to
match what Auth0 actually returns.

## Setup

1. Create a free Auth0 tenant that is used for nothing else. The probe creates and deletes users, clients,
   roles, APIs, database connections and Actions, and it binds Actions to the post-login trigger while it
   runs.
2. In that tenant, create a Machine-to-Machine application and authorize it for the Auth0 Management API with
   all scopes.
3. Put its details in `.env.probe` at the repository root (ignored by git):

   ```sh
   AUTH0_DOMAIN=your-tenant.us.auth0.com
   AUTH0_CLIENT_ID=...
   AUTH0_CLIENT_SECRET=...
   ```

## Running

```sh
npm run probe                # the tenant in .env.probe  -> probe-results/auth0.json
npm run probe -- --mock      # the mock in this checkout -> probe-results/mock.json
npm run probe:diff           # compare the two files
```

A full run against a tenant takes several minutes: requests are paced for the free-tier rate limit, and Auth0
builds and deploys Actions asynchronously. The mock run takes a few seconds.

| Option         | Effect                                                                      |
| -------------- | --------------------------------------------------------------------------- |
| `--mock`       | Start the mock from this checkout in-process and probe it                   |
| `--only a,b`   | Run only these suites; the other suites already in the output file are kept |
| `--skip a,b`   | Run every suite except these                                                |
| `--out <file>` | Write somewhere other than `probe-results/<target>.json`                    |
| `--list`       | Print the suites and exit                                                   |

To probe a mock that is already running (in Docker, for example), set `AUTH0_BASE_URL` and `AUTH0_API_TOKEN`
in the shell. Shell variables win over `.env.probe`.

`npm run probe:diff` takes two optional file names (reference first), `--only a,b` and `--summary`.

## Suites

| Suite                | Covers                                                                           |
| -------------------- | -------------------------------------------------------------------------------- |
| `management-auth`    | Missing, malformed and under-scoped tokens; unknown routes; malformed JSON       |
| `users`              | Create, read, update, delete, lookup by email, search                            |
| `user-metadata`      | Key and type validation, which error wins, PATCH merge semantics                 |
| `roles`              | Roles, role permissions, assignment of roles and permissions to users            |
| `clients`            | Defaults per `app_type`, `client_metadata`, secret rotation, client grants       |
| `resource-servers`   | Defaults, scopes, lookup by identifier, the Management API as a system API       |
| `connections`        | Database connection defaults, immutable fields, options, enabled clients         |
| `actions-management` | Create, build, deploy, versions, trigger bindings                                |
| `actions-runtime`    | What post-login Actions do to a login: metadata, claims, `event`, deny, errors   |
| `oauth`              | `client_credentials`, `password-realm`, `refresh_token`, revocation, `/userinfo` |
| `tenant`             | Discovery documents, the shape of tenant-wide settings (read only), tickets      |
| `passwords`          | The stored password options, and the strength each policy asks for               |
| `password-reset`     | Password-change ticket pages: the form, its errors, the result, dead links       |
| `login`              | Logins that are refused: the login page, and the reason a blocked user is given  |

Not covered: successful logins through the login page, signup, logout, changes to tenant-wide settings,
brute-force lockout, email delivery, and the password history (a free tenant refuses the option; `passwords`
records the refusal).

## How answers are made comparable

Each case records the status and the body. Before writing, the probe replaces what legitimately differs
between runs and targets (`scripts/probe/record.ts`):

- Timestamps become `<date>`, JWTs become `<jwt>`, secrets become `<redacted>`.
- The server's origin becomes `<base>`.
- Identifiers the server generates become a label. Suites label the ones they use (`p.alias(id, 'role')`);
  any other value that looks generated is replaced by pattern, keeping its type prefix (`rol_<generated>`).
- A case can record a _view_ of a successful body instead of the whole body: selected fields, only the
  property names and types (for tenant-specific documents), or the claims inside the tokens.
- A page (`p.checkPage`) is recorded as what it shows, whatever its status: the title, the text in reading
  order, the form's fields and buttons, the links that have text, and the messages in `error-…` elements
  (`scripts/probe/page.ts`). Hidden fields are recorded with their values, as they carry what the page tells
  its script. The tenant's name becomes `<tenant>`, and the `state` a page hands to its form `<volatile>`,
  also in the recorded request.
- A case that cannot be carried out, such as posting a form the page does not have, is recorded as such
  with status 0, and the suite goes on.

Error bodies are always recorded whole.

## Adding cases

A suite is one file in `scripts/probe/suites/` exporting a `Suite`, listed in `suites/index.ts`.

```ts
await p.check('patch a taken email', 'PATCH', path, { email: taken }); // Management API
await p.checkAuth('userinfo without a token', 'GET', '/userinfo'); // everything else
await p.check('patch blocked', 'PATCH', path, { blocked: true }, { view: view.fields('blocked') });
await p.checkPage('open a ticket', new Browser(p.target), 'GET', ticketUrl); // HTML pages
```

- **One case, one fact.** Name the case after the behavior, not the request. Names are the keys the diff
  matches on, so renaming a case orphans its old result.
- **Merge requests that prove the same thing.** Auth0 reports one error per request, so one body can show
  that an error wins over several others, and one deep path can cover objects, arrays and nesting together.
- **Never assume the outcome.** A case records whatever comes back. If a request that should fail would
  leave something behind when it succeeds, delete it afterwards.
- **Use the fixtures** in `fixtures.ts` for shared resources (`user`, `api`, `passwordClient`, `role`,
  `action`, `policyConnection`). They are created on first use, so every suite also runs on its own with
  `--only`.
- **Carry the prefix.** Everything the probe creates has `auth0-mock-probe` in its name, identifier or
  email. Cleanup runs before and after every run and removes whatever matches, including what an
  interrupted run left behind. Users with a fixed id are listed in `USER_KEYS`.
- **Leave the tenant as it was.** Do not change tenant-wide settings. Trigger bindings that are not the
  probe's are kept in place and restored.

After changing a suite, run it against the mock twice and diff the two files
(`npm run probe -- --mock --out /tmp/a.json`, then `npm run probe:diff -- /tmp/a.json probe-results/mock.json`):
any difference is a value that still needs normalizing. The diff compares the answers, not the recorded
requests, so also look at the requests of a new case for values that change between runs.
